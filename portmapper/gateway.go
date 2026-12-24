package portmapper

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
)

// Cache lifetimes of the gateway lookup. A failure is cached briefly so that
// a host without a default route does not run the lookup for every Map; a
// Map that gets no answer from a cached gateway invalidates it, so a network
// change is picked up by the next Map.
const (
	gatewayTTL         = time.Minute
	gatewayNegativeTTL = 5 * time.Second
)

// gatewayCache coalesces lookups and caches results by local source address.
type gatewayCache struct {
	mu      sync.Mutex
	entries map[netip.Addr]*gatewayCall
	active  int
}

type gatewayCall struct {
	done    chan struct{}
	addr    netip.Addr
	err     error
	expires time.Time
}

// lookupGateway coalesces lookups for the same local source. A Map may stop
// waiting before the OS call returns. Close joins the shared lookup.
func (m *Mapper) lookupGateway(ctx context.Context, local netip.Addr) (netip.Addr, error) {
	c := &m.gw
	now := m.clk.Now()
	c.mu.Lock()
	for k, entry := range c.entries {
		if !entry.expires.IsZero() && !now.Before(entry.expires) {
			delete(c.entries, k)
		}
	}
	call := c.entries[local]
	if call == nil {
		if c.active >= m.cfg.MaxGatewayLookups {
			c.mu.Unlock()
			return netip.Addr{}, fmt.Errorf("%w: too many concurrent gateway lookups", ErrNoGateway)
		}
		call = &gatewayCall{done: make(chan struct{})}
		if !m.g.Go("portmap.gateway", func(gctx context.Context) { m.runLookup(gctx, local, call) }) {
			c.mu.Unlock()
			return netip.Addr{}, errMapperClosed
		}
		if c.entries == nil {
			c.entries = make(map[netip.Addr]*gatewayCall)
		}
		c.active++
		c.entries[local] = call
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.addr, call.err
	case <-ctx.Done():
		return netip.Addr{}, fmt.Errorf("%w: %w", ErrNoGateway, context.Cause(ctx))
	}
}

func (m *Mapper) runLookup(ctx context.Context, local netip.Addr, call *gatewayCall) {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.DiscoverTimeout)
	defer cancel()
	var addr netip.Addr
	var err error
	if perr := life.Safe("portmap.gateway", func() { addr, err = m.discover(ctx, local) }); perr != nil {
		err = perr
	}
	addr = addr.Unmap()
	if err == nil && (!addr.IsValid() || addr.BitLen() != local.BitLen()) {
		err = fmt.Errorf("%w: %s", errGatewayFamily, addr)
	}
	if err != nil {
		addr, err = netip.Addr{}, fmt.Errorf("%w: %w", ErrNoGateway, err)
	}
	ttl := gatewayTTL
	if err != nil {
		ttl = gatewayNegativeTTL
	}
	expires := m.clk.Now().Add(ttl)
	c := &m.gw
	c.mu.Lock()
	call.addr, call.err = addr, err
	call.expires = expires
	c.active--
	c.mu.Unlock()
	close(call.done)
}

// forgetGateways drops every cached result.
func (m *Mapper) forgetGateways() {
	c := &m.gw
	c.mu.Lock()
	for k, entry := range c.entries {
		if !entry.expires.IsZero() {
			delete(c.entries, k)
		}
	}
	c.mu.Unlock()
}

// invalidateGateway drops the cached entry if it still names addr.
func (m *Mapper) invalidateGateway(local, addr netip.Addr) {
	c := &m.gw
	c.mu.Lock()
	if entry := c.entries[local]; entry != nil && !entry.expires.IsZero() && entry.addr == addr {
		delete(c.entries, local)
	}
	c.mu.Unlock()
}
