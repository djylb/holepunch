package portmapper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
)

// Lease bounds applied to PortMappingPolicy.LeaseSeconds.
const (
	minLease = time.Minute
	maxLease = 24 * time.Hour
)

// target is what a mapping opens: a transport port at an internal address,
// that of this host or of another device behind the gateway.
type target struct {
	addr     netip.Addr // invalid until locate resolves a wildcard address
	port     mappedPort
	external uint16 // suggested external port
	exact    bool   // no other external port will do
	device   bool   // addr belongs to another device
	stay     bool   // at one gateway, see Request.SameGateway

	description string // for UPnP
	claim       Claim  // an opening to take over, zero when there is none
}

// check says why the port the gateway opened will not do.
func (t target) check(external uint16) error {
	if t.exact && external != t.external {
		return &PortTakenError{Port: t.external, Offered: external}
	}
	return nil
}

// ipv6 reports whether the target asks for an opening in an IPv6 firewall.
// A wildcard address stands for this host's IPv4 address.
func (t target) ipv6() bool { return t.addr.Is6() && !t.addr.IsUnspecified() }

func (t target) internal() netip.AddrPort { return netip.AddrPortFrom(t.addr, t.port.number) }

// route is a way to a gateway: the address requests are sent from and the
// gateway it leads to, invalid when none is known.
type route struct {
	local, gw netip.Addr
}

// A mappedPort keeps the IP protocol number with the internal port for
// the entire lifetime of a mapping, including compensating deletes.
type mappedPort struct {
	proto  transport
	number uint16
}

type transport uint8

const (
	tcp transport = 6
	udp transport = 17
)

func (p transport) String() string {
	if p == tcp {
		return "TCP"
	}
	return "UDP"
}

// preference is the order in which methods provide a mapping.
var preference = [...]protocol.PortMapMethod{protocol.PortMapPCP, protocol.PortMapNATPMP, protocol.PortMapUPnP}

// attemptResult is what the parallel phase of one method produced. On
// success it holds either the mapping (PCP creates it in that phase) or the
// creator of the mapping (NAT-PMP and UPnP, after a probe without effect on
// the gateway). On failure it may hold a mapping that the gateway created
// anyway.
type attemptResult struct {
	live   liveMapping
	info   protocol.PortMappingInfo
	create creator
	orphan remover
	err    error
}

// creator requests a mapping of the target after a successful probe. Like
// pcpCreate, it returns as orphan a mapping the gateway may hold although the
// request failed.
type creator func(ctx context.Context, to target, lease time.Duration) (live liveMapping, info protocol.PortMappingInfo, orphan remover, err error)

// phase is the parallel phase of one method. Its goroutine hands the result
// to Map, or disposes of it when Map has stopped waiting.
type phase struct {
	method protocol.PortMapMethod
	ready  chan struct{} // closed once res is set

	mu        sync.Mutex
	res       attemptResult
	delivered bool
	abandoned bool
}

func newPhase(method protocol.PortMapMethod) *phase {
	return &phase{method: method, ready: make(chan struct{})}
}

// opening is a mapping and how it was made.
type opening struct {
	live liveMapping // nil for one that was left behind
	info protocol.PortMappingInfo
	way  route
	to   target // with the address in place of a wildcard
	id   GatewayID
}

// lifetime is how long the opening lasts without a renewal.
func (op *opening) lifetime() time.Duration {
	if op.info.Lease <= 0 {
		return permanentCheck
	}
	return op.info.Lease
}

// hosts returns the addresses of the gateway: the one routed through and
// the one of the UPnP device, each invalid if there is none.
func (op *opening) hosts() [2]netip.Addr {
	hosts := [2]netip.Addr{op.way.gw}
	if svc := op.service(); svc != nil {
		hosts[1] = svc.host()
	}
	return hosts
}

// service returns the UPnP service that has the opening, nil if none does.
func (op *opening) service() *soapService {
	switch live := op.live.(type) {
	case *upnpMapping:
		return live.svc
	case *pinhole:
		return live.svc
	}
	return nil
}

// obtain is shared by Map and Open. It finds the gateway, runs the
// parallel phase of every enabled method and lets the most preferred method
// that succeeded provide the mapping. The method of an opening to take over
// goes first and alone, because the others would open the port once more.
func (m *Mapper) obtain(ctx context.Context, policy protocol.PortMappingPolicy, to target) (*opening, error) {
	if !to.addr.IsValid() {
		return nil, errors.New("portmapper: invalid internal address")
	}
	if to.port.number == 0 {
		return nil, fmt.Errorf("portmapper: internal address %s has no port", to.internal())
	}
	to.addr = to.addr.Unmap().WithZone("")
	if to.device && to.addr.IsUnspecified() {
		return nil, errors.New("portmapper: another device needs a concrete address")
	}
	methods := enabledMethods(policy, to)
	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: every usable method is disabled by the policy", ErrUnsupported)
	}
	way, gwErr, err := m.locate(ctx, &to)
	if err != nil {
		return nil, err
	}
	var errs multiError
	attempt := func(methods []protocol.PortMapMethod) (*opening, error) {
		op, failed, err := m.attempt(ctx, methods, way, to, gwErr, leaseDuration(policy))
		errs = append(errs, failed...)
		return op, err
	}
	if to.claim != (Claim{}) {
		if i := slices.Index(methods, to.claim.Method); i >= 0 && to.claim.fits(way, to) && !m.replaced(to.claim, way.local) {
			if op, err := attempt(methods[i : i+1]); op != nil || err != nil {
				return op, err
			}
			methods = slices.Delete(methods, i, i+1)
		} else {
			rctx, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout)
			_ = m.removeClaim(rctx, to.claim)
			cancel()
		}
		to.claim = Claim{}
	}
	if len(methods) > 0 {
		if op, err := attempt(methods); op != nil || err != nil {
			return op, err
		}
	}
	errs.shareHolder()
	if gwErr == nil {
		m.invalidateGateway(way.local, way.gw) // nothing answered: look the gateway up again next time
	}
	upnpOff := !policy.Enabled(protocol.PortMapUPnP)
	if gwErr != nil && (upnpOff || errors.Is(errs, errNoIGD)) {
		return nil, fmt.Errorf("%w: %w", ErrNoGateway, errs)
	}
	return nil, fmt.Errorf("%w: %w", ErrUnsupported, errs)
}

// attempt has the methods try to open to. Without an opening it returns the
// failure of each, or the error that ended the whole.
func (m *Mapper) attempt(ctx context.Context, methods []protocol.PortMapMethod, way route, to target, gwErr error, leaseFor time.Duration) (*opening, multiError, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// The parallel phase and the mapping requests that follow it share a
	// bound of twice AttemptTimeout; each step also has its own.
	pctx, pcancel := context.WithTimeout(ctx, 2*m.cfg.AttemptTimeout)
	defer pcancel()
	phases := make([]*phase, 0, len(methods))
	consumed := make([]bool, len(methods))
	defer func() {
		cancel() // stop the phases still running before abandoning them
		for i, a := range phases {
			if !consumed[i] {
				m.abandon(a)
			}
		}
	}()
	for _, method := range methods {
		a := newPhase(method)
		phases = append(phases, a)
		if gwErr != nil && method != protocol.PortMapUPnP {
			m.deliver(a, attemptResult{err: fmt.Errorf("%s: %w", method, gwErr)})
			continue
		}
		if !m.g.Go("portmap.attempt", func(context.Context) { m.runAttempt(pctx, a, way, to, leaseFor) }) {
			m.deliver(a, attemptResult{err: errMapperClosed})
			return nil, nil, errMapperClosed
		}
	}

	var errs multiError
	for i, a := range phases {
		select {
		case <-a.ready:
			consumed[i] = true
		case <-ctx.Done():
			return nil, nil, m.ctxErr(ctx)
		}
		live, info, err := m.create(pctx, a.method, a.res, to, leaseFor)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		op := &opening{live: live, info: info, way: way, to: to}
		m.identify(op)
		return op, nil, nil
	}
	if ctx.Err() != nil {
		return nil, nil, m.ctxErr(ctx)
	}
	return nil, errs, nil
}

// locate finds, within DiscoverTimeout, the local address the gateway sees
// and the gateway, and resolves a wildcard target to that local address. err
// ends the Map; gwErr only rules out PCP and NAT-PMP, since UPnP can still
// find a gateway by multicast.
func (m *Mapper) locate(ctx context.Context, to *target) (way route, gwErr, err error) {
	dctx, cancel := context.WithTimeoutCause(ctx, m.cfg.DiscoverTimeout, errDiscoverTimeout)
	defer cancel()
	// The address the gateway sees: the target's own, or the one that routes
	// out when the target is a wildcard address or another device. Request
	// sockets are bound to it so that PCP's client address matches the
	// packets' source.
	way.local = to.addr
	if to.device || to.addr.IsUnspecified() {
		if way.local, err = m.outbound(dctx, to.ipv6()); err != nil {
			if ctx.Err() != nil {
				err = m.ctxErr(ctx)
			}
			return route{}, nil, err
		}
		if !to.device {
			to.addr = way.local
		}
	}
	way.gw, gwErr = m.lookupGateway(dctx, way.local)
	switch {
	case ctx.Err() != nil:
		err = m.ctxErr(ctx)
	case errors.Is(gwErr, errMapperClosed):
		err = errMapperClosed
	}
	return way, gwErr, err
}

// runAttempt is the parallel phase of one method. It runs in a goroutine of
// the group and always delivers exactly one result, also when the attempt
// panics.
func (m *Mapper) runAttempt(ctx context.Context, a *phase, way route, to target, lease time.Duration) {
	var r attemptResult
	perr := life.Safe("portmap.attempt", func() {
		actx, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout)
		defer cancel()
		server := netip.AddrPortFrom(way.gw, m.pcpPort)
		switch a.method {
		case protocol.PortMapPCP:
			r.live, r.info, r.orphan, r.err = pcpCreate(actx, m.openRequest, server, way.local, to, lease)
		case protocol.PortMapNATPMP:
			var p *natpmpProbe
			if p, r.err = natpmpDiscover(actx, m.openRequest, server, way.local); r.err == nil {
				r.create = p.create
			}
		case protocol.PortMapUPnP:
			var p upnpProbe
			if p, _, r.err = m.upnpProbe(actx, way, to); r.err == nil {
				r.create = p.create
			}
		}
	})
	if perr != nil {
		r = attemptResult{err: fmt.Errorf("%s: %w", a.method, perr)}
	}
	m.deliver(a, r)
}

// deliver hands r to the Map waiting for a, or, when that Map has stopped
// waiting, deletes what r created. The delete then runs in the attempt's
// goroutine, bounded by the cleanup context.
func (m *Mapper) deliver(a *phase, r attemptResult) {
	a.mu.Lock()
	if a.abandoned {
		a.mu.Unlock()
		m.dispose(m.cleanup, r)
		return
	}
	a.res, a.delivered = r, true
	a.mu.Unlock()
	close(a.ready)
}

// abandon tells a's goroutine that Map no longer waits for it. A result
// that was already delivered is disposed of here.
func (m *Mapper) abandon(a *phase) {
	a.mu.Lock()
	r, delivered := a.res, a.delivered
	a.abandoned = true
	a.mu.Unlock()
	if delivered && (r.live != nil || r.orphan != nil) {
		m.background("portmap.abandon", func(ctx context.Context) { m.dispose(ctx, r) })
	}
}

// dispose deletes the mapping r created, or the one it may have created.
func (m *Mapper) dispose(parent context.Context, r attemptResult) {
	if r.live != nil {
		removeWithin(parent, r.live, releaseTimeout)
	}
	if r.orphan != nil {
		removeWithin(parent, r.orphan, compensateTimeout)
	}
}

// removeWithin deletes a mapping, best effort, within timeout.
func removeWithin(parent context.Context, r remover, timeout time.Duration) {
	_ = life.Safe("portmap.remove", func() {
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		_ = r.remove(ctx)
	})
}

// create turns the result of a method's parallel phase into a mapping: PCP's
// was created in that phase, NAT-PMP and UPnP create theirs now. A panic
// fails this method only, so the next one is still tried.
func (m *Mapper) create(ctx context.Context, method protocol.PortMapMethod, r attemptResult, to target, lease time.Duration) (live liveMapping, info protocol.PortMappingInfo, err error) {
	if r.orphan != nil {
		m.discard(r.orphan)
	}
	if r.err != nil || r.create == nil {
		return r.live, r.info, r.err
	}
	cctx, cancel := context.WithTimeout(ctx, m.cfg.AttemptTimeout)
	defer cancel()
	perr := life.Safe("portmap.create", func() {
		var orphan remover
		if live, info, orphan, err = r.create(cctx, to, lease); orphan != nil {
			m.discard(orphan)
		}
	})
	if perr != nil {
		return nil, protocol.PortMappingInfo{}, fmt.Errorf("%s: %w", method, perr)
	}
	return live, info, err
}

// enabledMethods lists the methods policy allows that can open to, in
// preference order. NAT-PMP knows neither IPv6 nor other devices.
func enabledMethods(p protocol.PortMappingPolicy, to target) []protocol.PortMapMethod {
	out := make([]protocol.PortMapMethod, 0, len(preference))
	for _, method := range preference {
		if method == protocol.PortMapNATPMP && (to.device || to.ipv6()) {
			continue
		}
		if p.Enabled(method) {
			out = append(out, method)
		}
	}
	return out
}

// leaseDuration is the lease to request: the policy's (one hour when unset),
// clamped to what gateways commonly accept.
func leaseDuration(p protocol.PortMappingPolicy) time.Duration {
	return min(max(p.Lease(), minLease), maxLease)
}

// localAddr reads only the socket's bound address.
func localAddr(conn net.PacketConn) (netip.AddrPort, error) {
	if life.IsNil(conn) {
		return netip.AddrPort{}, errNilConn
	}
	var la net.Addr
	if perr := life.Safe("conn.LocalAddr", func() { la = conn.LocalAddr() }); perr != nil {
		return netip.AddrPort{}, perr
	}
	if life.IsNil(la) {
		return netip.AddrPort{}, errors.New("portmapper: conn has no local address")
	}
	ap := netaddr.AddrPortOf(la)
	if !ap.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("portmapper: conn local address %q is not an ip:port", la)
	}
	return ap, nil
}
