package hostaddr

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/holepunch/internal/life"
)

// DefaultWatchInterval is Watch's interval when it is given none.
const DefaultWatchInterval = 2 * time.Second

// Watch reads List every interval (DefaultWatchInterval when interval ≤ 0)
// and the system IPv4 default gateway. It calls changed when either the
// gateway changes or the usable addresses (Addr.Usable)
// differ from the previous read: an address came, went, or moved to another
// interface or kind — a network change, after which a peer-to-peer program
// looks for new paths. The first read is the reference and is not reported;
// a read that fails is skipped. Watch blocks until ctx ends, calling changed
// on its own goroutine: start it on a goroutine of the caller's. A panic
// skips that notification. Watch returns the first such error when ctx ends.
func Watch(ctx context.Context, interval time.Duration, changed func([]Addr)) error {
	return watch(ctx, interval, List, func() (netip.Addr, error) { return IPv4Gateway(netip.Addr{}) }, changed)
}

func watch(ctx context.Context, interval time.Duration, list func() ([]Addr, error), gateway func() (netip.Addr, error), changed func([]Addr)) error {
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	read := func() ([]Addr, bool) {
		all, err := list()
		if err != nil {
			return nil, false
		}
		out := slices.DeleteFunc(all, func(a Addr) bool { return !a.Usable() })
		slices.SortFunc(out, compareAddr)
		return slices.Compact(out), true
	}
	// An empty route table is a valid snapshot. A transient read error
	// preserves the previous gateway while address tracking continues.
	readGateway := func() (netip.Addr, bool) {
		gw, err := gateway()
		return gw, err == nil || errors.Is(err, ErrNoDefaultRoute)
	}
	lastGW, haveGW := readGateway()
	var firstErr error
	last, ok := read()
	t := time.NewTicker(interval)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return firstErr
		case <-t.C:
		}
		cur, read := read()
		gw, validGW := readGateway()
		gatewayChanged := haveGW && validGW && gw != lastGW
		if validGW && read {
			lastGW, haveGW = gw, true
		}
		switch {
		case !read:
		case !ok:
			last, ok = cur, true // the first good read is the reference
		case gatewayChanged || !slices.Equal(cur, last):
			last = cur
			if err := life.Safe("hostaddr.changed", func() { changed(slices.Clone(cur)) }); firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// compareAddr orders addresses by prefix, interface and kind.
func compareAddr(a, b Addr) int {
	if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
		return c
	}
	if c := a.Prefix.Bits() - b.Prefix.Bits(); c != 0 {
		return c
	}
	if a.Interface != b.Interface {
		if a.Interface < b.Interface {
			return -1
		}
		return 1
	}
	return int(a.Kind) - int(b.Kind)
}
