package hostaddr

import (
	"context"
	"slices"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/netmon"
)

// DefaultWatchInterval is Watch's polling interval when it is given none.
const DefaultWatchInterval = 2 * time.Second

// Watch reads List and the default routes (netmon.DefaultRoutes) after each
// change notification of the host (netmon.Notify) and at least every
// interval (DefaultWatchInterval when interval ≤ 0), which also covers
// systems that deny notifications. It calls changed when the usable
// addresses (Addr.Usable) differ from the previous read — an address came,
// went, or moved to another interface or kind —, when a default route
// changed, or when the system woke from sleep: a network change, after
// which a peer-to-peer program looks for new paths. The first read is the
// reference and is not reported; a read that fails is skipped. Watch blocks
// until ctx ends, calling changed on its own goroutine: start it on a
// goroutine of the caller's. A panic skips that notification. Watch returns
// the first such error when ctx ends.
func Watch(ctx context.Context, interval time.Duration, changed func([]Addr)) error {
	return watch(ctx, netmon.WatchOptions{Poll: interval}, List, netmon.DefaultRoutes, changed)
}

func watch(ctx context.Context, opts netmon.WatchOptions, list func() ([]Addr, error), routes func() ([]netmon.DefaultRoute, error), changed func([]Addr)) error {
	if opts.Poll <= 0 {
		opts.Poll = DefaultWatchInterval
	}
	var (
		lastRoutes []netmon.DefaultRoute
		addrs      []Addr
		haveAddrs  bool
		haveRoutes bool
		woke       bool // a wake not yet reported, for a failed read
		firstErr   error
	)
	netmon.Watch(ctx, opts, func(c netmon.Check) time.Time {
		woke = woke || c.Woke
		cur, ok := usable(list)
		// A route table that cannot be read (or is unsupported) keeps the
		// previous reading while address tracking continues.
		rs, err := routes()
		routesChanged := err == nil && haveRoutes && !slices.Equal(rs, lastRoutes)
		if err == nil && ok {
			lastRoutes, haveRoutes = rs, true
		}
		switch {
		case !ok:
		case !haveAddrs:
			addrs, haveAddrs, woke = cur, true, false // the first good read is the reference
		case woke || routesChanged || !slices.Equal(cur, addrs):
			addrs, woke = cur, false
			if err := life.Safe("hostaddr.changed", func() { changed(slices.Clone(cur)) }); firstErr == nil {
				firstErr = err
			}
		}
		return time.Time{}
	})
	return firstErr
}

// usable reads the usable addresses, sorted.
func usable(list func() ([]Addr, error)) ([]Addr, bool) {
	all, err := list()
	if err != nil {
		return nil, false
	}
	out := slices.DeleteFunc(all, func(a Addr) bool { return !a.Usable() })
	slices.SortFunc(out, compareAddr)
	return slices.Compact(out), true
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
