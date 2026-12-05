package hostaddr

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/netmon"
)

// TestWatch: Watch reports a change of the usable addresses once, ignores
// down and loopback addresses and failed reads, and returns when ctx ends.
func TestWatch(t *testing.T) { synctest.Test(t, checkWatch) }

func checkWatch(t *testing.T) {
	lan := Addr{Prefix: netip.MustParsePrefix("192.168.1.10/24"), Interface: "eth0", Up: true, Kind: LAN}
	lo := Addr{Prefix: netip.MustParsePrefix("127.0.0.1/8"), Interface: "lo", Up: true, Kind: Loopback}
	down := Addr{Prefix: netip.MustParsePrefix("10.0.0.2/24"), Interface: "eth1", Kind: LAN}
	wifi := Addr{Prefix: netip.MustParsePrefix("192.168.8.20/24"), Interface: "wlan0", Up: true, Kind: LAN}
	reads := []func() ([]Addr, error){
		func() ([]Addr, error) { return []Addr{lan, lo}, nil },
		func() ([]Addr, error) { return []Addr{lo, lan, down}, nil }, // unchanged
		func() ([]Addr, error) { return nil, errors.New("busy") },    // skipped
		func() ([]Addr, error) { return []Addr{wifi, lan}, nil },     // changed
	}
	var (
		mu sync.Mutex
		n  int
	)
	list := func() ([]Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		i := min(n, len(reads)-1)
		n++
		return reads[i]()
	}
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan []Addr, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := watch(ctx, pollOnly, list, noRoutes, func(a []Addr) { got <- a }); err != nil {
			t.Error(err)
		}
	}()
	select {
	case a := <-got:
		if len(a) != 2 || a[0] != lan || a[1] != wifi {
			t.Fatalf("changed %v", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no change reported")
	}
	time.Sleep(20 * time.Millisecond) // the last read repeats: no further report
	cancel()
	<-done
	if len(got) != 0 {
		t.Fatalf("reported again: %v", <-got)
	}
}

func TestWatchAfterPanic(t *testing.T) { synctest.Test(t, checkWatchAfterPanic) }

func checkWatchAfterPanic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	n := 0
	reports := 0
	err := watch(ctx, pollOnly, func() ([]Addr, error) {
		n++
		if n%2 == 1 {
			return nil, nil
		}
		return []Addr{{Prefix: netip.PrefixFrom(netip.IPv4Unspecified().Next(), 32), Interface: "test", Up: true, Kind: LAN}}, nil
	}, noRoutes, func([]Addr) {
		reports++
		if reports == 1 {
			panic("notification failed")
		}
		cancel()
	})
	if err == nil {
		t.Fatal("missing notification error")
	}
	if reports != 2 {
		t.Fatalf("got %d notifications", reports)
	}
}

// pollOnly drives watch by a fast poll alone, without the host's
// notifications.
var pollOnly = netmon.WatchOptions{
	Poll:      time.Millisecond,
	Subscribe: func(chan<- struct{}, netmon.NotifyOptions) (func(), error) { return func() {}, nil },
}

func noRoutes() ([]netmon.DefaultRoute, error) { return nil, nil }

func TestWatchRouteChange(t *testing.T) { synctest.Test(t, checkWatchRouteChange) }

func checkWatchRouteChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	gw := netip.IPv4Unspecified().Next()
	reads, notifications := 0, 0
	route := func(gw netip.Addr) []netmon.DefaultRoute {
		return []netmon.DefaultRoute{{Gateway: gw, Interface: "eth0", InterfaceIndex: 2}}
	}
	err := watch(ctx, pollOnly, func() ([]Addr, error) { return nil, nil }, func() ([]netmon.DefaultRoute, error) {
		reads++
		switch reads {
		case 1, 3:
			return route(gw), nil
		case 2:
			return nil, errors.New("transient failure")
		default:
			return route(gw.Next()), nil
		}
	}, func([]Addr) { notifications++; cancel() })
	if err != nil || notifications != 1 || reads != 4 {
		t.Fatalf("reads %d, notifications %d, error %v", reads, notifications, err)
	}
}
