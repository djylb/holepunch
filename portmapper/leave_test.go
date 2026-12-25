package portmapper

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// leaveEnv is claimEnv with a fake clock and an open lease whose renewal timer
// is set.
func leaveEnv(t *testing.T, req Request) (*fakeGW, *fakeIGD, *testMapper, *timeshim.Fake, *Lease) {
	t.Helper()
	gw, igd, fc := newFakeGW(t), newFakeIGD(t, svcIGD2), timeshim.NewFake(newsStart)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd, clk: fc})
	l, err := m.Open(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	waitPending(t, fc)
	return gw, igd, m, fc, l
}

// wantNoLeave checks that Leave fails, and does so again.
func wantNoLeave(t *testing.T, l *Lease, want error) {
	t.Helper()
	for range 2 {
		if c, err := l.Leave(); !errors.Is(err, want) || c != (Claim{}) {
			t.Fatalf("Leave() = %+v, %v; want %v", c, err, want)
		}
	}
}

// renewalHeld lets the renewal of a PCP lease start and returns once the
// gateway has its request. answer has the gateway act on it.
func renewalHeld(t *testing.T, gw *fakeGW, fc *timeshim.Fake) (answer func()) {
	t.Helper()
	gw.set(func(f *fakeGW) { f.holdPCP, f.natExtQueries = true, 0 })
	fc.Advance(5 * time.Minute) // half the lease of web
	testkit.WaitFor(t, "the renewal", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.held) > 0
	})
	return func() {
		c := listenLoopback(t)
		if _, err := c.WriteToUDPAddrPort(buildNATPMPExternal(), netip.AddrPortFrom(loopback, gw.port)); err != nil {
			t.Error(err)
		}
	}
}

// TestLeave: the opening stays without anything sent or left running, and
// another Mapper takes it over with the same external port.
func TestLeave(t *testing.T) {
	for _, method := range preference {
		t.Run(string(method), func(t *testing.T) {
			gw, igd, fc := newFakeGW(t), newFakeIGD(t, svcIGD2), timeshim.NewFake(newsStart)
			gw.set(func(f *fakeGW) { f.taken = map[uint16]bool{80: true} })
			igd.set(func(f *fakeIGD) { f.active[mappedPort{tcp, 80}] = upnpEntry{internal: "192.168.7.20:80", desc: "web"} })
			env, cfg := testEnv{gw: gw, igd: igd, clk: fc}, Config{AttemptTimeout: testkit.WaitBound(t)}
			first := newTestMapper(t, cfg, env)
			req := web(false, method)
			l, err := first.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			waitPending(t, fc)
			asked := gw.counts()
			adds, renews, deletes, active := igd.counts()
			info, _ := l.Info()
			c, err := l.Leave()
			if err != nil || c != l.Claim() || c.Method != method || c.External != info.External || c.External.Port() == 80 {
				t.Fatalf("Leave() = %+v, %v; Info() = %+v", c, err, info)
			}
			if n := fc.Pending(); n != 0 {
				t.Errorf("%d timers left", n)
			}
			if first.holds(c) {
				t.Error("the Mapper still holds it")
			}
			if again, err := l.Leave(); err != nil || again != c {
				t.Errorf("second Leave() = %+v, %v", again, err)
			}
			if err := l.Close(); err != nil {
				t.Errorf("Close() after Leave = %v", err)
			}
			if again, err := l.Leave(); err != nil || again != c {
				t.Errorf("Leave() after both = %+v, %v", again, err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			if s := first.g.Stats(); s.Running != 0 || s.Leaked != 0 {
				t.Errorf("group after Close: %+v", s)
			}
			fc.Advance(9 * time.Minute)
			a, r, d, n := igd.counts()
			if gw.counts() != asked || a != adds || r != renews || d != deletes || n != active {
				t.Fatalf("asked of the gateway: %+v, then %+v; UPnP %d %d %d %d", asked, gw.counts(), a, r, d, n)
			}

			second := newTestMapper(t, cfg, env)
			req.Claim = c
			l, err = second.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if l.Claim() != c {
				t.Errorf("taken over as %+v, want %+v", l.Claim(), c)
			}
			got := gw.counts()
			a, r, _, _ = igd.counts()
			if got.pcpCreates != asked.pcpCreates || got.natCreates != asked.natCreates || a != adds || got.pcpRenews+got.natRenews+r != 1 {
				t.Errorf("gateway: %+v, UPnP %d added, %d renewed", got, a, r)
			}
			if err := second.Close(); err != nil {
				t.Fatal(err)
			}
			if _, _, _, active := igd.counts(); gw.active() != 0 || active != 1 {
				t.Errorf("%d and %d open", gw.active(), active)
			}
		})
	}
}

// TestLeaveRenewalAnswered: the Claim has the outcome of the renewal under
// way, here another port from a gateway that restarted.
func TestLeaveRenewalAnswered(t *testing.T) {
	gw, _, _, fc, l := leaveEnv(t, web(false, protocol.PortMapPCP))
	gw.restart()
	gw.set(func(f *fakeGW) { f.taken = map[uint16]bool{80: true} })
	answer := renewalHeld(t, gw, fc)
	go func() {
		<-l.leaving
		answer()
	}()
	c, err := l.leaveWithin(testkit.WaitBound(t), testkit.WaitBound(t))
	if err != nil {
		t.Fatal(err)
	}
	gw.set(func(f *fakeGW) {
		e := f.pcpActive[mappedPort{tcp, 80}]
		if len(f.pcpActive) != 1 || c.External.Port() != e.ext || c.Nonce != e.nonce || e.ext == 80 {
			t.Errorf("Claim %+v, the gateway has %+v", c, f.pcpActive)
		}
	})
}

// TestLeaveRenewalUnanswered: a renewal in place that gets no answer changes
// nothing about what the opening is known by.
func TestLeaveRenewalUnanswered(t *testing.T) {
	for _, closing := range []bool{false, true} {
		gw, _, m, fc, l := leaveEnv(t, web(false, protocol.PortMapPCP))
		want := l.Claim()
		renewalHeld(t, gw, fc)
		var wait time.Duration
		var closed sync.WaitGroup
		if closing { // Mapper.Close ends the wait, and Leave was first
			wait = testkit.WaitBound(t)
			closed.Go(func() {
				<-l.leaving
				if err := m.Close(); err != nil {
					t.Errorf("Mapper.Close() = %v", err)
				}
			})
		}
		c, err := l.leaveWithin(wait, testkit.WaitBound(t))
		closed.Wait()
		if err != nil || c != want || gw.active() != 1 {
			t.Errorf("Leave() = %+v, %v; want %+v; %d open", c, err, want, gw.active())
		}
	}
}

// TestLeaveReplacementUnfinished: while another opening is being made nobody
// knows what the gateway will have.
func TestLeaveReplacementUnfinished(t *testing.T) {
	port := mappedPort{tcp, 80}
	other := upnpEntry{internal: "192.168.7.20:80", desc: "web"}
	_, igd, _, fc, l := leaveEnv(t, web(false, protocol.PortMapUPnP))
	igd.set(func(f *fakeIGD) { f.active[port], f.hangAdds = other, true })
	fc.Advance(5 * time.Minute)
	testkit.WaitFor(t, "the request for another port", func() bool {
		igd.mu.Lock()
		defer igd.mu.Unlock()
		return igd.hanging > 0
	})
	if c, err := l.leaveWithin(0, testkit.WaitBound(t)); !errors.Is(err, errNoOpening) || c != (Claim{}) {
		t.Fatalf("Leave() = %+v, %v", c, err)
	}
	wantNoLeave(t, l, errNoOpening)
	if err := l.Close(); err == nil {
		t.Error("Close() deleted what is somebody else's")
	}
	igd.set(func(f *fakeIGD) {
		if len(f.active) != 1 || f.active[port] != other {
			t.Errorf("left: %v", f.active)
		}
	})
}

// TestLeaveLost: a lost opening cannot be left, and Close or Mapper.Close
// still deletes what the gateway may have of it.
func TestLeaveLost(t *testing.T) {
	for _, byMapper := range []bool{false, true} {
		gw := newFakeGW(t)
		mc := newMachine()
		m := newTestMapper(t, Config{AttemptTimeout: 100 * time.Millisecond}, testEnv{gw: gw, clk: elapsedClock(mc)})
		l, err := m.Open(t.Context(), web(false, protocol.PortMapPCP))
		if err != nil {
			t.Fatal(err)
		}
		_, changed := l.Info()
		mc.armed(t)
		mc.sleep(time.Hour)
		if !byMapper { // otherwise the renewals have not noticed yet
			gw.set(func(f *fakeGW) { f.pcpMode = serveSilent })
			mc.Advance(time.Minute)
			waitChanged(t, changed)
			gw.set(func(f *fakeGW) { f.pcpMode = serveOK })
		}
		wantNoLeave(t, l, errNoOpening)
		if gw.active() != 1 {
			t.Fatalf("%d open after Leave", gw.active())
		}
		if byMapper {
			err = m.Close()
		} else {
			err = l.Close()
		}
		if err != nil || gw.active() != 0 {
			t.Errorf("Close() = %v, %d left", err, gw.active())
		}
		wantNoLeave(t, l, net.ErrClosed)
	}
}

// TestLeaveClosed: what Close deleted cannot be left.
func TestLeaveClosed(t *testing.T) {
	for _, byMapper := range []bool{false, true} {
		gw, _, m, _, l := leaveEnv(t, web(false, protocol.PortMapPCP))
		if byMapper {
			_ = m.Close()
		} else {
			_ = l.Close()
		}
		wantNoLeave(t, l, net.ErrClosed)
		if gw.active() != 0 {
			t.Error("left open")
		}
	}
}

// TestConcurrentLeaveAndClose: every call agrees on whether the opening stays.
func TestConcurrentLeaveAndClose(t *testing.T) {
	for range 30 {
		gw, _, m, _, l := leaveEnv(t, web(false, protocol.PortMapPCP))
		var wg sync.WaitGroup
		claims, errs := make([]Claim, 3), make([]error, 3)
		start := make(chan struct{})
		for i := range claims {
			wg.Go(func() {
				<-start
				claims[i], errs[i] = l.Leave()
			})
		}
		for _, end := range []func() error{l.Close, l.Close, m.Close} {
			wg.Go(func() {
				<-start
				if err := end(); err != nil {
					t.Errorf("Close() = %v", err)
				}
			})
		}
		close(start)
		wg.Wait()
		for i, err := range errs {
			stays := err == nil && claims[i] == l.Claim() && gw.active() == 1
			gone := errors.Is(err, net.ErrClosed) && claims[i] == (Claim{}) && gw.active() == 0
			if !stays && !gone {
				t.Fatalf("Leave() = %+v, %v; %d open", claims[i], err, gw.active())
			}
		}
	}
}
