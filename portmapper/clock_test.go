package portmapper

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// machine is the clock of a computer: its timers and Local stand still while
// it sleeps, Elapsed does not, and Now follows a wall clock that can be set.
type machine struct {
	*testkit.StepClock
	slept atomic.Int64
}

func newMachine() *machine { return &machine{StepClock: testkit.NewStepClock(newsStart)} }

func (c *machine) Local() time.Time { return c.Fake.Now() }

func (c *machine) Elapsed() (time.Duration, bool) {
	return c.Fake.Now().Sub(newsStart) + time.Duration(c.slept.Load()), true
}

func (c *machine) sleep(d time.Duration) {
	c.slept.Add(int64(d))
	c.Step(d)
}

// armed waits until the renewals have set their timer, which is due within the
// minute that a sleep may go unnoticed.
func (c *machine) armed(t *testing.T) {
	t.Helper()
	waitPending(t, c.Fake)
}

// TestSleep: after the machine slept past the end of a lease, the opening is
// made again within a minute, and the time asleep does not look like a restart
// of the gateway.
func TestSleep(t *testing.T) {
	for _, method := range preference[:2] {
		t.Run(string(method), func(t *testing.T) {
			mc := newMachine()
			gw := newFakeGW(t)
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: elapsedClock(mc)})
			l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Policy: policy(0, method)})
			if err != nil {
				t.Fatal(err)
			}
			info, changed := l.Info()
			mc.armed(t)
			mc.sleep(2 * time.Hour)
			gw.set(func(f *fakeGW) { clear(f.pcpActive); clear(f.natActive) })
			mc.Advance(time.Minute)
			testkit.WaitFor(t, "the opening made again", func() bool { return gw.active() == 1 })

			// The next one is due half an hour from then, and nothing before.
			mc.armed(t) // when all of its requests are done
			created := gw.counts()
			for range 29 {
				mc.Advance(time.Minute)
				mc.armed(t)
			}
			if got := gw.counts(); got.pcpRenews+got.natRenews != 0 || got.received != created.received {
				t.Errorf("asked again: %+v, then %+v", created, got)
			}
			mc.Advance(time.Minute)
			testkit.WaitFor(t, "the renewal", func() bool { got := gw.counts(); return got.pcpRenews+got.natRenews == 1 })
			select {
			case <-changed:
				now, _ := l.Info()
				t.Errorf("Info() = %+v, before %+v", now, info)
			default:
			}
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			if n := mc.Pending(); n != 0 {
				t.Errorf("%d timers without a lease", n)
			}
		})
	}
}

// TestSleepGatewayGone: the loss is told when the gateway does not answer
// after the sleep, and the opening comes back with the gateway.
func TestSleepGatewayGone(t *testing.T) {
	mc := newMachine()
	gw := newFakeGW(t)
	m := newTestMapper(t, Config{AttemptTimeout: 100 * time.Millisecond}, testEnv{gw: gw, clk: elapsedClock(mc)})
	l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Policy: policy(0, protocol.PortMapPCP)})
	if err != nil {
		t.Fatal(err)
	}
	_, changed := l.Info()
	mc.armed(t)
	gw.set(func(f *fakeGW) { f.pcpMode = serveSilent })
	mc.sleep(2 * time.Hour)
	mc.Advance(time.Minute)
	waitChanged(t, changed)
	info, changed := l.Info()
	if info.External.IsValid() {
		t.Fatalf("Info() = %+v", info)
	}
	mc.armed(t)
	gw.set(func(f *fakeGW) { f.pcpMode = serveOK })
	mc.Advance(checkRetry)
	waitChanged(t, changed)
	if info, _ = l.Info(); !info.External.IsValid() {
		t.Errorf("Info() = %+v", info)
	}
}

// TestSleepShort: a machine that wakes up shortly before the end of a lease
// and does not reach the gateway at first tries again before that end is long
// past.
func TestSleepShort(t *testing.T) {
	mc := newMachine()
	gw := newFakeGW(t)
	m := newTestMapper(t, Config{AttemptTimeout: 100 * time.Millisecond}, testEnv{gw: gw, clk: elapsedClock(mc)})
	l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Policy: policy(0, protocol.PortMapPCP)})
	if err != nil {
		t.Fatal(err)
	}
	_, changed := l.Info()
	gw.set(func(f *fakeGW) { f.pcpMode = serveSilent })
	mc.armed(t)
	mc.sleep(57 * time.Minute)
	mc.Advance(time.Minute) // two minutes are left
	testkit.WaitFor(t, "the attempt", func() bool { return gw.counts().received > 1 })
	mc.armed(t)
	select {
	case <-changed:
		t.Error("lost before its time")
	default:
	}
	gw.set(func(f *fakeGW) { f.pcpMode = serveOK })
	for range 2 {
		mc.armed(t)
		mc.Advance(time.Minute)
	}
	testkit.WaitFor(t, "the renewal", func() bool { return gw.counts().pcpRenews == 1 })
}

// TestWallClockSet: setting the wall clock neither brings a renewal forward
// nor puts it off.
func TestWallClockSet(t *testing.T) {
	for name, step := range map[string]time.Duration{"forward": 100 * time.Hour, "back": -100 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			mc := newMachine()
			gw := newFakeGW(t)
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: elapsedClock(mc)})
			l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, 80), Policy: policy(0, protocol.PortMapPCP)})
			if err != nil {
				t.Fatal(err)
			}
			_, changed := l.Info()
			mc.armed(t)
			mc.Step(step)
			timeshim.Wake(m.clk)
			for range 29 {
				mc.Advance(time.Minute)
				mc.armed(t)
			}
			if got := gw.counts(); got.received != 1 {
				t.Errorf("asked again: %+v", got)
			}
			mc.Advance(time.Minute)
			testkit.WaitFor(t, "the renewal", func() bool { return gw.counts().pcpRenews == 1 })
			select {
			case <-changed:
				t.Error("changed")
			default:
			}
		})
	}
}

// TestSleepManyLeases: the leases that are late together do not all ask at
// once.
func TestSleepManyLeases(t *testing.T) {
	const leases = 40
	fc := timeshim.NewFake(newsStart) // counts the timers of each
	gw := newFakeGW(t)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: fc})
	for i := range leases {
		if _, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(loopback, uint16(1000+i)), Policy: policy(0, protocol.PortMapPCP)}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), testkit.WaitBound(t))
	defer cancel()
	if err := fc.WaitPending(ctx, leases); err != nil {
		t.Fatal(err)
	}
	fc.Advance(2 * time.Hour)
	woke := fc.Now()
	testkit.WaitFor(t, "the renewals", func() bool {
		if gw.counts().pcpRenews >= leases {
			return true
		}
		fc.Advance(maxSpread / 100)
		return false
	})
	if !fc.Now().After(woke) {
		t.Error("all at once")
	}
}

// TestWakeOnNetworkChange: a machine that wakes up and finds its network again
// does not wait for the minute.
func TestWakeOnNetworkChange(t *testing.T) {
	mc := newMachine()
	n, m, _ := newLAN(t)
	m.clk = elapsedClock(mc)
	gw := n.gateways[gwA]
	gw.use(m.clk)
	if _, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(hostA, 80), Policy: policy(0, protocol.PortMapPCP)}); err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the listeners", func() bool { return n.ear(announcePort) != nil })
	mc.armed(t)
	mc.sleep(2 * time.Hour)
	n.move(hostA, gwA) // the same as before
	testkit.WaitFor(t, "the renewal", func() bool {
		mc.Advance(0)
		return gw.counts().pcpRenews == 1
	})
}
