package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// errUserPanic is the value user code panics with in the user-code faults.
var errUserPanic = errors.New("e2e: user code panic")

// userFault is one case of the fault matrix's user-code row: user code or a
// user implementation panics; the result must not change (the Clock, which every
// wait of the session reads, may turn it into internal) and the panic is
// counted.
type userFault struct {
	name   string
	client func(sides [2]*side, spec *sessionSpec, n *atomic.Int32)
	// allowInternal accepts internal instead of success.
	allowInternal bool
	// profiles are the two sides' NATs (nil: PRC).
	profiles [2]func() nattest.NATConfig
	// quiet silences the peers as in the fault matrix, so that a later
	// round runs.
	quiet silence
	// count reports the panics the library counted.
	count func(r *run) int
	// check adds an assertion.
	check func(r *run) error
}

// clientPanics is the initiator's Counters.CallbackPanics.
func clientPanics(r *run) int { return r.out[observed].diag.Counters.CallbackPanics }

// panicMapper is a PortMapper that panics.
type panicMapper struct{ n *atomic.Int32 }

func (m panicMapper) Map(context.Context, net.PacketConn, protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	m.n.Add(1)
	panic(errUserPanic)
}

// clockPanicCall is the call of Now that panics: well into the session.
const clockPanicCall = 40

// nthNowPanics returns the system clock, except that its nth call of Now
// panics once, counted in n.
func nthNowPanics(nth int32, n *atomic.Int32) timeshim.Clock {
	var seen atomic.Int32
	return testkit.PanicClock{Clock: timeshim.Real, Panic: func(method string) any {
		if method != "Now" || seen.Add(1) != nth {
			return nil
		}
		n.Add(1)
		return errUserPanic
	}}
}

func userFaults() []userFault {
	return []userFault{
		{name: "client_on_progress", count: clientPanics, client: func(_ [2]*side, spec *sessionSpec, n *atomic.Int32) {
			spec.onProgress[observed] = func(protocol.Progress) { n.Add(1); panic(errUserPanic) }
		}},
		{name: "client_network", count: clientPanics, profiles: [2]func() nattest.NATConfig{profSYMSEQ, profFC},
			client: func(sides [2]*side, _ *sessionSpec, n *atomic.Int32) {
				// The second socket of the session, which a client behind an
				// endpoint-dependent NAT opens while probing: that bind fails,
				// the session goes on.
				calls := new(atomic.Int32)
				f := func(string) {
					if calls.Add(1) == 2 {
						n.Add(1)
						panic(errUserPanic)
					}
				}
				sides[observed].net.listen.Store(&f)
			}},
		{name: "client_port_mapper", count: clientPanics, client: func(sides [2]*side, _ *sessionSpec, n *atomic.Int32) {
			sides[observed].pm = panicMapper{n: n}
		}},
		{name: "client_hop_limiter", quiet: silenceRound1, count: func(r *run) int {
			return r.out[0].diag.Counters.CallbackPanics + r.out[1].diag.Counters.CallbackPanics
		}, client: func(sides [2]*side, _ *sessionSpec, n *atomic.Int32) {
			// Round 2 of the easy ladder has a low-TTL receiver; round 1 is
			// silenced so that it runs.
			f := func(hops int) {
				if hops > 0 {
					n.Add(1)
					panic(errUserPanic)
				}
			}
			for _, s := range sides {
				s.net.hop.Store(&f)
			}
		}, check: func(r *run) error {
			for i := range 2 {
				if slices.Contains(r.out[i].diag.Warn, protocol.WarnLowTTLUnsupported) {
					return nil
				}
			}
			return fmt.Errorf("no side warns %s after a HopLimiter panic", protocol.WarnLowTTLUnsupported)
		}},
		{name: "client_clock", allowInternal: true, client: func(_ [2]*side, spec *sessionSpec, n *atomic.Int32) {
			spec.clock[observed] = nthNowPanics(clockPanicCall, n)
		}},
	}
}

// runUserFault runs one user-code case and returns its violations.
func runUserFault(t *testing.T, uf userFault, seed int64) []string {
	t.Helper()
	fired := new(atomic.Int32)
	w := newWorld(t, worldConfig{seed: seed})
	var sides [2]*side
	for i := range sides {
		prof := profPRC
		if uf.profiles[i] != nil {
			prof = uf.profiles[i]
		}
		sides[i] = w.behind([]nattest.NATConfig{prof()})
	}
	var spec sessionSpec
	if uf.client != nil {
		uf.client(sides, &spec, fired)
	}
	h := newCellHelpers()
	spec.prepare = func(r *run) { silencePeers(r, sides, uf.quiet, h) }
	r := newRun(w, sides, spec)
	r.execute()
	var v []string
	add := func(format string, args ...any) { v = append(v, fmt.Sprintf(format, args...)) }
	if !h.end(scaled(helperJoin)) {
		add("the cell's helper goroutines did not end within %v", scaled(helperJoin))
	}
	for _, s := range sides {
		s.net.dropFrom(nil)
	}
	internal := uf.allowInternal && r.out[observed].reason() == protocol.ReasonInternal
	for i := range 2 {
		got := r.out[i].reason()
		switch {
		case got == "", internal && i == observed:
		case internal:
			// the peer of a side that failed fails too, by the server's notice
		default:
			add("%s: outcome %q (%v), want success", roles[i], got, r.out[i].err)
		}
	}
	if uf.check != nil && r.out[0].ok() && r.out[1].ok() {
		if err := uf.check(r); err != nil {
			add("%v", err)
		}
	}
	cr := &cellRun{c: &cell{name: "user/" + uf.name, class: classMust}, seed: seed, w: w, sides: sides, r: r}
	cr.measure()
	v = append(v, cr.checkResources()...)
	if err := w.close(); err != nil {
		add("world close: %v", err)
	}
	if n := fired.Load(); n == 0 {
		add("the user code never ran")
	} else if uf.count != nil && uf.count(r) == 0 {
		add("%d panics, none counted", n)
	}
	if len(v) > 0 {
		v = append(v, cr.dumpNote(t, v, "user"))
	}
	return v
}

// TestFaultUserCode exercises client callbacks and injected dependencies
// while the paired endpoints probe and hand over their sockets.
func TestFaultUserCode(t *testing.T) {
	t.Run("cells", func(t *testing.T) {
		for _, uf := range userFaults() {
			name := "user/" + uf.name
			if !suite().selected("fault/" + name) {
				continue
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				release := acquireSlot()
				defer release()
				synctest.Test(t, func(t *testing.T) {
					seed := cellSeed("fault/"+name, 0)
					for _, p := range runUserFault(t, uf, seed) {
						t.Errorf("seed %d: %s", seed, p)
					}
				})
			})
		}
	})
	goroutines.VerifyNone(t)
}

// TestFaultPairAdmissionPanic checks the disclosure boundary on both links.
func TestFaultPairAdmissionPanic(t *testing.T) {
	var calls atomic.Int32
	w := newWorld(t, worldConfig{admission: holepunch.PolicyFuncs{
		Pair: func(context.Context, holepunch.PeerID, holepunch.PeerID) error {
			calls.Add(1)
			panic(errUserPanic)
		},
	}})
	t.Cleanup(func() {
		if err := w.close(); err != nil {
			t.Error(err)
		}
	})
	sides := [2]*side{
		w.behind([]nattest.NATConfig{profPRC()}),
		w.behind([]nattest.NATConfig{profPRC()}),
	}
	r := newRun(w, sides, sessionSpec{})
	r.execute()
	t.Cleanup(func() {
		if err := r.closeSessions(); err != nil {
			t.Error(err)
		}
	})
	if n := calls.Load(); n != 1 {
		t.Errorf("AllowPair ran %d times", n)
	}
	if _, ok := errors.AsType[*holepunch.PanicError](r.pairErr); !ok || !errors.Is(r.pairErr, holepunch.ErrDenied) || !errors.Is(r.pairErr, errUserPanic) {
		t.Errorf("Pair returned %v, want a denial carrying the recovered panic", r.pairErr)
	}
	for i, o := range r.out {
		if o.ok() || errors.Is(o.err, errUserPanic) || r.taps[i].frames.Load() != 0 || o.host.SocketsOpened != 0 {
			t.Errorf("%s: err %v, %d control frames, %d UDP sockets", roles[i], o.err, r.taps[i].frames.Load(), o.host.SocketsOpened)
		}
		if o.inflight != 0 || o.closes != 1 {
			t.Errorf("%s: %d reads in flight, %d closes", roles[i], o.inflight, o.closes)
		}
	}
}
