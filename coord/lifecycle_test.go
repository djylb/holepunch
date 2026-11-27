package coord

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord/internal/simclient"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// TestHappyPath runs a session from createSession to a confirmed success.
func TestHappyPath(t *testing.T) {
	r := newRig(t)
	p := r.pair(sessionOptions{Labels: map[string]string{"k": "v"}})
	gos := p.punching()
	for i := range 2 {
		if gos[i].Round != 1 || gos[i].Plan != nil {
			t.Fatalf("go %d: %+v", i, gos[i])
		}
	}
	p.confirm(0, 1)
	p.confirm(1, 1)
	p.succeed(0, 1)
	p.succeed(1, 1)
	res := r.wait(p.s)
	if res.Outcome != outcomeSucceeded || res.Reason != "" || res.Confirmed != [2]bool{true, true} {
		t.Fatalf("result %+v", res)
	}
	if res.Winner == nil || res.Winner.Round != 1 || res.Labels["k"] != "v" || res.Winner.Path[0] == nil {
		t.Fatalf("winner %+v labels %v", res.Winner, res.Labels)
	}
	for i := range 2 {
		expectEOF(t, p.cl[i])
	}
	if got := <-r.results; got.SessionID != p.s.ID() {
		t.Fatalf("OnResult %+v", got)
	}
	if r.c.Len() != 0 || r.c.Stats().ActiveByKey != 0 {
		t.Fatalf("Len %d stats %+v", r.c.Len(), r.c.Stats())
	}
	if len(res.Rounds) != 1 || res.Rounds[0].Class != plan.RoundConfirmed || res.Rounds[0].Granted[0] == 0 {
		t.Fatalf("rounds %+v", res.Rounds)
	}
	if res.Clients[0] == nil || !res.Clients[0].OK || res.Timing.FirstGo.IsZero() || res.Timing.Summary.IsZero() {
		t.Fatalf("clients %+v timings %+v", res.Clients, res.Timing)
	}
	if !errors.Is(context.Cause(p.s.Context()), errSessionDone) {
		t.Fatalf("cause %v", context.Cause(p.s.Context()))
	}
	st := r.c.Stats()
	if st.SessionsTotal != 1 || st.ByOutcome[0] != 1 || st.ConfirmAtRound[1] != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// TestAttachOrderIndependent: either side may attach first, and the first
// side's early report is kept and used.
func TestAttachOrderIndependent(t *testing.T) {
	for _, first := range []int{0, 1} {
		r := newRig(t)
		s := r.session(sessionOptions{})
		p := &pair{r: r, s: s}
		p.cl[first] = r.attach(s, roleOf(first))
		p.starts[first] = expect[protocol.PunchStart](t, p.cl[first])
		if snap := s.Snapshot(); snap.State != stateBinding {
			t.Fatalf("state %s", snap.State)
		}
		if p.starts[first].Timeouts.SummaryWaitMs < 15000 {
			t.Fatalf("summary_wait_ms %d", p.starts[first].Timeouts.SummaryWaitMs)
		}
		p.report(first)
		testkit.WaitFor(t, "early report", func() bool { return s.Snapshot().Reported[first] })
		second := 1 - first
		p.cl[second] = r.attach(s, roleOf(second))
		p.starts[second] = expect[protocol.PunchStart](t, p.cl[second])
		if got := p.starts[second].Timeouts.SummaryWaitMs; got != 5000 {
			t.Fatalf("second summary_wait_ms %d", got)
		}
		p.report(second)
		for i := range 2 {
			sum := expect[protocol.ProbeSummary](t, p.cl[i])
			send(t, p.cl[i], simclient.Ready(sum, roleOf(i), 1))
		}
		for i := range 2 {
			expect[protocol.PunchGo](t, p.cl[i])
		}
		p.state(statePunching)
		p.s.Abort(protocol.ReasonCanceled, "test")
		if res := r.wait(s); res.Reason != protocol.ReasonCanceled || res.Outcome != outcomeAborted {
			t.Fatalf("result %+v", res)
		}
	}
}

// TestAttachErrors: every refusal leaves the connection with the caller,
// unread and unwritten.
func TestAttachErrors(t *testing.T) {
	r := newRig(t)
	s := r.session(sessionOptions{})
	srv, cli := net.Pipe()
	defer func() { _ = srv.Close() }()
	defer func() { _ = cli.Close() }()
	for _, tc := range []struct {
		role protocol.Role
		sig  holepunch.Signal
		want error
	}{
		{protocol.RoleServer, holepunch.StreamSignal(srv), errInvalidRole},
		{protocol.RoleInitiator, nil, errInvalidConn},
	} {
		if err := s.bindSignal(tc.role, tc.sig); !errors.Is(err, tc.want) {
			t.Errorf("bind: %v, want %v", err, tc.want)
		}
	}
	if snap := s.Snapshot(); snap.State != stateCreated || snap.Attached != [2]bool{} {
		t.Fatalf("state changed: %+v", snap)
	}
	// The caller still owns the connection: it works both ways.
	go func() { _, _ = cli.Write([]byte("x")) }()
	buf := make([]byte, 1)
	if _, err := srv.Read(buf); err != nil {
		t.Fatalf("conn unusable: %v", err)
	}

	// Different signals can bind each role once.
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if err := s.bindSignal(protocol.RoleInitiator, holepunch.StreamSignal(a)); err != nil {
		t.Fatal(err)
	}
	c, d := net.Pipe()
	defer func() { _ = d.Close() }()
	if err := s.bindSignal(protocol.RoleInitiator, holepunch.StreamSignal(c)); !errors.Is(err, errAlreadyAttached) {
		t.Fatalf("second initiator: %v", err)
	}
	c2, _ := netPipe(t)
	if err := s.bindSignal(protocol.RoleResponder, holepunch.StreamSignal(c2)); err != nil {
		t.Fatal(err)
	}
	s.Abort("bogus", "")
	if res := r.wait(s); res.Reason != protocol.ReasonCanceled {
		t.Fatalf("unknown code: %+v", res)
	}
}

// TestAttachAfterClose: a session that ended refuses Attach and does not
// take the connection.
func TestAttachAfterClose(t *testing.T) {
	r := newRig(t)
	s := r.session(sessionOptions{})
	r.clk.Advance(defBindTimeout)
	res := r.wait(s)
	if res.Reason != protocol.ReasonPeerOffline || res.Detail != detailJoinTimeout || res.FailedRole != "" {
		t.Fatalf("result %+v", res)
	}
	srv, cli := net.Pipe()
	defer func() { _ = cli.Close() }()
	defer func() { _ = srv.Close() }()
	if err := s.bindSignal(protocol.RoleInitiator, holepunch.StreamSignal(srv)); !errors.Is(err, errSessionDone) {
		t.Fatalf("attach: %v", err)
	}
	if err := r.c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.bindSignal(protocol.RoleInitiator, holepunch.StreamSignal(srv)); !errors.Is(err, errSessionDone) && !errors.Is(err, holepunch.ErrClosed) {
		t.Fatalf("attach after close: %v", err)
	}
	if _, err := r.c.createSession(sessionOptions{}); !errors.Is(err, holepunch.ErrClosed) {
		t.Fatalf("createSession after close: %v", err)
	}
}

// TestSucceededReleasesImmediately: two confirmations and two punch_result
// frames end the session at once; two confirmations alone end it after
// ResultGrace.
func TestSucceededReleasesImmediately(t *testing.T) {
	r := newRig(t)
	p := r.pair(sessionOptions{})
	p.punching()
	p.confirm(0, 1)
	p.confirm(1, 1)
	p.state(stateConfirming)
	testkit.WaitFor(t, "both confirmed", func() bool { return p.s.Snapshot().Confirmed == [2]bool{true, true} })
	r.clk.Advance(defResultGrace - time.Millisecond)
	select {
	case <-p.s.Done():
		t.Fatal("released before ResultGrace")
	default:
	}
	r.clk.Advance(time.Millisecond)
	res := r.wait(p.s)
	if res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{true, true} || contains(res.Warn, protocol.WarnPeerResultMissing) {
		t.Fatalf("result %+v", res)
	}
}

// TestConfirmLinger: one confirmation ends the session as a half-confirmed
// success after ConfirmLinger, at once when the other side's link drops, and
// a failure report of the other side does not change that.
func TestConfirmLinger(t *testing.T) {
	t.Run("linger", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		p.confirm(0, 1)
		p.state(stateConfirming)
		r.clk.Advance(3*time.Second - time.Millisecond)
		select {
		case <-p.s.Done():
			t.Fatal("ended before ConfirmLinger")
		default:
		}
		r.clk.Advance(time.Millisecond)
		res := r.wait(p.s)
		if res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{true, false} || !contains(res.Warn, protocol.WarnPeerResultMissing) {
			t.Fatalf("result %+v", res)
		}
		if r.c.Stats().HalfConfirmed != 1 {
			t.Fatalf("stats %+v", r.c.Stats())
		}
	})
	t.Run("unconfirmed drops", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		p.confirm(0, 1)
		p.state(stateConfirming)
		_ = p.cl[1].Close()
		res := r.wait(p.s)
		if res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{true, false} {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("unconfirmed fails", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		p.confirm(1, 1)
		p.state(stateConfirming)
		send(t, p.cl[0], simclient.Failure(p.s.ID(), protocol.RoleInitiator, protocol.ReasonHandoverTimeout, protocol.PhaseHandover))
		testkit.WaitFor(t, "final recorded", func() bool {
			p.s.mu.Lock()
			defer p.s.mu.Unlock()
			return p.s.st.confirm.finals[0] != nil
		})
		r.clk.Advance(3 * time.Second)
		res := r.wait(p.s)
		if res.Outcome != outcomeSucceeded || res.Clients[0] == nil || res.Clients[0].Reason != protocol.ReasonHandoverTimeout {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("negative linger", func(t *testing.T) {
		r := newRig(t, func(c *engineConfig) { c.TTL.ConfirmLinger = -1 })
		p := r.pair(sessionOptions{})
		p.punching()
		p.confirm(0, 1)
		if res := r.wait(p.s); res.Outcome != outcomeSucceeded {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("negative grace", func(t *testing.T) {
		r := newRig(t, func(c *engineConfig) { c.TTL.ResultGrace = -1 })
		p := r.pair(sessionOptions{})
		p.punching()
		p.confirm(0, 1)
		p.confirm(1, 1)
		if res := r.wait(p.s); res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{true, true} {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("punch_result confirms", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		p.succeed(0, 1)
		p.succeed(1, 1)
		if res := r.wait(p.s); res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{true, true} {
			t.Fatalf("result %+v", res)
		}
	})
}

func contains[T comparable](list []T, s T) bool {
	return slices.Contains(list, s)
}

// TestControlLossDuringPunching: a side that loses its link while punching
// does not abort the other side; a confirmation still succeeds, otherwise the
// round deadline ends the session with control_interrupted.
func TestControlLossDuringPunching(t *testing.T) {
	t.Run("confirm", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		_ = p.cl[0].Close()
		testkit.WaitFor(t, "gone", func() bool {
			return p.s.Snapshot().State == statePunching && func() bool {
				p.s.mu.Lock()
				defer p.s.mu.Unlock()
				return p.s.st.gone[0]
			}()
		})
		p.confirm(1, 1)
		p.state(stateConfirming)
		r.clk.Advance(3 * time.Second)
		res := r.wait(p.s)
		if res.Outcome != outcomeSucceeded || res.Confirmed != [2]bool{false, true} {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("deadline", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		_ = p.cl[0].Close()
		testkit.WaitFor(t, "gone", func() bool {
			p.s.mu.Lock()
			defer p.s.mu.Unlock()
			return p.s.st.gone[0]
		})
		r.clk.Advance(10 * time.Second)
		a := expectAbort(t, p.cl[1])
		if a.By != protocol.RoleInitiator || a.Reason != protocol.ReasonPeerOffline || a.Detail != detailControlInterrupted {
			t.Fatalf("abort %+v", a)
		}
		res := r.wait(p.s)
		if res.Reason != protocol.ReasonControlInterrupted || res.Outcome != outcomeAborted || res.FailedRole != protocol.RoleInitiator {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("both", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.punching()
		_ = p.cl[0].Close()
		_ = p.cl[1].Close()
		if res := r.wait(p.s); res.Reason != protocol.ReasonControlInterrupted {
			t.Fatalf("result %+v", res)
		}
	})
}

// TestClientFailureAbortsPeer: a client's punch_result{ok:false} aborts the
// other side with by = that side and its code.
func TestClientFailureAbortsPeer(t *testing.T) {
	for _, st := range []sessionStage{stateBinding, stateProbing, stateSummarized, statePunching} {
		t.Run(string(st), func(t *testing.T) {
			r := newRig(t)
			s := r.session(sessionOptions{})
			p := &pair{r: r, s: s}
			p.cl[1] = r.attach(s, protocol.RoleResponder)
			p.starts[1] = expect[protocol.PunchStart](t, p.cl[1])
			if st != stateBinding {
				p.cl[0] = r.attach(s, protocol.RoleInitiator)
				p.starts[0] = expect[protocol.PunchStart](t, p.cl[0])
			}
			switch st {
			case stateSummarized:
				p.summaries()
			case statePunching:
				p.punching()
			}
			send(t, p.cl[1], simclient.Failure(s.ID(), protocol.RoleResponder, protocol.ReasonProbeTimeout, protocol.PhaseProbing))
			if st != stateBinding {
				a := expectAbort(t, p.cl[0])
				if a.By != protocol.RoleResponder || a.Reason != protocol.ReasonProbeTimeout {
					t.Fatalf("abort %+v", a)
				}
			}
			res := r.wait(s)
			if res.Reason != protocol.ReasonProbeTimeout || res.FailedRole != protocol.RoleResponder || res.Outcome != outcomeFailed {
				t.Fatalf("result %+v", res)
			}
		})
	}
}

// TestEarlyReject: no shared family and a transport conflict end the session
// right after the second report, with punch_abort{by: server}.
func TestEarlyReject(t *testing.T) {
	t.Run("no common family", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.report(0)
		v6 := fam(1, simclient.OpenTraits)
		v6.Family = protocol.FamilyUDP6
		v6.Local = mustAP("[2001:db8::2]:5000")
		v6.Observed = []netip.AddrPort{mustAP("[2001:db8::2]:5000")}
		v6.Traits = simclient.OpenTraits(v6.Observed[0])
		v6.LocalAddrs = nil
		p.report(1, v6)
		for i := range 2 {
			a := expectAbort(t, p.cl[i])
			if a.By != protocol.RoleServer || a.Reason != protocol.ReasonNoCommonFamily {
				t.Fatalf("abort %+v", a)
			}
		}
		if res := r.wait(p.s); res.Reason != protocol.ReasonNoCommonFamily || res.Outcome != outcomeFailed {
			t.Fatalf("result %+v", res)
		}
	})
	t.Run("transport", func(t *testing.T) {
		r := newRig(t)
		p := r.pair(sessionOptions{})
		p.report(0)
		send(t, p.cl[1], simclient.Report(*p.starts[1], 5, "kcp", fam(1, simclient.OpenTraits)))
		for i := range 2 {
			if a := expectAbort(t, p.cl[i]); a.Reason != protocol.ReasonTransportMismatch {
				t.Fatalf("abort %+v", a)
			}
		}
		r.wait(p.s)
	})
	t.Run("fallback", func(t *testing.T) {
		r := newRig(t, func(c *engineConfig) { c.TransportFallback = "kcp" })
		p := r.pair(sessionOptions{})
		p.report(0)
		send(t, p.cl[1], simclient.Report(*p.starts[1], 5, "tcp", fam(1, simclient.OpenTraits)))
		sum := expect[protocol.ProbeSummary](t, p.cl[0])
		if sum.Transport.Mode != "kcp" {
			t.Fatalf("transport %+v", sum.Transport)
		}
		p.s.Abort(protocol.ReasonCanceled, "")
		r.wait(p.s)
	})
}

// TestCoordinatorClose: sessions before punching get
// punch_abort{server_shutdown}; punching ones only lose their links; a
// confirming one keeps its confirmation.
func TestCoordinatorClose(t *testing.T) {
	r := newRig(t)
	binding := r.session(sessionOptions{})
	cb := r.attach(binding, protocol.RoleInitiator)
	expect[protocol.PunchStart](t, cb)
	punching := r.pair(sessionOptions{})
	punching.punching()
	confirming := r.pair(sessionOptions{})
	confirming.punching()
	confirming.confirm(0, 1)
	confirming.state(stateConfirming)
	idle := r.session(sessionOptions{})

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := r.c.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	if a := expectAbort(t, cb); a.Reason != protocol.ReasonServerShutdown || a.By != protocol.RoleServer {
		t.Fatalf("abort %+v", a)
	}
	expectEOF(t, punching.cl[0])
	expectEOF(t, punching.cl[1])
	wg.Wait()
	if res := r.wait(binding); res.Reason != protocol.ReasonServerShutdown {
		t.Fatalf("binding %+v", res)
	}
	if res := r.wait(punching.s); res.Reason != protocol.ReasonServerShutdown {
		t.Fatalf("punching %+v", res)
	}
	if res := r.wait(confirming.s); res.Outcome != outcomeSucceeded {
		t.Fatalf("confirming %+v", res)
	}
	if res := r.wait(idle); res.Reason != protocol.ReasonServerShutdown {
		t.Fatalf("idle %+v", res)
	}
	if r.c.Len() != 0 {
		t.Fatalf("Len %d", r.c.Len())
	}
}

// TestCloseDeliversResults: Close returns only once the Results of the
// sessions it ended are delivered — OnResult has returned and EvClosed has
// reached the Observer.
func TestCloseDeliversResults(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var closedEvents atomic.Int32
	r := newRig(t, func(c *engineConfig) {
		c.OnResult = func(sessionResult) {
			close(entered)
			<-release
		}
		c.Observer = func(ev event) {
			if ev.Kind == evClosed {
				closedEvents.Add(1)
			}
		}
	})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free) // before the rig's Close, should the test fail early
	r.session(sessionOptions{})
	done := make(chan error, 1)
	go func() { done <- r.c.Close() }()
	<-entered
	select {
	case err := <-done:
		t.Fatalf("Close returned while OnResult runs: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	free()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := closedEvents.Load(); n != 1 {
		t.Fatalf("%d EvClosed delivered before Close returned", n)
	}
}

// TestParentCancel: the parent context's end aborts the session with
// canceled.
func TestParentCancel(t *testing.T) {
	r := newRig(t)
	parent, cancel := context.WithCancel(context.Background())
	p := r.pair(sessionOptions{Parent: parent})
	cancel()
	for i := range 2 {
		if a := expectAbort(t, p.cl[i]); a.Reason != protocol.ReasonCanceled {
			t.Fatalf("abort %+v", a)
		}
	}
	res := r.wait(p.s)
	if res.Reason != protocol.ReasonCanceled || !res.Retry.Retryable {
		t.Fatalf("result %+v", res)
	}
	if reasonOf(context.Cause(p.s.Context())) != protocol.ReasonCanceled {
		t.Fatalf("cause %v", context.Cause(p.s.Context()))
	}
	// A parent that is already done ends the session at once.
	done, cancel2 := context.WithCancel(context.Background())
	cancel2()
	s := r.session(sessionOptions{Parent: done})
	if res := r.wait(s); res.Reason != protocol.ReasonCanceled {
		t.Fatalf("result %+v", res)
	}
}

// TestConcurrentAbort: concurrent Abort and Close calls end the session once
// with the first code and OnResult runs once.
func TestConcurrentAbort(t *testing.T) {
	r := newRig(t)
	p := r.pair(sessionOptions{})
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			if i%10 == 0 {
				_ = r.c.Close()
				return
			}
			p.s.Abort(protocol.ReasonCanceled, "")
		})
	}
	wg.Wait()
	r.wait(p.s)
	n := 0
	for {
		select {
		case <-r.results:
			n++
			continue
		default:
		}
		break
	}
	if n != 1 {
		t.Fatalf("OnResult %d times", n)
	}
}

// TestProgressNeverDrivesState: progress stages named confirmed or
// handover_done do not confirm anything.
func TestProgressNeverDrivesState(t *testing.T) {
	r := newRig(t, func(c *engineConfig) { c.ObserveProgress = true })
	p := r.pair(sessionOptions{})
	p.punching()
	for i, stage := range []protocol.EventName{"confirmed", "handover_done"} {
		send(t, p.cl[0], &protocol.Progress{SessionID: p.s.ID(), Role: protocol.RoleInitiator, Seq: uint16(i + 1),
			Stage: stage, Status: protocol.StatusOK, Round: 1})
	}
	testkit.WaitFor(t, "timeline", func() bool { return p.s.Snapshot().LastStage[0] == "handover_done" })
	if snap := p.s.Snapshot(); snap.State != statePunching || snap.Confirmed != [2]bool{} {
		t.Fatalf("snapshot %+v", snap)
	}
	p.s.Abort(protocol.ReasonCanceled, "")
	res := r.wait(p.s)
	if len(res.Timeline) != 2 || res.Timeline[1].Stage != "handover_done" {
		t.Fatalf("timeline %+v", res.Timeline)
	}
	if len(r.waitEvents(evProgress, 2)) != 2 {
		t.Fatal("progress events")
	}
}

// TestSessionStartAndLookup covers the pre-generated starts and the index.
func TestSessionStartAndLookup(t *testing.T) {
	r := newRig(t)
	s := r.session(sessionOptions{SessionID: "abc-DEF_1", ClientKeys: [2]string{"vis", "prov"}})
	st := s.PunchStart(protocol.RoleResponder)
	if st.SessionID != "abc-DEF_1" || st.Role != protocol.RoleResponder || st.Token.IsZero() || st.Policy == nil {
		t.Fatalf("start %+v", st)
	}
	st.Policy.Budget.MaxPackets = 1 // a copy
	if s.PunchStart(protocol.RoleResponder).Policy.Budget.MaxPackets == 1 {
		t.Fatal("Start returned shared state")
	}
	if s.PunchStart("x").SessionID != "" {
		t.Fatal("invalid role")
	}
	if got, ok := r.c.Lookup("abc-DEF_1"); !ok || got != s {
		t.Fatal("lookup")
	}
	if _, err := r.c.createSession(sessionOptions{SessionID: "abc-DEF_1"}); !invalidArgument(err) {
		t.Fatalf("duplicate id: %v", err)
	}
	if _, err := r.c.createSession(sessionOptions{SessionID: "bad id"}); !invalidArgument(err) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := r.c.createSession(sessionOptions{Token: "short"}); !invalidArgument(err) {
		t.Fatalf("bad token: %v", err)
	}
	if _, err := r.c.createSession(sessionOptions{Wire: protocol.WireSpec{PayloadMin: 10}}); !invalidArgument(err) {
		t.Fatalf("bad wire: %v", err)
	}
	tok := s.PunchStart(protocol.RoleInitiator).Token
	text, _ := tok.MarshalText()
	s2 := r.session(sessionOptions{Token: string(text)})
	if s2.PunchStart(protocol.RoleInitiator).Token != tok {
		t.Fatal("token option ignored")
	}
	if r.c.Len() != 2 || r.c.Stats().SessionsActive != 2 {
		t.Fatalf("Len %d", r.c.Len())
	}
	if r.c.Memory() == nil {
		t.Fatal("memory")
	}
}
