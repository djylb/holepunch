package coord

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord/internal/simclient"
	"github.com/djylb/holepunch/internal/faultconn"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
)

// attachFault attaches role over a pipe whose server end is a faultconn.
func (r *rig) attachFault(s *session, role protocol.Role) (*simclient.Client, *faultconn.Conn, net.Conn) {
	r.t.Helper()
	srv, cli := net.Pipe()
	fc := faultconn.Wrap(srv)
	if err := s.bindSignal(role, holepunch.StreamSignal(fc)); err != nil {
		r.t.Fatal(err)
	}
	// The test may inject malformed bytes directly without racing a pong.
	c, err := simclient.New(holepunch.StreamSignal(cli), role, simclient.Options{Clock: r.clk, NoPong: true})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c, fc, cli
}

// matrixPair builds a session in state st with the initiator on a faultconn.
func (r *rig) matrixPair(st sessionStage) (*pair, *faultconn.Conn) {
	r.t.Helper()
	opts := readyGated()
	opts.ClientKeys = [2]string{"vis", "prov"}
	p := &pair{r: r, s: r.session(opts)}
	var fc *faultconn.Conn
	p.cl[0], fc, p.inject = r.attachFault(p.s, protocol.RoleInitiator)
	p.starts[0] = expect[protocol.PunchStart](r.t, p.cl[0])
	if st == stateBinding {
		return p, fc
	}
	p.cl[1] = r.attach(p.s, protocol.RoleResponder)
	p.starts[1] = expect[protocol.PunchStart](r.t, p.cl[1])
	switch st {
	case stateSummarized:
		p.summaries()
	case statePunching:
		p.punching()
	case stateConfirming:
		p.punching()
		p.confirm(1, 1)
		p.state(stateConfirming)
	}
	return p, fc
}

// TestServerFaultMatrix runs the coordinator's fault matrix: every cell
// ends with the expected code, releases
// everything, calls OnResult once and tells the other side by
// punch_abort or EOF.
func TestServerFaultMatrix(t *testing.T) {
	type cell struct {
		code    protocol.Reason
		success bool
		abort   bool // the responder gets a punch_abort (else only EOF)
	}
	faults := []struct {
		name  string
		apply func(r *rig, p *pair, fc *faultconn.Conn)
		want  map[sessionStage]cell
	}{
		{"disconnect", func(_ *rig, p *pair, _ *faultconn.Conn) { _ = p.cl[0].Close() }, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonPeerOffline},
			stateProbing:    {code: protocol.ReasonPeerOffline, abort: true},
			stateSummarized: {code: protocol.ReasonPeerOffline, abort: true},
			statePunching:   {code: protocol.ReasonControlInterrupted, abort: true},
			stateConfirming: {success: true},
		}},
		{"write error", func(r *rig, p *pair, fc *faultconn.Conn) {
			fc.FailWrites(errors.New("broken"))
			pingNow(r, p)
		}, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonPeerOffline},
			stateProbing:    {code: protocol.ReasonPeerOffline, abort: true},
			stateSummarized: {code: protocol.ReasonPeerOffline, abort: true},
			statePunching:   {code: protocol.ReasonControlInterrupted, abort: true},
			stateConfirming: {success: true},
		}},
		{"malformed", func(_ *rig, p *pair, _ *faultconn.Conn) {
			nc := p.inject
			_, _ = nc.Write([]byte{'h', 'p', 1, 2, 0, 0, 0, 2, '{'})
			_ = nc.Close()
		}, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonPeerOffline},
			stateProbing:    {code: protocol.ReasonPeerOffline, abort: true},
			stateSummarized: {code: protocol.ReasonPeerOffline, abort: true},
			statePunching:   {code: protocol.ReasonControlInterrupted, abort: true},
			stateConfirming: {success: true},
		}},
		{"garbage", func(_ *rig, p *pair, _ *faultconn.Conn) {
			nc := p.inject
			_, _ = nc.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
		}, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonProtocolViolation},
			stateProbing:    {code: protocol.ReasonProtocolViolation, abort: true},
			stateSummarized: {code: protocol.ReasonProtocolViolation, abort: true},
			statePunching:   {code: protocol.ReasonProtocolViolation, abort: true},
			stateConfirming: {success: true},
		}},
		{"bad origin", func(r *rig, p *pair, _ *faultconn.Conn) {
			send(r.t, p.cl[0], protocol.Progress{SessionID: "someone-else", Role: protocol.RoleInitiator, Stage: "x"})
		}, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonProtocolViolation},
			stateProbing:    {code: protocol.ReasonProtocolViolation, abort: true},
			stateSummarized: {code: protocol.ReasonProtocolViolation, abort: true},
			statePunching:   {code: protocol.ReasonProtocolViolation, abort: true},
			stateConfirming: {success: true},
		}},
		{"close", func(r *rig, _ *pair, _ *faultconn.Conn) { _ = r.c.Close() }, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonServerShutdown},
			stateProbing:    {code: protocol.ReasonServerShutdown, abort: true},
			stateSummarized: {code: protocol.ReasonServerShutdown, abort: true},
			statePunching:   {code: protocol.ReasonServerShutdown},
			stateConfirming: {success: true},
		}},
		{"abort", func(_ *rig, p *pair, _ *faultconn.Conn) { p.s.Abort(protocol.ReasonCanceled, "x") }, map[sessionStage]cell{
			stateBinding:    {code: protocol.ReasonCanceled},
			stateProbing:    {code: protocol.ReasonCanceled, abort: true},
			stateSummarized: {code: protocol.ReasonCanceled, abort: true},
			statePunching:   {code: protocol.ReasonCanceled, abort: true},
			stateConfirming: {code: protocol.ReasonCanceled},
		}},
	}
	states := []sessionStage{stateBinding, stateProbing, stateSummarized, statePunching, stateConfirming}
	for _, f := range faults {
		for _, st := range states {
			want := f.want[st]
			t.Run(f.name+"/"+string(st), func(t *testing.T) {
				r := newRig(t)
				p, fc := r.matrixPair(st)
				f.apply(r, p, fc)
				if st == statePunching && want.code == protocol.ReasonControlInterrupted {
					testkit.WaitFor(t, "gone", func() bool {
						p.s.mu.Lock()
						defer p.s.mu.Unlock()
						return p.s.st.gone[0]
					})
					r.clk.Advance(10 * time.Second)
				}
				if p.cl[1] != nil {
					if want.abort {
						if a := expectAbort(t, p.cl[1]); a.Reason != want.code && a.Reason != protocol.ReasonPeerOffline {
							t.Fatalf("abort %+v", a)
						}
					} else {
						expectEOF(t, p.cl[1])
					}
				}
				res := r.wait(p.s)
				if want.success != (res.Outcome == outcomeSucceeded) || !want.success && res.Reason != want.code {
					t.Fatalf("result %+v, want %+v", res, want)
				}
				if r.c.Len() != 0 || r.c.Stats().ActiveByKey != 0 {
					t.Fatalf("not released: len %d stats %+v", r.c.Len(), r.c.Stats())
				}
				select {
				case <-r.results:
				case <-time.After(testkit.WaitBound(t)):
					t.Fatal("no OnResult")
				}
				select {
				case extra := <-r.results:
					t.Fatalf("second OnResult %+v", extra)
				default:
				}
			})
		}
	}
}

// pingNow makes the server write to the initiator's link: the next ping is
// due right away.
func pingNow(r *rig, p *pair) {
	r.clk.Advance(time.Millisecond) // session time 0 would read as "no ping due"
	p.s.mu.Lock()
	l := p.s.st.links[0]
	if l != nil && !l.dead {
		now := p.s.since(r.clk.Now())
		l.ping.inPhase = [2]uint8{}
		l.ping.due = now
		p.s.rearmLocked(now)
	}
	p.s.mu.Unlock()
	p.s.flushTimer()
	r.clk.Advance(0)
}

// TestStalledPeerBounded: a client that stops reading loses its link to the
// write timeout; the other side is told.
func TestStalledPeerBounded(t *testing.T) {
	r := newRig(t, func(c *engineConfig) { c.Limits.WriteTimeout = 200 * time.Millisecond })
	s := r.session(sessionOptions{})
	srv, cli := netPipe(t)
	countWrites := faultconn.Wrap(srv)
	if err := s.bindSignal(protocol.RoleInitiator, holepunch.StreamSignal(countWrites)); err != nil {
		t.Fatal(err)
	}
	sig := holepunch.StreamSignal(cli)
	for range 2 { // read start and ping, then stop reading
		if _, err := sig.Recv(ctx(t)); err != nil {
			t.Fatal(err)
		}
	}
	p := &pair{r: r, s: s}
	p.cl[1] = r.attach(s, protocol.RoleResponder, simclient.Options{NoPong: true})
	expect[protocol.PunchStart](t, p.cl[1])
	// Complete the healthy writer's initial start and ping before expiring
	// only the stalled writer with this shared fake clock.
	testkit.WaitFor(t, "responder ping written", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		_, ok := sentAt(&s.st.links[1].markPing[1])
		return ok
	})
	sent := countWrites.Writes()
	pingNow(r, p)
	testkit.WaitFor(t, "ping blocked in write", func() bool { return countWrites.Writes() > sent })
	r.clk.Advance(200 * time.Millisecond)
	if a := expectAbort(t, p.cl[1]); a.By != protocol.RoleInitiator || a.Reason != protocol.ReasonPeerOffline {
		t.Fatalf("abort %+v", a)
	}
	res := r.wait(p.s)
	if res.Detail != detailWriteTimeout {
		t.Fatalf("result %+v", res)
	}
}

// TestStalledQueue: a link whose write queue is full is lost with detail
// stalled.
func TestStalledQueue(t *testing.T) {
	r := newRig(t)
	s := r.session(sessionOptions{})
	c, fc, _ := r.attachFault(s, protocol.RoleInitiator)
	expect[protocol.PunchStart](t, c)
	fc.BlockWrites()
	for range 20 {
		s.mu.Lock()
		fx := s.sendPingLocked(0)
		s.mu.Unlock()
		s.apply(fx)
		if fx.term != nil || fx.sendErr[0] != nil {
			break
		}
		s.mu.Lock()
		s.st.links[0].ping.sent = 0
		s.mu.Unlock()
	}
	res := r.wait(s)
	if res.Reason != protocol.ReasonPeerOffline || res.Detail != detailStalled {
		t.Fatalf("result %+v", res)
	}
}

// TestStalledRearmsFromNow: a link lost to a full write queue while punching
// re-arms the session timer from the clock's now, not from the session's last
// update, so the round's deadline ends the session on time.
func TestStalledRearmsFromNow(t *testing.T) {
	r := newRig(t)
	p := r.pair(sessionOptions{})
	p.punching()
	p.s.mu.Lock()
	left := p.s.st.rounds.cur.deadline - p.s.since(r.clk.Now())
	p.s.mu.Unlock()
	// Time passes without an update, as when a round's deadline ended it and
	// the next round's go stalls.
	r.clk.Advance(left / 2)
	p.s.apply(p.s.stalled(0))
	r.clk.Advance(left - left/2)
	if res := r.wait(p.s); res.Reason != protocol.ReasonControlInterrupted || res.FailedRole != protocol.RoleInitiator {
		t.Fatalf("result %+v", res)
	}
}

// panickyError is a connection's write error whose Is and As methods panic:
// examining it runs caller code.
type panickyError struct{}

func (panickyError) Error() string   { return "panicky" }
func (panickyError) Is(_ error) bool { panic("is") }
func (panickyError) As(_ any) bool   { panic("as") }

// TestPanickyConnError: a link whose connection fails with an error that
// panics when examined is lost like any other — peer_offline, the other side
// told — because the coordinator examines such errors outside the session
// mutex and in a recover boundary; the panics are counted.
func TestPanickyConnError(t *testing.T) {
	r := newRig(t)
	p, fc := r.matrixPair(stateProbing)
	fc.FailWrites(panickyError{})
	pingNow(r, p)
	if a := expectAbort(t, p.cl[1]); a.By != protocol.RoleInitiator || a.Reason != protocol.ReasonPeerOffline {
		t.Fatalf("abort %+v", a)
	}
	res := r.wait(p.s)
	if res.Reason != protocol.ReasonPeerOffline || res.FailedRole != protocol.RoleInitiator {
		t.Fatalf("result %+v", res)
	}
	if r.c.Stats().Panics == 0 {
		t.Fatal("panic not counted")
	}
}

// TestCallbackPanics: panicking Observer and OnResult callbacks are counted
// and change nothing else.
func TestCallbackPanics(t *testing.T) {
	r := newRig(t, func(c *engineConfig) {
		c.Observer = func(event) { panic("observer") }
		c.OnResult = func(sessionResult) { panic("on result") }
	})
	p := r.pair(sessionOptions{})
	p.s.Abort(protocol.ReasonCanceled, "")
	res := r.wait(p.s)
	if res.Reason != protocol.ReasonCanceled {
		t.Fatalf("result %+v", res)
	}
	testkit.WaitFor(t, "panics counted", func() bool { return r.c.Stats().Panics >= 2 })
}

// TestObserverReentrant: an Observer may call back into the coordinator.
func TestObserverReentrant(t *testing.T) {
	var r *rig
	seen := make(chan struct{}, 1)
	r = newRig(t, func(c *engineConfig) {
		c.Observer = func(ev event) {
			if s, ok := r.c.Lookup(ev.SessionID); ok {
				s.Snapshot()
			}
			_ = r.c.Stats()
			select {
			case seen <- struct{}{}:
			default:
			}
		}
	})
	p := r.pair(sessionOptions{})
	<-seen
	p.s.Abort(protocol.ReasonCanceled, "")
	r.wait(p.s)
}

// TestObserverQueueBounded: a slow Observer loses events, counted, and
// never blocks the sessions.
func TestObserverQueueBounded(t *testing.T) {
	block := make(chan struct{})
	r := newRig(t, func(c *engineConfig) {
		c.Limits.ObserverQueue = 1
		c.Observer = func(event) { <-block }
	})
	for range 5 {
		s := r.session(sessionOptions{})
		s.Abort(protocol.ReasonCanceled, "")
		r.wait(s)
	}
	close(block)
	if r.c.Stats().EventsDropped == 0 {
		t.Fatal("no event dropped")
	}
}

// Close must keep ownership until an in-flight callback returns, even
// after cancellation and a recoverable error in another shutdown step.
func TestCloseJoinsPlanner(t *testing.T) {
	bp := &blockPlanner{release: make(chan struct{}), entered: make(chan struct{})}
	release := sync.OnceFunc(func() { close(bp.release) })
	defer release()
	r := newRig(t, func(c *engineConfig) { c.Planner = bp })
	p := r.pair(sessionOptions{})
	p.report(0)
	p.report(1)
	select {
	case <-bp.entered:
	case <-ctx(t).Done():
		t.Fatal("planner did not start")
	}
	panicAfterCancel(r.c)
	done := make(chan error, 1)
	go func() { done <- r.c.Close() }()
	select {
	case <-r.c.sessCtx.Done():
	case <-ctx(t).Done():
		t.Fatal("shutdown did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("Close returned with planner active: %v", err)
	default:
	}
	release()
	var err error
	select {
	case err = <-done:
	case <-ctx(t).Done():
		t.Fatal("Close did not join released planner")
	}
	pe, ok := errors.AsType[*life.PanicError](err)
	if !ok || pe.Where() != fiClose {
		t.Fatalf("close: %v", err)
	}
	if st := r.c.Stats(); st.SessionsActive != 0 || st.Panics != 1 {
		t.Fatalf("active sessions %d, panics %d", st.SessionsActive, st.Panics)
	}
	if again := r.c.Close(); !errors.Is(again, err) {
		t.Fatalf("second close: %v, want %v", again, err)
	}
	r.wait(p.s)
}

// TestHousekeeping: every 10 s the housekeeping sweeps the quota table, the
// strategy memory and the Registry.
func TestHousekeeping(t *testing.T) {
	r := newRig(t)
	s := r.session(sessionOptions{ClientKeys: [2]string{"a", ""}})
	s.Abort(protocol.ReasonCanceled, "")
	r.wait(s)
	for range 15 {
		// Wait for the housekeeping goroutine to re-arm its timer.
		if err := r.clk.WaitPending(ctx(t), 1); err != nil {
			t.Fatal(err)
		}
		r.clk.Advance(housekeepEvery)
	}
	testkit.WaitFor(t, "key entry swept", func() bool { return r.c.Stats().KeyEntries == 0 })
}
