package quicpath

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

type superviseFixtureHandle struct {
	done, ending, tracked chan struct{}
	closeGate             <-chan struct{}
	mu                    sync.Mutex
	err                   error
	onConfirm             func()
	onEnd                 func(bool)
	local, confirmed      bool
}

func newSuperviseFixtureHandle() *superviseFixtureHandle {
	return &superviseFixtureHandle{done: make(chan struct{}), ending: make(chan struct{}), tracked: make(chan struct{})}
}
func (h *superviseFixtureHandle) Done() <-chan struct{} { return h.done }
func (h *superviseFixtureHandle) Err() error            { h.mu.Lock(); defer h.mu.Unlock(); return h.err }
func (h *superviseFixtureHandle) finish(cause error, local bool) {
	h.mu.Lock()
	if h.err != nil {
		h.mu.Unlock()
		<-h.done
		return
	}
	h.err, h.local = cause, local
	close(h.ending)
	cb := h.onEnd
	h.mu.Unlock()
	if cb != nil {
		cb(local)
	}
	close(h.done)
}
func (h *superviseFixtureHandle) Close() error {
	if h.closeGate != nil {
		<-h.closeGate
	}
	h.finish(hp.ErrClosed, true)
	return nil
}
func (h *superviseFixtureHandle) track(f func(), end func(bool)) {
	h.mu.Lock()
	h.onConfirm = f
	h.onEnd = end
	close(h.tracked)
	h.mu.Unlock()
}
func (h *superviseFixtureHandle) confirm() bool {
	h.mu.Lock()
	if h.err != nil || h.confirmed {
		h.mu.Unlock()
		return false
	}
	h.confirmed = true
	cb := h.onConfirm
	h.mu.Unlock()
	cb()
	return true
}

type superviseRequest struct {
	ctx   context.Context
	info  hp.AttemptInfo
	reply chan superviseOutcome[*superviseFixtureHandle]
}

type superviseFixture struct {
	t     *testing.T
	path  *supervisePath[*superviseFixtureHandle, superviseEvent[*superviseFixtureHandle]]
	clock *timeshim.Fake
	calls chan superviseRequest
	busy  error
}

func newSuperviseFixture(t *testing.T, park bool) *superviseFixture {
	t.Helper()
	return superviseFixtureContext(t, t.Context(), park)
}

func superviseFixtureContext(t *testing.T, parent context.Context, park bool) *superviseFixture {
	t.Helper()
	f := &superviseFixture{t: t, clock: timeshim.NewFake(time.Unix(5, 0)), calls: make(chan superviseRequest, 1), busy: errors.New("busy")}
	cfg := superviseConfig[*superviseFixtureHandle, superviseEvent[*superviseFixtureHandle]]{
		Clock: f.clock, WaitForNetwork: park, GenerationsBusy: f.busy,
		Attempt: hp.AttemptInfo{Peer: hp.PeerID("fixture")},
		Deliver: func(ctx context.Context, info hp.AttemptInfo) (*superviseFixtureHandle, error) {
			reply := make(chan superviseOutcome[*superviseFixtureHandle], 1)
			select {
			case f.calls <- superviseRequest{ctx, info, reply}:
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
			select {
			case res := <-reply:
				return res.handle, res.err
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		},
		Event: func(ev superviseEvent[*superviseFixtureHandle]) superviseEvent[*superviseFixtureHandle] { return ev },
		Track: (*superviseFixtureHandle).track, Ending: func(h *superviseFixtureHandle) <-chan struct{} { return h.ending },
		random: superviseExtremeSample(false),
	}
	f.path = newSupervisePath(parent, cfg)
	t.Cleanup(func() {
		if err := f.path.close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func (f *superviseFixture) call(number uint64, failures int) superviseRequest {
	f.t.Helper()
	select {
	case q := <-f.calls:
		if q.info.Number != number || q.info.Failures != failures {
			f.t.Fatalf("attempt = %+v, want number %d failures %d", q.info, number, failures)
		}
		return q
	case <-f.t.Context().Done():
		f.t.Fatal("test canceled")
	case <-time.After(5 * time.Second):
		f.t.Fatal("timed out waiting for attempt")
	}
	return superviseRequest{}
}

func (f *superviseFixture) event(kind superviseEventKind, number uint64) superviseEvent[*superviseFixtureHandle] {
	f.t.Helper()
	select {
	case e, ok := <-f.path.eventsChannel():
		if !ok || e.Kind != kind || e.Attempt != number {
			f.t.Fatalf("got %+v (open %v, err %v), want %s %d", e, ok, f.path.snapshotState().Err, kind, number)
		}
		return e
	case <-time.After(5 * time.Second):
		f.t.Fatalf("timed out waiting for %s %d", kind, number)
	}
	return superviseEvent[*superviseFixtureHandle]{}
}

func (f *superviseFixture) up(number uint64, failures int) *superviseFixtureHandle {
	f.t.Helper()
	h := newSuperviseFixtureHandle()
	f.call(number, failures).reply <- superviseOutcome[*superviseFixtureHandle]{handle: h}
	e := f.event(superviseUp, number)
	borrowed, err := f.path.wait(f.t.Context())
	if e.Direct != h || borrowed != h || err != nil || f.path.snapshotState().Generation != number {
		f.t.Fatalf("inconsistent Up, Wait, State: %+v %v %v", e, borrowed, err)
	}
	return h
}

func TestGenerationOperations(t *testing.T) {
	for _, op := range []string{"confirm", "reject", "close", "peer lost"} {
		for _, old := range []bool{false, true} {
			name := "current"
			if old {
				name = "draining"
			}
			t.Run(name+"/"+op, func(t *testing.T) {
				f := newSuperviseFixture(t, false)
				first := f.up(1, 0)
				f.path.networkChanged()
				cause := errors.New("test failure")
				f.call(2, 0).reply <- superviseOutcome[*superviseFixtureHandle]{err: cause}
				wait := f.event(superviseRetrying, 2)
				f.clock.Advance(wait.Delay)
				current := f.up(3, 1)
				target, gen := current, uint64(3)
				if old {
					target, gen = first, 1
				}
				switch op {
				case "confirm":
					if !target.confirm() || target.confirm() || f.path.snapshotState().Failures != 0 {
						t.Fatal("confirmation was not counted exactly once")
					}
					return
				case "close":
					_ = target.Close()
				case "reject", "peer lost":
					target.finish(cause, false)
				}
				ev := f.event(superviseDown, gen)
				if op != "close" && !errors.Is(ev.Err, cause) {
					t.Fatalf("Down lost cause: %+v", ev)
				}
				if target.confirm() {
					t.Fatal("confirmed ended generation")
				}
				if old {
					if s := f.path.snapshotState(); s.Current != current || s.Failures != 1 || s.Generation != 3 {
						t.Fatalf("old Down changed current: %+v", s)
					}
					return
				}
				if s := f.path.snapshotState(); s.Current != nil || s.Generation != 3 {
					t.Fatalf("current reverted: %+v", s)
				}
				if op == "close" {
					f.up(4, 1)
					return
				}
				ev = f.event(superviseRetrying, 3)
				f.clock.Advance(ev.Delay)
				f.up(4, 2)
			})
		}
	}
}

func TestLateRemoteCloseAfterSlotReuse(t *testing.T) {
	f := newSuperviseFixture(t, false)
	first := f.up(1, 0)
	first.mu.Lock()
	late := first.onEnd
	first.onEnd = nil
	first.mu.Unlock()
	cause := errors.New("peer closed")
	first.finish(cause, false)
	f.event(superviseDown, 1)
	current := f.up(2, 0)

	// The first transport's receipt arrives after Done and slot reuse.
	late(false)
	if s := f.path.snapshotState(); s.Generation != 2 || s.Current != current || s.Failures != 0 {
		t.Fatalf("late receipt changed the replacement: %+v", s)
	}
}

func TestBlockedCoalescesAndRevokeReclaimsBoth(t *testing.T) {
	synctest.Test(t, checkBlockedCoalescesAndRevokeReclaimsBoth)
}

func checkBlockedCoalescesAndRevokeReclaimsBoth(t *testing.T) {
	f := newSuperviseFixture(t, false)
	a := f.up(1, 0)
	f.path.networkChanged()
	b := f.up(2, 0)
	f.path.networkChanged()
	ev := f.event(superviseBlocked, 2)
	if !errors.Is(ev.Err, f.busy) {
		t.Fatal(ev)
	}
	for range 10 {
		f.path.networkChanged()
	}
	f.clock.Advance(48 * time.Hour)
	if s := f.path.snapshotState(); s.Current != b || !s.Blocked || s.BlockedCount != 1 || isClosed(a.done) {
		t.Fatalf("blocked: %+v", s)
	}
	_ = a.Close()
	f.event(superviseDown, 1)
	c := f.up(3, 0)
	if s := f.path.snapshotState(); s.Blocked || s.BlockedCount != 1 || s.Generation != 3 {
		t.Fatal(s)
	}
	// Leave the next Blocked event unconsumed.
	f.path.networkChanged()
	cleanup := make(chan struct{})
	release := sync.OnceFunc(func() { close(cleanup) })
	defer release()
	b.closeGate = cleanup

	revoked := errors.New("withdrawn")
	returned := make(chan struct{})
	go func() {
		f.path.revoke(revoked)
		close(returned)
	}()
	synctest.Wait()
	if isClosed(returned) {
		t.Fatal("Revoke returned while a generation was still closing")
	}
	release()
	<-returned
	_, err := f.path.wait(t.Context())
	if !errors.Is(err, revoked) || !errors.Is(err, hp.ErrDenied) || !isClosed(b.done) || !isClosed(c.done) || !isClosed(f.path.done) {
		t.Fatalf("revoke left generations or lost cause: %v", err)
	}
}

func TestParking(t *testing.T) {
	for _, tc := range []struct {
		name        string
		reason      protocol.Reason
		networkOnly bool
		timed       bool
	}{
		{"network only", protocol.ReasonUDPBlocked, true, false},
		{"timer", protocol.ReasonUDPBlocked, false, true},
		{"wake early", protocol.ReasonNoCommonFamily, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSuperviseFixture(t, tc.networkOnly)
			f.call(1, 0).reply <- superviseOutcome[*superviseFixtureHandle]{err: &hp.Error{Reason: tc.reason}}
			e := f.event(superviseParked, 1)
			if e.Until.IsZero() == tc.timed {
				t.Fatal(e)
			}
			fails := 0
			if tc.name == "timer" {
				f.clock.Advance(e.Until.Sub(e.At))
				fails = 1
			} else {
				if !tc.timed {
					f.clock.Advance(48 * time.Hour)
				}
				f.path.networkChanged()
			}
			f.up(2, fails)
		})
	}
}

func TestSlowReaderAndWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSuperviseFixture(t, false)
		for n := range 2 {
			f.call(uint64(n+1), n).reply <- superviseOutcome[*superviseFixtureHandle]{err: context.DeadlineExceeded}
			synctest.Wait()
			f.clock.Advance(time.Hour)
		}
		h := newSuperviseFixtureHandle()
		f.call(3, 2).reply <- superviseOutcome[*superviseFixtureHandle]{handle: h}
		synctest.Wait()
		if len(f.path.eventsChannel()) != 2 || !isClosed(h.tracked) {
			t.Fatal("expected two queued events and a waiting Up")
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("waiter left")
		cancel(cause)
		if _, err := f.path.wait(ctx); !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if s := f.path.snapshotState(); s.Generation != 0 || s.Current != nil {
			t.Fatalf("borrowed unpublished candidate: %+v", s)
		}
		// A network change withdraws the blocked Up even with a full queue.
		f.path.networkChanged()
		q := f.call(4, 0)
		if !isClosed(h.done) {
			t.Fatal("started replacement before retiring stale result")
		}
		newer := newSuperviseFixtureHandle()
		q.reply <- superviseOutcome[*superviseFixtureHandle]{handle: newer}
		synctest.Wait()
		if s := f.path.snapshotState(); s.Generation != 0 || s.Current != nil {
			t.Fatalf("published replacement into a full queue: %+v", s)
		}
		f.event(superviseRetrying, 1)
		f.event(superviseRetrying, 2)
		f.event(superviseUp, 4)
		_ = newer.Close()
		if f.path.snapshotState().Current != nil {
			t.Fatal("borrowed ended connection before reading Down")
		}
		_ = f.path.close()
		if err := f.path.snapshotState().Err; err != nil {
			t.Fatal(err)
		}
	})
}

func TestAttemptAndParentCancellation(t *testing.T) {
	f := newSuperviseFixture(t, false)
	q := f.call(1, 0)
	f.path.networkChanged()
	<-q.ctx.Done()
	q = f.call(2, 0)
	q.reply <- superviseOutcome[*superviseFixtureHandle]{err: context.DeadlineExceeded}
	retry := f.event(superviseRetrying, 2)
	if retry.Delay != time.Second/2 {
		t.Fatal(retry)
	}
	f.clock.Advance(retry.Delay)
	q = f.call(3, 1)
	f.path.revoke(nil)
	<-q.ctx.Done()
	if err := f.path.close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(f.path.snapshotState().Err, hp.ErrDenied) {
		t.Fatal(f.path.snapshotState())
	}
}

func TestParentCauseAndClosedWait(t *testing.T) {
	cause := errors.New("parent stopped")
	ctx, cancel := context.WithCancelCause(t.Context())
	f := superviseFixtureContext(t, ctx, false)
	q := f.call(1, 0)
	cancel(cause)
	<-q.ctx.Done()
	if err := f.path.close(); err != nil {
		t.Fatal(err)
	}
	s := f.path.snapshotState()
	if !s.Closed || !errors.Is(s.Err, cause) || !errors.Is(s.Err, context.Canceled) {
		t.Fatal(s)
	}
	if _, err := f.path.wait(t.Context()); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	g := newSuperviseFixture(t, false)
	if err := g.path.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.path.wait(t.Context()); !errors.Is(err, hp.ErrClosed) {
		t.Fatal(err)
	}
}

func TestKindString(t *testing.T) {
	for k, s := range map[superviseEventKind]string{superviseUp: "up", superviseDown: "down", superviseParked: "parked", superviseRetrying: "retrying", superviseBlocked: "blocked", 0: "unknown"} {
		if k.String() != s {
			t.Errorf("%d: got %q", k, k)
		}
	}
}

func TestEvidenceBeforeDownIsRead(t *testing.T) {
	f := newSuperviseFixture(t, false)
	draining := f.up(1, 0)
	f.path.networkChanged()
	current := f.up(2, 0)
	failure := errors.New("admission failed")
	current.finish(failure, false)
	if s := f.path.snapshotState(); s.Current != nil || s.Failures != 1 {
		t.Fatalf("terminal decision not visible before reading Down: %+v", s)
	}
	if !draining.confirm() || f.path.snapshotState().Failures != 0 {
		t.Fatal("later evidence did not clear the failure")
	}
	f.event(superviseDown, 2)
	retry := f.event(superviseRetrying, 2)
	f.clock.Advance(retry.Delay)
	f.up(3, 0)
}

func TestConcurrentWaitersBorrowSameGeneration(t *testing.T) {
	f := newSuperviseFixture(t, false)
	results := make(chan *superviseFixtureHandle, 8)
	var waiters sync.WaitGroup
	for range cap(results) {
		waiters.Go(func() {
			d, _ := f.path.wait(t.Context())
			results <- d
		})
	}
	h := f.up(1, 0)
	waiters.Wait()
	close(results)
	for d := range results {
		if d != h {
			t.Fatalf("waiter received %p, want %p", d, h)
		}
	}
}

// A replacement that already parked for a network change must not be
// rescheduled by a late transport loss on the previous network.
func TestLossWhileReplacementParked(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newSuperviseFixture(t, true)
		old := f.up(1, 0)
		f.path.networkChanged()
		f.call(2, 0).reply <- superviseOutcome[*superviseFixtureHandle]{err: &hp.Error{Reason: protocol.ReasonUDPBlocked}}
		f.event(superviseParked, 2)
		old.finish(ErrPeerClosed, false)
		f.event(superviseDown, 1)
		synctest.Wait()
		f.clock.Advance(48 * time.Hour)
		synctest.Wait()
		if len(f.calls) != 0 || len(f.path.eventsChannel()) != 0 {
			t.Fatal("old transport loss woke parked replacement")
		}
		f.path.networkChanged()
		f.up(3, 0)
	})
}
