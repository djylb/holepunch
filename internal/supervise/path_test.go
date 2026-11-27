package supervise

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

type fixtureHandle struct {
	done, ending, tracked chan struct{}
	closeGate             <-chan struct{}
	mu                    sync.Mutex
	err                   error
	onConfirm             func()
	onEnd                 func(bool)
	local, confirmed      bool
}

func handle() *fixtureHandle {
	return &fixtureHandle{done: make(chan struct{}), ending: make(chan struct{}), tracked: make(chan struct{})}
}
func (h *fixtureHandle) Done() <-chan struct{} { return h.done }
func (h *fixtureHandle) Err() error            { h.mu.Lock(); defer h.mu.Unlock(); return h.err }
func (h *fixtureHandle) finish(cause error, local bool) {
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
func (h *fixtureHandle) Close() error {
	if h.closeGate != nil {
		<-h.closeGate
	}
	h.finish(hp.ErrClosed, true)
	return nil
}
func (h *fixtureHandle) track(f func(), end func(bool)) {
	h.mu.Lock()
	h.onConfirm = f
	h.onEnd = end
	close(h.tracked)
	h.mu.Unlock()
}
func (h *fixtureHandle) confirm() bool {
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

type request struct {
	ctx   context.Context
	info  hp.AttemptInfo
	reply chan outcome[*fixtureHandle]
}

type fixture struct {
	t     *testing.T
	path  *Path[*fixtureHandle, Event[*fixtureHandle]]
	clock *timeshim.Fake
	calls chan request
	busy  error
}

func newFixture(t *testing.T, park bool) *fixture {
	t.Helper()
	return fixtureContext(t, t.Context(), park)
}

func fixtureContext(t *testing.T, parent context.Context, park bool) *fixture {
	t.Helper()
	f := &fixture{t: t, clock: timeshim.NewFake(time.Unix(5, 0)), calls: make(chan request, 1), busy: errors.New("busy")}
	cfg := Config[*fixtureHandle, Event[*fixtureHandle]]{
		Clock: f.clock, WaitForNetwork: park, GenerationsBusy: f.busy,
		Attempt: hp.AttemptInfo{Peer: hp.PeerID("fixture")},
		Deliver: func(ctx context.Context, info hp.AttemptInfo) (*fixtureHandle, error) {
			reply := make(chan outcome[*fixtureHandle], 1)
			select {
			case f.calls <- request{ctx, info, reply}:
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
		Event: func(ev Event[*fixtureHandle]) Event[*fixtureHandle] { return ev },
		Track: (*fixtureHandle).track, Ending: func(h *fixtureHandle) <-chan struct{} { return h.ending },
		jitter: func(time.Duration) time.Duration { return 0 },
	}
	f.path = New(parent, cfg)
	t.Cleanup(func() {
		if err := f.path.Close(); err != nil {
			t.Error(err)
		}
	})
	return f
}

func (f *fixture) call(number uint64, failures int) request {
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
	return request{}
}

func (f *fixture) event(kind Kind, number uint64) Event[*fixtureHandle] {
	f.t.Helper()
	select {
	case e, ok := <-f.path.Events():
		if !ok || e.Kind != kind || e.Attempt != number {
			f.t.Fatalf("got %+v (open %v, err %v), want %s %d", e, ok, f.path.State().Err, kind, number)
		}
		return e
	case <-time.After(5 * time.Second):
		f.t.Fatalf("timed out waiting for %s %d", kind, number)
	}
	return Event[*fixtureHandle]{}
}

func (f *fixture) up(number uint64, failures int) *fixtureHandle {
	f.t.Helper()
	h := handle()
	f.call(number, failures).reply <- outcome[*fixtureHandle]{handle: h}
	e := f.event(Up, number)
	borrowed, err := f.path.Wait(f.t.Context())
	if e.Direct != h || borrowed != h || err != nil || f.path.State().Generation != number {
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
				f := newFixture(t, false)
				first := f.up(1, 0)
				f.path.NetworkChanged()
				cause := errors.New("test failure")
				f.call(2, 0).reply <- outcome[*fixtureHandle]{err: cause}
				wait := f.event(Retrying, 2)
				f.clock.Advance(wait.Delay)
				current := f.up(3, 1)
				target, gen := current, uint64(3)
				if old {
					target, gen = first, 1
				}
				switch op {
				case "confirm":
					if !target.confirm() || target.confirm() || f.path.State().Failures != 0 {
						t.Fatal("confirmation was not counted exactly once")
					}
					return
				case "close":
					_ = target.Close()
				case "reject", "peer lost":
					target.finish(cause, false)
				}
				ev := f.event(Down, gen)
				if op != "close" && !errors.Is(ev.Err, cause) {
					t.Fatalf("Down lost cause: %+v", ev)
				}
				if target.confirm() {
					t.Fatal("confirmed ended generation")
				}
				if old {
					if s := f.path.State(); s.Current != current || s.Failures != 1 || s.Generation != 3 {
						t.Fatalf("old Down changed current: %+v", s)
					}
					return
				}
				if s := f.path.State(); s.Current != nil || s.Generation != 3 {
					t.Fatalf("current reverted: %+v", s)
				}
				if op == "close" {
					f.up(4, 1)
					return
				}
				ev = f.event(Retrying, 3)
				f.clock.Advance(ev.Delay)
				f.up(4, 2)
			})
		}
	}
}

func TestLateRemoteCloseAfterSlotReuse(t *testing.T) {
	f := newFixture(t, false)
	first := f.up(1, 0)
	first.mu.Lock()
	late := first.onEnd
	first.onEnd = nil
	first.mu.Unlock()
	cause := errors.New("peer closed")
	first.finish(cause, false)
	f.event(Down, 1)
	current := f.up(2, 0)

	// The first transport's receipt arrives after Done and slot reuse.
	late(false)
	if s := f.path.State(); s.Generation != 2 || s.Current != current || s.Failures != 0 {
		t.Fatalf("late receipt changed the replacement: %+v", s)
	}
}

func TestBlockedCoalescesAndRevokeReclaimsBoth(t *testing.T) {
	synctest.Test(t, checkBlockedCoalescesAndRevokeReclaimsBoth)
}

func checkBlockedCoalescesAndRevokeReclaimsBoth(t *testing.T) {
	f := newFixture(t, false)
	a := f.up(1, 0)
	f.path.NetworkChanged()
	b := f.up(2, 0)
	f.path.NetworkChanged()
	ev := f.event(Blocked, 2)
	if !errors.Is(ev.Err, f.busy) {
		t.Fatal(ev)
	}
	for range 10 {
		f.path.NetworkChanged()
	}
	f.clock.Advance(48 * time.Hour)
	if s := f.path.State(); s.Current != b || !s.Blocked || s.BlockedCount != 1 || isClosed(a.done) {
		t.Fatalf("blocked: %+v", s)
	}
	_ = a.Close()
	f.event(Down, 1)
	c := f.up(3, 0)
	if s := f.path.State(); s.Blocked || s.BlockedCount != 1 || s.Generation != 3 {
		t.Fatal(s)
	}
	// Leave the next Blocked event unconsumed.
	f.path.NetworkChanged()
	cleanup := make(chan struct{})
	release := sync.OnceFunc(func() { close(cleanup) })
	defer release()
	b.closeGate = cleanup

	revoked := errors.New("withdrawn")
	returned := make(chan struct{})
	go func() {
		f.path.Revoke(revoked)
		close(returned)
	}()
	synctest.Wait()
	if isClosed(returned) {
		t.Fatal("Revoke returned while a generation was still closing")
	}
	release()
	<-returned
	_, err := f.path.Wait(t.Context())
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
		{"version", protocol.ReasonControlVersionMismatch, false, false},
		{"network only", protocol.ReasonUDPBlocked, true, false},
		{"timer", protocol.ReasonUDPBlocked, false, true},
		{"wake early", protocol.ReasonNoCommonFamily, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.networkOnly)
			f.call(1, 0).reply <- outcome[*fixtureHandle]{err: &hp.Error{Reason: tc.reason}}
			e := f.event(Parked, 1)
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
				f.path.NetworkChanged()
			}
			f.up(2, fails)
		})
	}
}

func TestSlowReaderAndWaitCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, false)
		for n := range 2 {
			f.call(uint64(n+1), n).reply <- outcome[*fixtureHandle]{err: context.DeadlineExceeded}
			synctest.Wait()
			f.clock.Advance(time.Hour)
		}
		h := handle()
		f.call(3, 2).reply <- outcome[*fixtureHandle]{handle: h}
		synctest.Wait()
		if len(f.path.Events()) != 2 || !isClosed(h.tracked) {
			t.Fatal("expected two queued events and a waiting Up")
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		cause := errors.New("waiter left")
		cancel(cause)
		if _, err := f.path.Wait(ctx); !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if s := f.path.State(); s.Generation != 0 || s.Current != nil {
			t.Fatalf("borrowed unpublished candidate: %+v", s)
		}
		// A network change withdraws the blocked Up even with a full queue.
		f.path.NetworkChanged()
		q := f.call(4, 0)
		if !isClosed(h.done) {
			t.Fatal("started replacement before retiring stale result")
		}
		newer := handle()
		q.reply <- outcome[*fixtureHandle]{handle: newer}
		synctest.Wait()
		if s := f.path.State(); s.Generation != 0 || s.Current != nil {
			t.Fatalf("published replacement into a full queue: %+v", s)
		}
		f.event(Retrying, 1)
		f.event(Retrying, 2)
		f.event(Up, 4)
		_ = newer.Close()
		if f.path.State().Current != nil {
			t.Fatal("borrowed ended connection before reading Down")
		}
		_ = f.path.Close()
		if err := f.path.State().Err; err != nil {
			t.Fatal(err)
		}
	})
}

func TestAttemptAndParentCancellation(t *testing.T) {
	f := newFixture(t, false)
	q := f.call(1, 0)
	f.path.NetworkChanged()
	<-q.ctx.Done()
	q = f.call(2, 0)
	q.reply <- outcome[*fixtureHandle]{err: context.DeadlineExceeded}
	retry := f.event(Retrying, 2)
	if retry.Delay != time.Second/2 {
		t.Fatal(retry)
	}
	f.clock.Advance(retry.Delay)
	q = f.call(3, 1)
	f.path.Revoke(nil)
	<-q.ctx.Done()
	if err := f.path.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(f.path.State().Err, hp.ErrDenied) {
		t.Fatal(f.path.State())
	}
}

func TestParentCauseAndClosedWait(t *testing.T) {
	cause := errors.New("parent stopped")
	ctx, cancel := context.WithCancelCause(t.Context())
	f := fixtureContext(t, ctx, false)
	q := f.call(1, 0)
	cancel(cause)
	<-q.ctx.Done()
	if err := f.path.Close(); err != nil {
		t.Fatal(err)
	}
	s := f.path.State()
	if !s.Closed || !errors.Is(s.Err, cause) || !errors.Is(s.Err, context.Canceled) {
		t.Fatal(s)
	}
	if _, err := f.path.Wait(t.Context()); !errors.Is(err, cause) {
		t.Fatal(err)
	}
	g := newFixture(t, false)
	if err := g.path.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := g.path.Wait(t.Context()); !errors.Is(err, hp.ErrClosed) {
		t.Fatal(err)
	}
}

func TestKindString(t *testing.T) {
	for k, s := range map[Kind]string{Up: "up", Down: "down", Parked: "parked", Retrying: "retrying", Blocked: "blocked", 0: "unknown"} {
		if k.String() != s {
			t.Errorf("%d: got %q", k, k)
		}
	}
}

func TestEvidenceBeforeDownIsRead(t *testing.T) {
	f := newFixture(t, false)
	draining := f.up(1, 0)
	f.path.NetworkChanged()
	current := f.up(2, 0)
	failure := errors.New("admission failed")
	current.finish(failure, false)
	if s := f.path.State(); s.Current != nil || s.Failures != 1 {
		t.Fatalf("terminal decision not visible before reading Down: %+v", s)
	}
	if !draining.confirm() || f.path.State().Failures != 0 {
		t.Fatal("later evidence did not clear the failure")
	}
	f.event(Down, 2)
	retry := f.event(Retrying, 2)
	f.clock.Advance(retry.Delay)
	f.up(3, 0)
}

func TestConcurrentWaitersBorrowSameGeneration(t *testing.T) {
	f := newFixture(t, false)
	results := make(chan *fixtureHandle, 8)
	var waiters sync.WaitGroup
	for range cap(results) {
		waiters.Go(func() {
			d, _ := f.path.Wait(t.Context())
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
