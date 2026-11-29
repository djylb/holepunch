package controlwire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/faultconn"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/internal/wiretype"
	"github.com/djylb/timeshim"
)

// A panic in the stream's Write must settle the frame
// being written and wake every waiter; WriteFrame and Flush return within their
// bound even with context.Background().
func TestWritePanicWakesWaiters(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	gate := make(chan struct{})
	rc := faultconn.Wrap(a)
	rc.OnWrite(func([]byte) { <-gate; panic("user conn Write bug") })
	c := mustConn(t, rc, ConnOptions{})
	wf := make(chan error, 1)
	go func() {
		wf <- c.WriteFrame(context.Background(), Frame{Type: wiretype.PunchReady, Payload: []byte("{}")})
	}()
	testkit.WaitFor(t, "the frame to be picked", func() bool {
		c.qmu.Lock()
		defer c.qmu.Unlock()
		return c.flight != nil
	})
	waiting := make(chan error, 1)
	go func() {
		waiting <- c.WriteFrame(context.Background(), Frame{Type: wiretype.RoundResult, Payload: []byte("{}")})
	}()
	testkit.WaitFor(t, "the second frame to queue", func() bool { return queued(c, wiretype.P1) == 1 })
	fl := make(chan error, 1)
	flCtx := newDoneSignal(context.Background())
	go func() { fl <- c.Flush(flCtx) }()
	<-flCtx.called
	close(gate)

	var perr *life.PanicError
	for name, ch := range map[string]chan error{"in-flight WriteFrame": wf, "Flush": fl} {
		select {
		case err := <-ch:
			if !errors.As(err, &perr) {
				t.Errorf("%s = %v, want the PanicError", name, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s still blocked after the writer panicked", name)
		}
	}
	select {
	case err := <-waiting:
		if !errors.Is(err, ErrDropped) || !errors.As(err, &perr) {
			t.Errorf("queued WriteFrame = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued WriteFrame still blocked")
	}
	<-c.Done()
	if !errors.As(c.Err(), &perr) {
		t.Fatalf("Err = %v", c.Err())
	}
	if err := c.Send(Frame{Type: wiretype.Pong}); !errors.As(err, &perr) {
		t.Fatalf("Send after the panic = %v", err)
	}
	must(t, within(t, "Close", time.Second, c.Close))
}

// doneSignal is a context that reports, through called, the first time its
// Done method is used: Flush asks for it only once it has taken its target
// and is about to wait.
type doneSignal struct {
	context.Context
	once   sync.Once
	called chan struct{}
}

func newDoneSignal(ctx context.Context) *doneSignal {
	return &doneSignal{Context: ctx, called: make(chan struct{})}
}

func (d *doneSignal) Done() <-chan struct{} {
	d.once.Do(func() { close(d.called) })
	return d.Context.Done()
}

var errWriteBroken = errors.New("write broken")

// A frame lost to a failing write is reported by the Flush waiting for it:
// the frame leaves the flight only after the write side has stopped, so
// Flush never sees the loss without its cause and returns nil.
func TestFlushReportsFrameLostToWriteFailure(t *testing.T) {
	for i := range 300 {
		a, b := net.Pipe()
		gate := make(chan struct{})
		// Every Write fails once gate is closed.
		fc := faultconn.Wrap(a)
		fc.OnWrite(func([]byte) { <-gate })
		fc.FailWrites(errWriteBroken)
		c, err := NewConn(Stream(fc, nil), ConnOptions{})
		must(t, err)
		must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("{}")}))
		ctx := newDoneSignal(context.Background())
		flushed := make(chan error, 1)
		go func() { flushed <- c.Flush(ctx) }()
		<-ctx.called
		close(gate)
		if err := <-flushed; !errors.Is(err, errWriteBroken) {
			t.Fatalf("iteration %d: Flush = %v, want the write error", i, err)
		}
		_ = c.Close()
		_ = b.Close()
	}
}

// lateCtx is an expired context that WriteFrame first sees alive: the
// frame is queued, and by the time WriteFrame waits, its stall bound has
// expired together with ctx — what a WriteFrame caller descheduled past its
// deadline sees when it runs again.
type lateCtx struct {
	context.Context
	checks atomic.Int32
}

func (l *lateCtx) Err() error {
	if l.checks.Add(1) == 1 {
		return nil
	}
	return l.Context.Err()
}

// WriteFrame with an ended context returns the context's cause and never
// fails the write side: not when the context had ended before the call,
// whether or not the writer is busy, and not when the frame's own stall
// bound expired together with the context.
func TestWriteFrameEndedContextLeavesLinkUsable(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	idle := mustConn(t, a, ConnOptions{})
	for i := range 32 {
		if err := idle.WriteFrame(expired, Frame{Type: wiretype.RoundResult, Payload: []byte("late")}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("idle writer, attempt %d: WriteFrame(ended ctx) = %v", i, err)
		}
	}
	if err := idle.Err(); err != nil {
		t.Fatalf("idle writer: Err = %v after WriteFrame calls with an ended ctx", err)
	}

	c, peer, release := stalledConn(t)
	for i := range 32 {
		ctx := &lateCtx{Context: expired}
		if err := c.WriteFrame(ctx, Frame{Type: wiretype.RoundResult, Payload: []byte("late")}); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("busy writer, attempt %d: WriteFrame(ended ctx) = %v", i, err)
		}
	}
	if err := c.Err(); err != nil {
		t.Fatalf("busy writer: Err = %v after WriteFrame calls with an ended ctx", err)
	}
	close(release)
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("next")}))
	if p := payloadsOf(readFrames(t, peer, 2)); fmt.Sprint(p) != "[first next]" {
		t.Fatalf("frames %v", p)
	}
}

// countConn's Write returns a count io.Writer does not allow.
type countConn struct {
	net.Conn
	count func(p []byte) int
}

func (c countConn) Write(p []byte) (int, error) { return c.count(p), nil }

func TestWriteInvalidCountFailsLink(t *testing.T) {
	for name, count := range map[string]func([]byte) int{
		"negative": func([]byte) int { return -1 },
		"too many": func(p []byte) int { return len(p) + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = b.Close() }()
			c := mustConn(t, countConn{a, count}, ConnOptions{})
			if err := c.WriteFrame(context.Background(), Frame{Type: wiretype.Pong, Payload: []byte("{}")}); err == nil {
				t.Fatal("WriteFrame succeeded with an invalid count")
			}
			<-c.Done()
			must(t, within(t, "Close", time.Second, c.Close))
		})
	}
}

type failingWrite struct {
	net.Conn
	count int
}

func (c failingWrite) Write([]byte) (int, error) { return c.count, errWriteBroken }

type writeInterruptedByClose struct {
	net.Conn
	writing chan struct{}
	closed  chan struct{}
}

func (c writeInterruptedByClose) Write([]byte) (int, error) {
	close(c.writing)
	<-c.closed
	return 0, net.ErrClosed
}

func (c writeInterruptedByClose) Close() error {
	close(c.closed)
	return c.Conn.Close()
}

func TestReadFailureSurvivesInterruptedWrite(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	conn := writeInterruptedByClose{a, make(chan struct{}), make(chan struct{})}
	sig := Stream(conn, nil)
	defer func() { _ = sig.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	sent := make(chan error, 1)
	go func() { sent <- sig.Send(ctx, frameBytes(wiretype.Pong, "{}")) }()
	select {
	case <-conn.writing:
	case <-ctx.Done():
		t.Fatal("write did not start")
	}
	must(t, b.Close())
	if _, err := sig.Recv(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv = %v, want EOF", err)
	}
	select {
	case err := <-sent:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Send = %v, want the read-side EOF", err)
		}
	case <-ctx.Done():
		t.Fatal("write did not return")
	}
}

func TestFinalFrameAfterWriteError(t *testing.T) {
	msg := frameBytes(wiretype.Abort, "{}")
	for _, tc := range []struct {
		name     string
		accepted int
	}{{"no bytes written", 0}, {"partial frame", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer func() { _ = b.Close() }()
			sig := Stream(failingWrite{a, tc.accepted}, nil)
			defer func() { _ = sig.Close() }()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := sig.Send(ctx, msg); !errors.Is(err, errWriteBroken) {
				t.Fatal(err)
			}
			if tc.accepted == 0 {
				go func() { _, _ = b.Write(msg) }()
				got, err := sig.Recv(ctx)
				if err != nil || !bytes.Equal(got, msg) {
					t.Fatalf("final frame %x, %v", got, err)
				}
				if err := sig.Send(ctx, msg); !errors.Is(err, errWriteBroken) {
					t.Fatalf("writer restarted: %v", err)
				}
			} else {
				if _, err := sig.Recv(ctx); !errors.Is(err, errWriteBroken) {
					t.Fatalf("uncertain write kept signal alive: %v", err)
				}
				_ = b.SetReadDeadline(time.Now().Add(time.Second))
				if n, err := b.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("stream open: %d, %v", n, err)
				}
			}
		})
	}
}

type writeStepClock struct {
	*timeshim.Fake
	step atomic.Int64
}

func (c *writeStepClock) Now() time.Time {
	now := c.Fake.Now()
	if d := c.step.Swap(0); d > 0 {
		c.Advance(time.Duration(d))
	}
	return now
}

func TestInjectedWriteTimeout(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	clk := &writeStepClock{Fake: timeshim.NewFake(start)}
	rc := faultconn.Wrap(a)
	entered := make(chan struct{})
	rc.OnWrite(func([]byte) { close(entered) })
	c := mustConn(t, rc, ConnOptions{Clock: clk, WriteTimeout: time.Second})
	clk.step.Store(int64(300 * time.Millisecond))
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("{}")}))
	<-entered
	at := start.Add(time.Second)
	clk.AdvanceTo(at.Add(-time.Nanosecond))
	select {
	case <-c.Done():
		t.Fatal("write timed out early")
	default:
	}
	clk.AdvanceTo(at)
	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("write timer missed the deadline")
	}
	if !errors.Is(c.Err(), os.ErrDeadlineExceeded) {
		t.Fatalf("write timeout: %v", c.Err())
	}
}
