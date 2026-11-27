package controlwire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/faultconn"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/internal/wiretype"
)

func TestNewConnRejectsNil(t *testing.T) {
	for _, sig := range []Signal{nil, (*stream)(nil), Stream((*net.TCPConn)(nil), nil)} {
		if _, err := NewConn(sig, ConnOptions{}); !errors.Is(err, ErrNilConn) {
			t.Fatalf("NewConn(%T): %v", sig, err)
		}
	}
}

func TestNoPollingWakeups(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	rc := faultconn.Wrap(a)
	c := mustConn(t, rc, ConnOptions{})
	testkit.WaitFor(t, "the reader to block", func() bool { return rc.Reads() == 1 })
	const frames = 40
	for range frames {
		if _, err := b.Write(frameBytes(wiretype.PunchGo, "{}")); err != nil {
			t.Fatal(err)
		}
		if _, err := c.ReadFrame(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if r := rc.Reads(); r > 2*frames+1 {
		t.Fatalf("%d reads for %d frames", r, frames)
	}
	if rc.ReadDeadlines() != 0 || rc.WriteDeadlines() != 0 {
		t.Fatal("unexpected deadline polling")
	}
}

func TestWritePriorityOrder(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	block := make(chan struct{})
	first := true
	rc := faultconn.Wrap(a)
	rc.OnWrite(func([]byte) {
		if first {
			first = false
			<-block
		}
	})
	c := mustConn(t, rc, ConnOptions{})
	// The first frame occupies the writer; the rest queue up behind it.
	must(t, c.Send(Frame{Type: wiretype.Progress, Payload: []byte("p0")}))
	testkit.WaitFor(t, "the first write", func() bool { return rc.Writes() == 1 })
	must(t, c.Send(Frame{Type: wiretype.Progress, Payload: []byte("p1")}))
	must(t, c.Send(Frame{Type: wiretype.Assist, Payload: []byte("a1")}))
	must(t, c.Send(Frame{Type: wiretype.RoundResult, Payload: []byte("r1")}))
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("g1")}))
	must(t, c.Send(Frame{Type: wiretype.Assist, Payload: []byte("a2")}))
	must(t, c.Send(Frame{Type: wiretype.PunchResult, Payload: []byte("r2")}))
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("g2")}))
	close(block)
	got := payloadsOf(readFrames(t, b, 8))
	want := []string{"p0", "g1", "g2", "r1", "r2", "a1", "a2", "p1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

// queued returns the number of frames waiting in the queue of priority p.
func queued(c *Conn, p wiretype.Priority) int {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	return len(c.queues[p])
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// stalledConn returns a Conn whose writer is stuck in its first write until
// release is closed.
func stalledConn(t *testing.T) (c *Conn, peer net.Conn, release chan struct{}) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	release = make(chan struct{})
	var once sync.Once
	rc := faultconn.Wrap(a)
	rc.OnWrite(func([]byte) {
		blocked := false
		once.Do(func() { blocked = true })
		if blocked {
			<-release
		}
	})
	c = mustConn(t, rc, ConnOptions{Side: SideClient})
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("first")}))
	testkit.WaitFor(t, "the stalled write", func() bool { return rc.Writes() == 1 })
	return c, b, release
}

func TestQueueBoundsAndDropPolicies(t *testing.T) {
	c, peer, release := stalledConn(t)
	for range queueCap(wiretype.P0) {
		must(t, c.Send(Frame{Type: wiretype.Pong}))
	}
	if err := c.Send(Frame{Type: wiretype.Pong}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("P0 full: %v", err)
	}
	for range queueCap(wiretype.P1) {
		must(t, c.Send(Frame{Type: wiretype.RoundResult}))
	}
	if err := c.Send(Frame{Type: wiretype.PunchResult}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("P1 full: %v", err)
	}
	for i := range queueCap(wiretype.P2) {
		must(t, c.Send(Frame{Type: wiretype.Assist, Payload: []byte("a" + strconv.Itoa(i))}))
	}
	if err := c.Send(Frame{Type: wiretype.Assist, Payload: []byte("newest")}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("P2 full must refuse the newest frame: %v", err)
	}
	// P3 evicts the oldest; a WriteFrame waiting on the evicted frame learns it.
	evictedWaiter := make(chan error, 1)
	go func() {
		evictedWaiter <- c.WriteFrame(context.Background(), Frame{Type: wiretype.Progress, Payload: []byte("waited")})
	}()
	testkit.WaitFor(t, "the waited frame to queue", func() bool {
		c.qmu.Lock()
		defer c.qmu.Unlock()
		return len(c.queues[wiretype.P3]) == 1
	})
	for i := range queueCap(wiretype.P3) {
		must(t, c.Send(Frame{Type: wiretype.Progress, Payload: []byte("p" + strconv.Itoa(i))}))
	}
	if err := <-evictedWaiter; !errors.Is(err, ErrDropped) {
		t.Fatalf("evicted WriteFrame: %v", err)
	}
	if d := c.Stats().Dropped; d != 1 {
		t.Fatalf("dropped = %d", d)
	}
	close(release)
	n := 1 + queueCap(wiretype.P0) + queueCap(wiretype.P1) + queueCap(wiretype.P2) + queueCap(wiretype.P3)
	frames := readFrames(t, peer, n)
	last := frames[len(frames)-queueCap(wiretype.P3):]
	if string(last[0].Payload) != "p0" || string(last[len(last)-1].Payload) != "p63" {
		t.Fatalf("P3 kept %q..%q", last[0].Payload, last[len(last)-1].Payload)
	}
}

func TestSendCoalesced(t *testing.T) {
	c, peer, release := stalledConn(t)
	must(t, c.SendCoalesced(Frame{Type: wiretype.Progress, Payload: []byte("probe_done 1")}, "probe_done"))
	must(t, c.SendCoalesced(Frame{Type: wiretype.Progress, Payload: []byte("fire")}, "fire"))
	must(t, c.SendCoalesced(Frame{Type: wiretype.Progress, Payload: []byte("probe_done 2")}, "probe_done"))
	close(release)
	got := payloadsOf(readFrames(t, peer, 3))
	if fmt.Sprint(got) != "[first probe_done 2 fire]" {
		t.Fatalf("got %v", got)
	}
}

func TestSendChecks(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{Side: SideClient})
	for _, ty := range []Type{0, wiretype.PunchStart, wiretype.Abort, wiretype.Ping, 13, 200} {
		if err := c.Send(Frame{Type: ty}); !errors.Is(err, ErrWrongDirection) {
			t.Errorf("client Send(%v) = %v", ty, err)
		}
	}
	if err := c.Send(Frame{Type: wiretype.Pong, Payload: make([]byte, 257)}); !errors.Is(err, ErrFrameTooLarge) {
		t.Errorf("oversize: %v", err)
	}
	if err := c.SendFunc(wiretype.Pong, nil); err == nil {
		t.Error("SendFunc(nil) accepted")
	}
	srv := mustConn(t, b, ConnOptions{Side: SideServer})
	for _, ty := range []Type{wiretype.ProbeReport, wiretype.Pong, wiretype.PunchResult} {
		if err := srv.Send(Frame{Type: ty}); !errors.Is(err, ErrWrongDirection) {
			t.Errorf("server Send(%v) = %v", ty, err)
		}
	}
}

func TestWriteTimeoutFailsLink(t *testing.T) {
	a, b := net.Pipe() // b never reads
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{WriteTimeout: 50 * time.Millisecond})
	start := time.Now()
	err := c.WriteFrame(context.Background(), Frame{Type: wiretype.ProbeReport, Payload: []byte("{}")})
	if !isTimeout(err) {
		t.Fatalf("WriteFrame = %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("WriteFrame took %v", d)
	}
	<-c.Done()
	if !isTimeout(c.Err()) {
		t.Fatalf("Err = %v", c.Err())
	}
	if err := c.Send(Frame{Type: wiretype.Pong}); !isTimeout(err) {
		t.Fatalf("Send after failure = %v", err)
	}
}

func TestWriteFrameAndFlush(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{})
	got := make(chan []Frame, 1)
	go func() { got <- readFrames(t, b, 3) }()
	must(t, c.Send(Frame{Type: wiretype.Progress, Payload: []byte("p")}))
	must(t, c.Send(Frame{Type: wiretype.Assist, Payload: []byte("a")}))
	must(t, c.WriteFrame(context.Background(), Frame{Type: wiretype.PunchResult, Payload: []byte("r")}))
	must(t, c.Flush(context.Background()))
	frames := payloadsOf(<-got)
	slices.Sort(frames)
	if fmt.Sprint(frames) != "[a p r]" {
		t.Fatalf("frames %v", frames)
	}

	// A frame still queued when ctx ends is withdrawn and never written.
	c2, peer, release := stalledConn(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := c2.WriteFrame(ctx, Frame{Type: wiretype.RoundResult, Payload: []byte("late")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WriteFrame(expired ctx) = %v", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	if err := c2.Flush(ctx2); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Flush(expired ctx) = %v", err)
	}
	close(release)
	must(t, c2.Send(Frame{Type: wiretype.Pong, Payload: []byte("next")}))
	if p := payloadsOf(readFrames(t, peer, 2)); fmt.Sprint(p) != "[first next]" {
		t.Fatalf("withdrawn frame was written: %v", p)
	}
}

// TestFlushTargetsFramesQueuedBeforeIt: Flush does not wait for frames queued
// after it started.
func TestFlushTargetsFramesQueuedBeforeIt(t *testing.T) {
	c, peer, release := stalledConn(t)
	done := make(chan error, 1)
	ctx := newDoneSignal(context.Background())
	go func() { done <- c.Flush(ctx) }()
	<-ctx.called // Flush has taken its target
	must(t, c.Send(Frame{Type: wiretype.Progress, Payload: []byte("after")}))
	close(release)
	readFrames(t, peer, 1) // "first": the only frame queued before Flush
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(time.Second):
		t.Fatal("Flush waited for a frame queued after it")
	}
	readFrames(t, peer, 1)
}

func TestFlushBoundedWithoutContextDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	gate := make(chan struct{})
	defer close(gate)
	c := mustConn(t, deadlineIgnoring(a, gate), ConnOptions{WriteTimeout: 60 * time.Millisecond})
	must(t, c.Send(Frame{Type: wiretype.Pong}))
	err := within(t, "Flush", time.Second, func() error { return c.Flush(context.Background()) })
	if !isTimeout(err) {
		t.Fatalf("Flush = %v", err)
	}
}

// deadlineIgnoring wraps c so that every Write blocks until gate is closed,
// whatever the write deadline says, and then fails.
func deadlineIgnoring(c net.Conn, gate <-chan struct{}) *faultconn.Conn {
	fc := faultconn.Wrap(c)
	fc.OnWrite(func([]byte) { <-gate })
	fc.FailWrites(net.ErrClosed)
	return fc
}

// TestInterceptAnswersPingAtP0 answers ping from Intercept with a pong built
// at write time, while the application's frames wait in the queue.
func TestInterceptAnswersPingAtP0(t *testing.T) {
	cli, srv := net.Pipe()
	defer func() { _ = srv.Close() }()
	answered := make(chan time.Duration, 1)
	c := mustConn(t, cli, ConnOptions{Side: SideClient, Intercept: func(c *Conn, f Frame) bool {
		if f.Type != wiretype.Ping {
			return false
		}
		_ = c.SendFunc(wiretype.Pong, func(now time.Time) ([]byte, error) {
			answered <- now.Sub(f.At)
			return append([]byte("pong:"), f.Payload...), nil
		})
		return true
	}})
	if _, err := srv.Write(frameBytes(wiretype.Ping, "1")); err != nil {
		t.Fatal(err)
	}
	if f := readFrames(t, srv, 1)[0]; f.Type != wiretype.Pong || string(f.Payload) != "pong:1" {
		t.Fatalf("got %v %q", f.Type, f.Payload)
	}
	if hold := <-answered; hold < 0 || hold > time.Second {
		t.Fatalf("hold %v", hold)
	}
	// Pings never reach ReadFrame.
	if _, err := srv.Write(frameBytes(wiretype.PunchGo, "go")); err != nil {
		t.Fatal(err)
	}
	f, err := c.ReadFrame(context.Background())
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if f.Type != wiretype.PunchGo {
		t.Fatalf("ReadFrame = %v", f.Type)
	}
}

func TestInterceptPanicFailsReadSide(t *testing.T) {
	c := mustConn(t, newMemConn(frameBytes(wiretype.PunchGo, "{}"), 0), ConnOptions{Intercept: func(*Conn, Frame) bool { panic("dispatcher bug") }})
	<-c.Done()
	var perr *life.PanicError
	if !errors.As(c.Err(), &perr) || perr.Where() != "ctl-read:intercept" {
		t.Fatalf("Err = %v", c.Err())
	}
}

func TestBuilderFailuresDropOnlyThatFrame(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{})
	must(t, c.SendFunc(wiretype.Pong, func(time.Time) ([]byte, error) { panic("builder bug") }))
	must(t, c.SendFunc(wiretype.Pong, func(time.Time) ([]byte, error) { return nil, errors.New("no") }))
	must(t, c.SendFunc(wiretype.Pong, func(time.Time) ([]byte, error) { return make([]byte, 257), nil }))
	must(t, c.Send(Frame{Type: wiretype.Pong, Payload: []byte("ok")}))
	if f := readFrames(t, b, 1)[0]; string(f.Payload) != "ok" {
		t.Fatalf("got %q", f.Payload)
	}
	if c.Err() != nil || c.Stats().Dropped != 3 {
		t.Fatalf("Err %v, dropped %d", c.Err(), c.Stats().Dropped)
	}
}

func TestReadDeliversBufferedFramesBeforeError(t *testing.T) {
	stream := append(frameBytes(wiretype.PunchGo, "1"), frameBytes(wiretype.PunchGo, "2")...)
	stream = append(stream, rawFrame(2, wiretype.PunchGo, "3")...)
	c := mustConn(t, newMemConn(stream, 0), ConnOptions{})
	<-c.Done()
	for _, want := range []string{"1", "2"} {
		f, err := c.ReadFrame(context.Background())
		if err != nil {
			t.Fatalf("ReadFrame: %v", err)
		}
		if string(f.Payload) != want {
			t.Fatalf("ReadFrame = %q, want %q", f.Payload, want)
		}
	}
	if _, err := c.ReadFrame(context.Background()); !errors.Is(err, ErrVersion) {
		t.Fatalf("final error %v", err)
	}
}

func TestReadFrameHonoursContext(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	rc := faultconn.Wrap(a)
	c := mustConn(t, rc, ConnOptions{})
	cause := errors.New("phase timer")
	ctx, cancel := context.WithCancelCause(context.Background())
	time.AfterFunc(20*time.Millisecond, func() { cancel(cause) })
	if _, err := c.ReadFrame(ctx); !errors.Is(err, cause) {
		t.Fatalf("ReadFrame = %v", err)
	}
	if rc.ReadDeadlines() != 0 {
		t.Fatal("ReadFrame touched the read deadline")
	}
	must(t, c.Close())
	if _, err := c.ReadFrame(context.Background()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("after Close: %v", err)
	}
}

func TestShutdownIdempotentAndConcurrent(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := c.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
	wg.Wait()
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer read after Close: %v", err)
	}
}

func TestCloseUnblocksEverything(t *testing.T) {
	a, b := net.Pipe() // b never reads nor writes
	defer func() { _ = b.Close() }()
	rc := faultconn.Wrap(a)
	c := mustConn(t, rc, ConnOptions{Side: SideServer})
	readErr := make(chan error, 1)
	go func() { _, err := c.ReadFrame(context.Background()); readErr <- err }()
	writeErr := make(chan error, 1)
	go func() {
		writeErr <- c.WriteFrame(context.Background(), Frame{Type: wiretype.PunchGo, Payload: []byte("x")})
	}()
	testkit.WaitFor(t, "both directions in flight", func() bool { return rc.Reads() > 0 && rc.Writes() > 0 })
	must(t, within(t, "Close", time.Second, c.Close))
	if err := <-readErr; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadFrame after Close = %v", err)
	}
	if err := <-writeErr; err == nil {
		t.Fatal("WriteFrame after Close succeeded")
	}
	if err := c.Send(Frame{Type: wiretype.PunchGo}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Send after Close = %v", err)
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Fatal("the connection is still open")
	}
}
