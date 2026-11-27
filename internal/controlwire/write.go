package controlwire

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/wiretype"
	"github.com/djylb/timeshim"
)

// outFrame is a frame in a write queue.
type outFrame struct {
	typ      Type
	payload  []byte
	build    func(now time.Time) ([]byte, error) // SendFunc: payload built right before writing
	key      string                              // SendCoalesced key
	seq      uint64                              // enqueue order, for Flush
	deadline time.Time                           // WriteFrame: absolute deadline
	written  *atomic.Int64
	timing   *WriteTiming
	epoch    time.Time
	done     chan error // WriteFrame: completion (buffered, written once)
}

// Send queues f without blocking; the writing goroutine writes it with a
// per-frame deadline. Frames go out by priority — P0 pong, P1 ping and the
// reliable protocol frames, P2 punch_assist, P3 punch_progress — and in
// order within a priority. Queues are bounded: P0–P2 return ErrQueueFull when
// full, P3 evicts its oldest frame. Send takes ownership of f.Payload.
//
// Errors: ErrWrongDirection, ErrFrameTooLarge, ErrQueueFull, and after the
// write side stopped, the reason it stopped (a write error or
// net.ErrClosed).
func (c *Conn) Send(f Frame) error {
	if err := c.checkSend(f.Type, len(f.Payload)); err != nil {
		return err
	}
	return c.enqueue(&outFrame{typ: f.Type, payload: f.Payload}, false, nil)
}

// WriteTiming records one frame's actual queue admission and full write on
// the protocol clock.
type WriteTiming struct {
	queued, written atomic.Pointer[time.Time]
}

// Times returns a snapshot. An event that has not happened has a zero time.
func (t *WriteTiming) Times() (queued, written time.Time) {
	if at := t.written.Load(); at != nil {
		written = *at
	}
	if at := t.queued.Load(); at != nil {
		queued = *at
	}
	return queued, written
}

// SendMarked queues f and records its completed write as elapsed nanoseconds
// since epoch plus one on the injected protocol clock. An optional timing records
// the queue and write instants. Failed writes leave both write marks unset.
func (c *Conn) SendMarked(f Frame, epoch time.Time, written *atomic.Int64, timing *WriteTiming, queued time.Time) error {
	if err := c.checkSend(f.Type, len(f.Payload)); err != nil {
		return err
	}
	return c.enqueue(&outFrame{typ: f.Type, payload: f.Payload, epoch: epoch, written: written, timing: timing}, false, &queued)
}

// SendCoalesced is Send, except that a queued frame of the same type and key
// that has not started being written is replaced in place (keeping its queue
// position) instead of adding another frame. The client merges progress
// frames of the same stage this way.
func (c *Conn) SendCoalesced(f Frame, key string) error {
	if err := c.checkSend(f.Type, len(f.Payload)); err != nil {
		return err
	}
	return c.enqueue(&outFrame{typ: f.Type, payload: f.Payload, key: key}, true, nil)
}

// SendFunc queues a frame whose payload is produced by build right before it
// is written, on the writing goroutine; build gets the current time
// (ConnOptions.Clock). A pong built this way reports how long the ping waited,
// queue time included. If build fails, panics or returns more than the type's
// Cap, the frame is dropped and counted; the Conn stays usable. build must not
// block or call Close.
func (c *Conn) SendFunc(t Type, build func(now time.Time) ([]byte, error)) error {
	if build == nil {
		return errors.New("controlwire: SendFunc with a nil builder")
	}
	if err := c.checkSend(t, 0); err != nil {
		return err
	}
	return c.enqueue(&outFrame{typ: t, build: build}, false, nil)
}

// WriteFrame queues f like Send and waits until it has been written. The
// frame must be written within min(WriteTimeout, ctx deadline) of the call;
// missing that fails the write side with an error wrapping
// os.ErrDeadlineExceeded. WriteFrame always returns within that bound plus a
// short slack, even when the connection ignores deadlines or panics.
//
// If ctx ends while the frame is still queued, it is withdrawn and ctx's
// cause is returned; if it is already being written, the cause is returned
// and the outcome of that write is not reported.
func (c *Conn) WriteFrame(ctx context.Context, f Frame) (err error) {
	if pe := life.Safe("ctl-write:wait", func() { err = c.writeFrame(ctx, f) }); pe != nil {
		return pe
	}
	return err
}

func (c *Conn) writeFrame(ctx context.Context, f Frame) error {
	if err := c.checkSend(f.Type, len(f.Payload)); err != nil {
		return err
	}
	// A frame queued with a deadline already past would fail the write side
	// as soon as the writer picked it.
	if ctx.Err() != nil {
		return life.Cause(ctx)
	}
	deadline := c.clock.Now().Add(c.wtimeout)
	t := timeshim.NewTimer(c.clock, timeshim.Until(c.clock, deadline)+stallSlack)
	defer t.Stop()
	of := &outFrame{typ: f.Type, payload: f.Payload, deadline: deadline, done: make(chan error, 1)}
	if err := c.enqueue(of, false, nil); err != nil {
		return err
	}
	select {
	case err := <-of.done:
		return err
	case <-ctx.Done():
	case <-t.C:
		// When this goroutine wakes late, ctx may have ended as well; the
		// frame's own bound decides only if it did not, so that an ended
		// ctx never fails the write side.
		if ctx.Err() == nil {
			if !c.withdraw(of) {
				select {
				case err := <-of.done:
					return err
				default:
				}
			}
			err := writeTimeout(f.Type)
			c.failWrite(err)
			return err
		}
	}
	c.withdraw(of)
	select {
	case err := <-of.done:
		return err
	default:
		return life.Cause(ctx)
	}
}

// Flush waits until every frame queued before the call has left the queues:
// written, evicted by queue policy, or lost. It returns nil when none of them
// was lost, the reason the write side stopped otherwise, ctx's cause if ctx
// ends first, and an error wrapping os.ErrDeadlineExceeded when the queues do
// not drain within WriteTimeout (frames stay queued in that case). Flush
// returns within min(WriteTimeout, ctx deadline) whatever the connection does.
func (c *Conn) Flush(ctx context.Context) (err error) {
	if pe := life.Safe("ctl-flush", func() { err = c.flush(ctx) }); pe != nil {
		return pe
	}
	return err
}

func (c *Conn) flush(ctx context.Context) error {
	t := timeshim.NewTimer(c.clock, c.wtimeout)
	defer t.Stop()
	c.qmu.Lock()
	target := c.seq
	for {
		if c.oldestOutstanding() > target {
			var err error
			if c.lostMin != 0 && c.lostMin <= target {
				err = c.wstop
			}
			c.qmu.Unlock()
			return err
		}
		progress := c.progress
		c.qmu.Unlock()
		select {
		case <-progress:
		case <-ctx.Done():
			return life.Cause(ctx)
		case <-t.C:
			return fmt.Errorf("controlwire: flush: %w", os.ErrDeadlineExceeded)
		}
		c.qmu.Lock()
	}
}

func (c *Conn) checkSend(t Type, n int) error {
	if !c.side.Sends(t) {
		return fmt.Errorf("%w: %v by %v", ErrWrongDirection, t, c.side)
	}
	if n > t.Cap() {
		return fmt.Errorf("%w: %v payload %d > %d", ErrFrameTooLarge, t, n, t.Cap())
	}
	return nil
}

func (c *Conn) enqueue(f *outFrame, coalesce bool, queued *time.Time) error {
	inf, _ := f.typ.Info()
	p := inf.Prio
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if c.wstop != nil {
		return c.wstop
	}
	q := c.queues[p]
	if coalesce {
		for _, old := range q {
			if old.typ == f.typ && old.key == f.key && old.done == nil {
				old.payload, old.build = f.payload, f.build
				return nil
			}
		}
	}
	if len(q) >= queueCap(p) {
		if p != wiretype.P3 {
			return fmt.Errorf("%w: %v", ErrQueueFull, f.typ)
		}
		evicted := q[0]
		n := copy(q, q[1:])
		q[n] = nil
		q = q[:n]
		c.dropped.Add(1)
		c.complete(evicted, fmt.Errorf("%w: evicted by a newer frame", ErrDropped), false)
	}
	c.seq++
	f.seq = c.seq
	c.queues[p] = append(q, f)
	if f.timing != nil {
		f.timing.queued.Store(queued)
	}
	c.qcond.Signal()
	return nil
}

// withdraw removes f from its queue if it has not been picked by the writer.
func (c *Conn) withdraw(f *outFrame) bool {
	inf, _ := f.typ.Info()
	c.qmu.Lock()
	defer c.qmu.Unlock()
	q := c.queues[inf.Prio]
	for i, x := range q {
		if x != f {
			continue
		}
		copy(q[i:], q[i+1:])
		q[len(q)-1] = nil
		c.queues[inf.Prio] = q[:len(q)-1]
		c.bumpProgress()
		return true
	}
	return false
}

// complete reports the outcome of a frame that has left the queues. lost
// marks frames that did not reach the wire because the write side failed or
// stopped; the write side is stopped (wstop set) before any frame is
// completed as lost, so that Flush never sees a loss without its cause.
// Callers hold qmu.
func (c *Conn) complete(f *outFrame, err error, lost bool) {
	if lost && (c.lostMin == 0 || f.seq < c.lostMin) {
		c.lostMin = f.seq
	}
	if f.done != nil {
		f.done <- err
	}
	c.bumpProgress()
}

func (c *Conn) bumpProgress() {
	close(c.progress)
	c.progress = make(chan struct{})
}

// oldestOutstanding is the lowest seq still queued or in flight, or
// MaxUint64 when nothing is outstanding. Within a queue, seq increases from
// head to tail. Callers hold qmu.
func (c *Conn) oldestOutstanding() uint64 {
	oldest := ^uint64(0)
	if c.flight != nil {
		oldest = c.flight.seq
	}
	for _, q := range c.queues {
		if len(q) > 0 && q[0].seq < oldest {
			oldest = q[0].seq
		}
	}
	return oldest
}

// stopQueues stops accepting frames and drops the queued ones; the frame in
// flight is left to the writer. It is idempotent: only the first cause is kept.
func (c *Conn) stopQueues(cause error) {
	// Built before taking qmu: cause may come from the connection, and
	// formatting it runs the connection's code.
	dropped := fmt.Errorf("%w: %w", ErrDropped, cause)
	c.qmu.Lock()
	defer c.qmu.Unlock()
	if c.wstop != nil {
		return
	}
	c.wstop = cause
	for p := range c.queues {
		for _, f := range c.queues[p] {
			c.dropped.Add(1)
			c.complete(f, dropped, true)
		}
		clear(c.queues[p])
		c.queues[p] = c.queues[p][:0]
	}
	c.qcond.Broadcast()
}

// failWrite marks the write side failed: queued frames are dropped with err
// and the Conn reports err through Done and Err.
func (c *Conn) failWrite(err error) {
	c.stopQueues(err)
	c.fail(err)
}

func writeTimeout(t Type) error {
	return fmt.Errorf("controlwire: write %v: %w", t, os.ErrDeadlineExceeded)
}

// writeLoop is the only sender on the signal.
func (c *Conn) writeLoop() {
	for {
		f := c.nextOut()
		if f == nil {
			return
		}
		cont := false
		// writeOut contains every call into the connection and the builders
		// in boundaries of their own; this one keeps a defect in writeOut
		// itself from leaving the frame in flight and its waiters asleep.
		if perr := life.Safe("ctl-write", func() { cont = c.writeOut(f) }); perr != nil {
			c.failWrite(perr)
			c.settleFlight(f, perr)
			return
		}
		if !cont {
			return
		}
	}
}

// settleFlight completes f if it is still in flight.
func (c *Conn) settleFlight(f *outFrame, err error) {
	c.qmu.Lock()
	inFlight := c.flight == f
	c.qmu.Unlock()
	if inFlight {
		c.endFlight(f, err, true)
	}
}

// nextOut waits for the highest-priority queued frame and marks it in
// flight. It returns nil once the write side has stopped.
func (c *Conn) nextOut() *outFrame {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	for c.wstop == nil {
		for p := range c.queues {
			q := c.queues[p]
			if len(q) == 0 {
				continue
			}
			f := q[0]
			n := copy(q, q[1:])
			q[n] = nil
			c.queues[p] = q[:n]
			c.flight = f
			return f
		}
		c.qcond.Wait()
	}
	return nil
}

// endFlight completes the in-flight frame.
func (c *Conn) endFlight(f *outFrame, err error, lost bool) {
	c.qmu.Lock()
	defer c.qmu.Unlock()
	c.flight = nil
	c.complete(f, err, lost)
}

// writeOut writes one frame and reports whether the writer should continue.
func (c *Conn) writeOut(f *outFrame) bool {
	payload := f.payload
	if f.build != nil {
		var err error
		if perr := life.Safe("ctl-write:build "+f.typ.String(), func() { payload, err = f.build(c.clock.Now()) }); perr != nil {
			err = perr
		}
		if err == nil && len(payload) > f.typ.Cap() {
			err = fmt.Errorf("%w: %v payload %d > %d", ErrFrameTooLarge, f.typ, len(payload), f.typ.Cap())
		}
		if err != nil {
			c.dropped.Add(1)
			c.endFlight(f, fmt.Errorf("%w: %w", ErrDropped, err), false)
			return true
		}
	}
	buf, err := AppendFrame(c.wbuf[:0], Frame{Type: f.typ, Payload: payload})
	if err != nil {
		c.endFlight(f, err, false)
		return true
	}
	c.wbuf = buf

	now := c.clock.Now()
	deadline := now.Add(c.wtimeout)
	if !f.deadline.IsZero() {
		if !f.deadline.After(now) {
			err := writeTimeout(f.typ)
			c.failWrite(err)
			c.endFlight(f, err, true)
			return false
		}
		if f.deadline.Before(deadline) {
			deadline = f.deadline
		}
	}

	ctx, cancel := context.WithCancelCause(c.g.Context())
	defer cancel(nil)
	timer := c.clock.AfterFunc(deadline.Sub(now), func() { cancel(writeTimeout(f.typ)) })
	defer timer.Stop()
	var werr error
	pe := life.Safe("ctl-write:write", func() {
		if werr = faultinject.Point("ctl.write"); werr == nil {
			werr = c.sig.Send(ctx, buf)
		}
	})
	if pe != nil {
		werr = pe
	}
	if ctx.Err() != nil {
		werr = context.Cause(ctx)
	} else if c.closing.Load() && werr != nil {
		werr = net.ErrClosed
	}
	if f.timing != nil && werr == nil {
		now := c.clock.Now()
		f.timing.written.Store(&now)
	}
	if werr != nil {
		c.failWrite(werr)
		c.endFlight(f, werr, true)
		return false
	}
	if f.written != nil {
		f.written.Store(int64(c.clock.Now().Sub(f.epoch)) + 1)
	}
	c.framesOut.Add(1)
	c.endFlight(f, nil, false)
	return true
}
