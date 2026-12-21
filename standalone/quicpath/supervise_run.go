package quicpath

import (
	"context"
	"errors"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/errs"
	"github.com/djylb/timeshim"
)

type superviseSlot[T superviseHandle] struct {
	handle T
	number uint64
	done   <-chan struct{}
	ending <-chan struct{}
}

type superviseOutcome[T superviseHandle] struct {
	handle T
	err    error
}

// The runner alone starts attempts, assigns generation numbers, publishes
// events and reaps slots. The transport decides which termination won.
type superviseRunner[T superviseHandle, E any] struct {
	p                      *supervisePath[T, E]
	slots                  [superviseGenerationLimit]superviseSlot[T]
	result                 chan superviseOutcome[T]
	cancel                 context.CancelFunc
	timer                  timeshim.Timer
	tick                   <-chan struct{}
	number                 uint64
	mode                   protocol.SessionMode
	pending, stale, parked bool
}

func (r *superviseRunner[T, E]) run() {
	p := r.p
	ctx := p.group.Context()
	for ctx.Err() == nil {
		network := p.netChange // only this goroutine replaces the channel
		if isClosed(network) {
			r.resetNetwork()
			continue
		}
		// Reap a dead slot before checking capacity or starting an attempt.
		if isClosed(r.slots[0].done) {
			r.down(0)
			continue
		}
		if isClosed(r.slots[1].done) {
			r.down(1)
			continue
		}
		if r.pending && r.result == nil {
			if r.slots[0].done == nil || r.slots[1].done == nil {
				r.start()
				continue
			}
			p.mu.Lock()
			first := !p.state.Blocked
			if first {
				p.state.Blocked = true
				p.state.BlockedCount++
			}
			number := p.state.Generation
			p.mu.Unlock()
			if first {
				r.emit(superviseEvent[T]{Kind: superviseBlocked, Attempt: number, Err: p.cfg.GenerationsBusy}, nil)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-network:
			r.resetNetwork()
		case <-r.tick:
			r.stopTimer()
			r.pending = true
		case <-r.slots[0].done:
			r.down(0)
		case <-r.slots[1].done:
			r.down(1)
		case result := <-r.result:
			r.completed(result)
		}
	}
}

func (r *superviseRunner[T, E]) resetNetwork() {
	p := r.p
	p.mu.Lock()
	p.netChange = make(chan struct{})
	p.state.Failures = 0
	p.mu.Unlock()
	if r.cancel != nil {
		r.stale = true
		r.cancel()
	}
	r.stopTimer()
	r.pending = true
	r.mode = protocol.ModeInteractive
}

func (r *superviseRunner[T, E]) start() {
	p := r.p
	ctx, cancel := context.WithCancel(p.group.Context())
	p.mu.Lock()
	if ctx.Err() != nil || isClosed(p.netChange) {
		p.mu.Unlock()
		cancel()
		return
	}
	p.inflight = cancel
	p.state.Blocked = false
	info := p.cfg.Attempt
	info.Failures = p.state.Failures
	p.mu.Unlock()
	r.pending, r.stale = false, false
	r.number++
	info.Number, info.Mode = r.number, r.mode
	r.cancel = cancel
	results := make(chan superviseOutcome[T], 1)
	r.result = results
	p.group.Go("path-attempt", func(context.Context) {
		var result superviseOutcome[T]
		if err := hp.RecoverCallback("deliver", func() { result.handle, result.err = p.cfg.Deliver(ctx, info) }); err != nil {
			result.err = err
		}
		results <- result
	})
}

func (r *superviseRunner[T, E]) completed(result superviseOutcome[T]) {
	p := r.p
	r.result = nil
	p.mu.Lock()
	p.inflight = nil
	p.mu.Unlock()
	r.cancel()
	r.cancel = nil
	var zero T
	if r.stale || isClosed(p.netChange) || p.group.Context().Err() != nil {
		r.release(result.handle)
		return
	}
	if result.err != nil || result.handle == zero {
		r.release(result.handle)
		if result.err == nil {
			result.err = &hp.Error{Reason: protocol.ReasonInvalidArgument}
		}
		r.failed(r.number, result.err)
		return
	}
	// From this point through Up the runner owns the unpublished generation.
	i := 0
	if r.slots[0].done != nil {
		i = 1
	}
	s := &r.slots[i]
	*s = superviseSlot[T]{handle: result.handle, number: r.number, done: result.handle.Done(), ending: p.cfg.Ending(result.handle)}
	number := s.number
	p.cfg.Track(s.handle, func() {
		p.mu.Lock()
		p.state.Failures = 0
		p.mu.Unlock()
	}, func(local bool) {
		if local {
			return
		}
		p.observe(func() {
			if p.state.Generation == number && p.state.Current != zero && p.group.Context().Err() == nil {
				p.state.Failures++
				p.chargedFailures = p.state.Failures
			}
		})
	})
	if r.publishUp(s) {
		r.stopTimer()
		r.pending = false
	} else {
		r.release(s.handle)
		cause := s.handle.Err()
		*s = superviseSlot[T]{}
		// A dead candidate that never reached a consumer has no Down.
		if p.group.Context().Err() == nil && !isClosed(p.netChange) {
			r.failed(number, cause)
		}
	}
}

func (r *superviseRunner[T, E]) publishUp(s *superviseSlot[T]) bool {
	p := r.p
	ev := p.cfg.Event(superviseEvent[T]{Kind: superviseUp, Attempt: s.number, Direct: s.handle, At: p.cfg.Clock.Now()})
	pub := &supervisePublication{inspect: make(chan func()), finished: make(chan struct{})}
	p.mu.Lock()
	p.publishing = pub
	p.mu.Unlock()
	published := false
	defer func() {
		p.mu.Lock()
		if published {
			p.state.Current, p.currentEnding, p.state.Generation = s.handle, s.ending, s.number
			p.chargedFailures = 0
			p.notifyLocked()
		}
		p.publishing = nil
		close(pub.finished)
		p.mu.Unlock()
	}()
	for p.group.Context().Err() == nil && !isClosed(p.netChange) && !isClosed(s.ending) {
		select {
		case <-p.group.Context().Done():
			return false
		case <-p.netChange:
			return false
		case <-s.ending:
			return false
		case inspect := <-pub.inspect:
			p.mu.Lock()
			inspect()
			p.mu.Unlock()
		case p.events <- ev:
			published = true
			return true
		}
	}
	return false
}

func (r *superviseRunner[T, E]) down(i int) {
	p := r.p
	s := r.slots[i]
	r.slots[i] = superviseSlot[T]{}
	r.release(s.handle)
	p.mu.Lock()
	current := s.number == p.state.Generation
	chargedFailures := p.chargedFailures
	if current {
		var zero T
		p.state.Current, p.currentEnding = zero, nil
		p.chargedFailures = 0
		p.notifyLocked()
	}
	p.state.Blocked = false
	p.mu.Unlock()
	cause := s.handle.Err()
	r.emit(superviseEvent[T]{Kind: superviseDown, Attempt: s.number, Err: cause}, nil)
	if !current || p.group.Context().Err() != nil {
		return
	}
	if chargedFailures == 0 {
		// An in-flight replacement, timer or parked request already owns the
		// next attempt; releasing the current generation cannot duplicate it.
		if r.result == nil && !r.parked {
			r.pending = true
		}
		return
	}
	r.retry(s.number, cause, chargedFailures)
}

func (r *superviseRunner[T, E]) failed(number uint64, err error) {
	p := r.p
	p.mu.Lock()
	p.state.Failures++
	n := p.state.Failures
	p.mu.Unlock()
	r.retry(number, err, n)
}

func (r *superviseRunner[T, E]) retry(number uint64, err error, n int) {
	p := r.p
	if p.cfg.Fatal != nil && p.cfg.Fatal(err) {
		p.stop(err)
		return
	}
	next := superviseSchedule(err, n, p.cfg.random)
	if next.kind == 0 {
		if err == nil {
			err = hp.ErrClosed
		}
		p.stop(err)
		return
	}
	// A later attempt or network change already owns the next wake-up.
	// An older loss may still terminate the path above, but must not
	// replace a parked request or reset the replacement's retry delay.
	if number < r.number || r.pending || isClosed(p.netChange) {
		return
	}
	r.stopTimer()
	at := p.cfg.Clock.Now()
	event := superviseEvent[T]{Kind: next.kind, Attempt: number, At: at, Err: err}
	r.mode = next.mode
	if r.mode == "" {
		r.mode = protocol.ModeInteractive
	}
	delay := next.delay
	switch {
	case next.kind == superviseRetrying:
		event.Delay, event.Mode = delay, r.mode
	case !p.cfg.WaitForNetwork && delay > 0:
		event.Until = at.Add(delay)
	default:
		delay = 0
	}
	// Create the timer before publication. A consumer advancing its clock
	// immediately after receiving Retrying or Parked cannot miss the wake.
	r.parked = true
	r.pending = false
	if delay > 0 {
		tick := make(chan struct{})
		r.timer = p.cfg.Clock.AfterFunc(delay, func() { close(tick) })
		r.tick = tick
	}
	r.emit(event, p.netChange)
}

func (r *superviseRunner[T, E]) emit(event superviseEvent[T], obsolete <-chan struct{}) {
	p := r.p
	if p.group.Context().Err() != nil || isClosed(obsolete) {
		return
	}
	event.Err = errs.Snapshot(event.Err)
	if event.At.IsZero() {
		event.At = p.cfg.Clock.Now()
	}
	select {
	case p.events <- p.cfg.Event(event):
	case <-p.group.Context().Done():
	case <-obsolete:
	}
}

func (r *superviseRunner[T, E]) stopTimer() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
		r.tick = nil
	}
	r.parked = false
}

func (r *superviseRunner[T, E]) release(handle T) {
	var zero T
	if handle == zero {
		return
	}
	var err error
	if pe := hp.RecoverCallback("path.close", func() { err = handle.Close() }); pe != nil {
		err = pe
	}
	if err != nil {
		r.p.cleanup = errors.Join(r.p.cleanup, err)
	}
}

func (r *superviseRunner[T, E]) finish() {
	p := r.p
	if err := hp.RecoverCallback("path.timer.stop", r.stopTimer); err != nil {
		p.cleanup = errors.Join(p.cleanup, err)
	}
	for i := range r.slots {
		r.release(r.slots[i].handle)
	}
	if r.result != nil {
		r.cancel()
		r.release((<-r.result).handle)
	}
	p.mu.Lock()
	var zero T
	p.state.Current = zero
	p.state.Closed = true
	p.inflight = nil
	p.state.Err = p.terminalCause()
	p.state.Blocked = false
	p.notifyLocked()
	p.mu.Unlock()
	close(p.events)
	if p.cfg.Finish != nil {
		p.cfg.Finish(p.cleanup)
	}
	close(p.done)
}
