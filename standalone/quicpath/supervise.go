package quicpath

import (
	"context"
	"errors"
	"sync"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/errs"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/lifecycle/backoff"
	"github.com/djylb/timeshim"
)

// superviseHandle is an owned transport instance. Done signals completed cleanup.
type superviseHandle interface {
	comparable
	Done() <-chan struct{}
	Err() error
	Close() error
}

type superviseEventKind uint8

const (
	superviseUp superviseEventKind = iota + 1
	superviseDown
	superviseParked
	superviseRetrying
	superviseBlocked
)

func (k superviseEventKind) String() string {
	switch k {
	case superviseUp:
		return "up"
	case superviseDown:
		return "down"
	case superviseParked:
		return "parked"
	case superviseRetrying:
		return "retrying"
	case superviseBlocked:
		return "blocked"
	default:
		return "unknown"
	}
}

type superviseEvent[T superviseHandle] struct {
	Kind    superviseEventKind
	Attempt uint64
	Direct  T
	Err     error
	At      time.Time
	Delay   time.Duration
	Until   time.Time
	Mode    protocol.SessionMode
}

type superviseState[T superviseHandle] struct {
	Current      T
	Err          error
	Generation   uint64
	BlockedCount uint64
	Failures     int
	Blocked      bool
	Closed       bool
}

type superviseConfig[T superviseHandle, E any] struct {
	Clock           timeshim.Clock
	GenerationsBusy error
	random          backoff.Source
	Deliver         func(context.Context, hp.AttemptInfo) (T, error)
	Ending          func(T) <-chan struct{}
	Track           func(T, func(), func(bool))
	Fatal           func(error) bool
	Event           func(superviseEvent[T]) E
	Finish          func(error)
	Attempt         hp.AttemptInfo
	WaitForNetwork  bool
}

type superviseView[T superviseHandle] struct {
	state   superviseState[T]
	changed <-chan struct{}
}

// During an Up send, snapshot requests rendezvous with the publisher. This
// orders observing a newly received event with borrowing its current handle,
// without holding a mutex across a potentially blocked send.
type supervisePublication struct {
	inspect  chan func()
	finished chan struct{}
}

const superviseGenerationLimit = 2

type supervisePath[T superviseHandle, E any] struct {
	cfg    superviseConfig[T, E]
	group  *life.Group
	events chan E
	done   chan struct{}

	stopOnce        sync.Once
	stopped         superviseTerminalError
	mu              sync.Mutex
	state           superviseState[T]
	currentEnding   <-chan struct{}
	inflight        context.CancelFunc
	changed         chan struct{}
	netChange       chan struct{}
	publishing      *supervisePublication
	cleanup         error
	chargedFailures int // failure count at the current generation's terminal receipt, under mu
}

type superviseTerminalError struct{ err error }

func (e *superviseTerminalError) Error() string { return "path stopped" }
func (e *superviseTerminalError) Unwrap() error { return e.err }

func (p *supervisePath[T, E]) stop(cause error) {
	p.stopOnce.Do(func() {
		p.stopped.err = errs.Snapshot(cause)
		p.group.Fail(&p.stopped)
	})
}

func newSupervisePath[T superviseHandle, E any](ctx context.Context, cfg superviseConfig[T, E]) *supervisePath[T, E] {
	p := &supervisePath[T, E]{
		cfg: cfg, group: life.New(ctx),
		events: make(chan E, superviseGenerationLimit), done: make(chan struct{}),
		changed: make(chan struct{}), netChange: make(chan struct{}),
	}
	r := superviseRunner[T, E]{p: p, mode: cfg.Attempt.Mode, pending: true}
	if r.mode == "" {
		r.mode = protocol.ModeInteractive
	}
	p.group.Go("path", func(context.Context) {
		if err := hp.RecoverCallback("path", r.run); err != nil {
			p.stop(err)
		}
		r.finish()
	})
	return p
}

func endedSupervisePath[T superviseHandle, E any](err error) *supervisePath[T, E] {
	p := &supervisePath[T, E]{state: superviseState[T]{Closed: true, Err: err}, events: make(chan E, superviseGenerationLimit), done: make(chan struct{})}
	close(p.events)
	close(p.done)
	return p
}

func (p *supervisePath[T, E]) eventsChannel() <-chan E { return p.events }

// notifyLocked releases all waiters subscribed to the old snapshot.
func (p *supervisePath[T, E]) notifyLocked() {
	close(p.changed)
	p.changed = make(chan struct{})
}

func (p *supervisePath[T, E]) viewLocked() superviseView[T] {
	s := p.state
	if p.group != nil && p.group.Context().Err() != nil {
		s.Closed = true
		s.Err = p.terminalCause()
	}
	if s.Closed || isClosed(p.currentEnding) {
		var zero T
		s.Current = zero
	}
	return superviseView[T]{s, p.changed}
}

// observe orders library-owned state operations with publishing Up. fn runs
// under mu and may only access the path's in-memory state.
func (p *supervisePath[T, E]) observe(fn func()) {
	for {
		p.mu.Lock()
		pub := p.publishing
		if pub == nil {
			fn()
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
		done := make(chan struct{})
		select {
		case pub.inspect <- func() { fn(); close(done) }:
			<-done
			return
		case <-pub.finished:
		}
	}
}

func (p *supervisePath[T, E]) snapshot() superviseView[T] {
	var v superviseView[T]
	p.observe(func() { v = p.viewLocked() })
	return v
}

func (p *supervisePath[T, E]) snapshotState() superviseState[T] {
	s := p.snapshot().state
	s.Err = errs.Snapshot(s.Err)
	return s
}

func (p *supervisePath[T, E]) wait(ctx context.Context) (T, error) {
	var zero T
	if life.IsNil(ctx) {
		return zero, &hp.Error{Reason: protocol.ReasonInvalidArgument}
	}
	for {
		if ctx.Err() != nil {
			return zero, life.Cause(ctx)
		}
		v := p.snapshot()
		if v.state.Closed {
			if v.state.Err == nil {
				return zero, hp.ErrClosed
			}
			return zero, errs.Snapshot(v.state.Err)
		}
		if v.state.Current != zero {
			return v.state.Current, nil
		}
		select {
		case <-ctx.Done():
			return zero, life.Cause(ctx)
		case <-p.group.Context().Done():
		case <-v.changed:
		}
	}
}

func (p *supervisePath[T, E]) terminalCause() error {
	cause := context.Cause(p.group.Context())
	// Match the cancellation marker by identity. A parent can cancel with a
	// wrapped marker from another path, or an error with a user-defined Is.
	if any(cause) == &p.stopped {
		return p.stopped.err
	}
	return life.Cause(p.group.Context())
}

func (p *supervisePath[T, E]) networkChanged() {
	p.mu.Lock()
	var cancel context.CancelFunc
	if p.group != nil && p.group.Context().Err() == nil && !isClosed(p.netChange) {
		close(p.netChange)
		p.state.Failures = 0
		cancel = p.inflight
	}
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (p *supervisePath[T, E]) revoke(cause error) {
	p.stopAndWait(errors.Join(hp.ErrDenied, cause))
}

func (p *supervisePath[T, E]) close() error {
	p.stopAndWait(nil)
	return p.cleanup
}

func (p *supervisePath[T, E]) stopAndWait(cause error) {
	if p.group != nil {
		p.stop(cause)
		<-p.done
		_ = p.group.Close(0)
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
