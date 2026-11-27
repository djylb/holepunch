package holepunch

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// PeerRetry coalesces direct-path attempts for one authenticated peer and
// applies NextAttempt between failures. Keep one instance per peer and
// configuration. Its zero value is ready to use. Do not copy it after use.
type PeerRetry[T any] struct {
	mu       sync.Mutex
	active   *peerAttempt[T]
	failures int
	lastErr  error
	after    time.Time
	mode     protocol.SessionMode
}

type peerAttempt[T any] struct {
	done  chan struct{}
	value T
	err   error
	reset bool
}

// Reset permits an immediate fresh attempt, for example after an address,
// gateway or peer configuration change. An active attempt can still finish
// and serve its existing callers. Callers arriving after Reset wait for it
// to finish and share a fresh attempt.
func (p *PeerRetry[T]) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clear()
	if p.active != nil {
		p.active.reset = true
	}
}

func (p *PeerRetry[T]) clear() {
	p.failures, p.lastErr, p.mode, p.after = 0, nil, "", time.Time{}
}

// Do runs open on the first caller's goroutine and context. Concurrent
// callers receive the same value and error, or their own cancellation.
// The value must support shared use. The application owns its lifetime.
// Do retains only failures. While a retry is deferred it returns the
// previous error immediately, so the caller can continue using a relay.
// A give-up decision holds until Reset. A network change can also reset a
// relay-only delay. A canceled first caller leaves the next attempt free.
//
// initial is the mode for a fresh attempt. After background advice, open
// receives ModeBackground until success or Reset. open should authenticate
// the peer and complete its bidirectional check before publishing a route.
// open may call Reset. Calling Do recursively on the same peer would wait
// for the active call to finish.
func (p *PeerRetry[T]) Do(ctx context.Context, initial protocol.SessionMode, open func(context.Context, protocol.SessionMode) (T, error)) (T, error) {
	var zero T
	if err := context.Cause(ctx); err != nil {
		return zero, err
	}
	if open == nil || !initial.Valid() {
		return zero, &Error{Reason: protocol.ReasonInvalidArgument, Detail: "peer_retry"}
	}
	p.mu.Lock()
	for p.active != nil {
		c := p.active
		stale := c.reset
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return zero, context.Cause(ctx)
		case <-c.done:
			if !stale {
				return c.value, c.err
			}
		}
		if err := context.Cause(ctx); err != nil {
			return zero, err
		}
		p.mu.Lock()
	}
	if p.lastErr != nil && (p.after.IsZero() || time.Now().Before(p.after)) {
		err := p.lastErr
		p.mu.Unlock()
		return zero, err
	}
	mode := initial
	if p.failures > 0 {
		mode = p.mode
	}
	c := &peerAttempt[T]{done: make(chan struct{})}
	p.active = c
	attempt := p.failures + 1
	p.mu.Unlock()

	var step Attempt
	var canceled bool
	pe := life.Safe("peer_retry.open", func() {
		c.value, c.err = open(ctx, mode)
		if c.err != nil {
			c.value = zero
			canceled = errors.Is(ctx.Err(), context.Canceled)
			step = NextAttempt(c.err, attempt)
		}
	})
	if pe != nil {
		c.value, c.err, step = zero, pe, Attempt{}
	}

	p.mu.Lock()
	p.active = nil
	switch {
	case c.reset, c.err == nil, canceled:
		p.clear()
	default:
		p.failures, p.mode, p.lastErr = attempt, mode, c.err
		p.after = time.Time{}
		if step.Action != ActionGiveUp {
			p.after = time.Now().Add(step.Delay)
		}
		if step.Action == ActionBackground {
			p.mode = protocol.ModeBackground
		}
	}
	close(c.done)
	p.mu.Unlock()
	return c.value, c.err
}
