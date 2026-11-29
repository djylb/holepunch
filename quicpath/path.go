package quicpath

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/quicpath/internal/supervise"
)

// EventKind identifies an update on a maintained path.
type EventKind uint8

// String returns the event name, or unknown for an unrecognized kind.
func (k EventKind) String() string { return supervise.Kind(k).String() }

// Path events report deliveries, losses, scheduled waits and occupied generation slots.
const (
	Up       = EventKind(supervise.Up)
	Down     = EventKind(supervise.Down)
	Parked   = EventKind(supervise.Parked)
	Retrying = EventKind(supervise.Retrying)
	Blocked  = EventKind(supervise.Blocked)
)

// ErrGenerationsBusy means both delivered generations are still in use.
var ErrGenerationsBusy = errors.New("quicpath: both generations in use")

// PathEvent describes one generation or its next scheduled attempt.
type PathEvent struct {
	Kind    EventKind
	Attempt uint64
	Direct  *Direct
	Err     error
	At      time.Time
	Delay   time.Duration
	Until   time.Time
	Mode    protocol.SessionMode
}

// PathState is an instantaneous snapshot. Current is a borrowed handle.
type PathState struct {
	Current      *Direct
	Err          error
	Generation   uint64
	BlockedCount uint64
	Failures     int
	Blocked      bool
	Closed       bool
}

// Path owns the attempts and live generations of one pairing intent.
type Path struct {
	once sync.Once
	path *supervise.Path[*Direct, PathEvent]
}

func (p *Path) core() *supervise.Path[*Direct, PathEvent] {
	invalid := func() *supervise.Path[*Direct, PathEvent] {
		return supervise.Ended[*Direct, PathEvent](&hp.Error{Reason: protocol.ReasonInvalidArgument})
	}
	if p == nil {
		return invalid()
	}
	p.once.Do(func() {
		if p.path == nil {
			p.path = invalid()
		}
	})
	return p.path
}

// Maintain starts a path. The owner reads Events; other users may Wait for a
// borrowed handle without competing for events.
func (e *Endpoint) Maintain(ctx context.Context, open OpenFunc, opt PathOptions) *Path {
	ctx, release, err := e.pathContext(ctx, opt)
	if err != nil {
		return &Path{path: supervise.Ended[*Direct, PathEvent](err)}
	}
	if open == nil {
		release()
		return &Path{path: supervise.Ended[*Direct, PathEvent](invalid("open"))}
	}
	opt.Peer = bytes.Clone(opt.Peer)
	var skip uint64
	cfg := supervise.Config[*Direct, PathEvent]{
		Clock:   e.pathClock(),
		Attempt: hp.AttemptInfo{Peer: opt.Peer, Role: opt.ExpectRole, Mode: opt.Mode},
		Deliver: func(ctx context.Context, info hp.AttemptInfo) (*Direct, error) {
			return e.deliver(ctx, open, opt, info, &skip)
		},
		Ending: (*Direct).ending, Track: (*Direct).track,
		Fatal: func(err error) bool {
			return errors.Is(err, ErrPin) || errors.Is(err, ErrNoPin) || errors.Is(err, ErrRole)
		},
		Event: func(ev supervise.Event[*Direct]) PathEvent {
			return PathEvent{Kind: EventKind(ev.Kind), Attempt: ev.Attempt, Direct: ev.Direct, Err: ev.Err, At: ev.At, Delay: ev.Delay, Until: ev.Until, Mode: ev.Mode}
		},
		Finish:          func(err error) { e.noteCleanup(err); release() },
		GenerationsBusy: ErrGenerationsBusy,
		WaitForNetwork:  opt.WaitForNetworkOnLongBackoff,
	}
	return &Path{path: supervise.New(ctx, cfg)}
}

// Current borrows the latest published generation while it remains live.
func (p *Path) Current() *Direct { return p.State().Current }

// Wait waits for a current generation or termination of the path or ctx.
func (p *Path) Wait(ctx context.Context) (*Direct, error) { return p.core().Wait(ctx) }

// State returns a consistent snapshot of the path.
func (p *Path) State() PathState { return PathState(p.core().State()) }

// Revoke withdraws authorization, stops the path and waits for all owned
// generations to close. Call it from outside the path's attempt callbacks.
func (p *Path) Revoke(cause error) { p.core().Revoke(cause) }

// Events returns the ordered stream for the path's single event owner.
// Its buffer holds two events. A send that finds it full pauses supervision.
func (p *Path) Events() <-chan PathEvent { return p.core().Events() }

// NetworkChanged invalidates the in-flight attempt and requests a replacement.
func (p *Path) NetworkChanged() { p.core().NetworkChanged() }

// Err returns the terminal cause. A normal Close leaves it nil.
func (p *Path) Err() error { return p.State().Err }

// Close stops the path and waits for all owned generations to be released.
func (p *Path) Close() error { return p.core().Close() }
