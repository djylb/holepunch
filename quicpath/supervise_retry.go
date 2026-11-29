package quicpath

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/lifecycle/backoff"
)

type superviseStep struct {
	kind  superviseEventKind // zero terminates the path
	delay time.Duration
	mode  protocol.SessionMode
}

func superviseSchedule(err error, failures int, source backoff.Source) superviseStep {
	if err == nil || errors.Is(err, hp.ErrClosed) || errors.Is(err, hp.ErrDenied) || errors.Is(err, context.Canceled) {
		return superviseStep{}
	}
	h, _ := errors.AsType[*hp.Error](err)
	if h == nil {
		h = &hp.Error{}
	}
	next := superviseStep{kind: superviseRetrying, mode: protocol.ModeInteractive}
	base, ceiling := time.Second, 5*time.Minute
	switch reason := h.Reason; {
	case reason == protocol.ReasonCanceled && h.AbortedBy == "" && !errors.Is(err, context.DeadlineExceeded):
		return superviseStep{}
	case reason == protocol.ReasonInvalidArgument || reason == protocol.ReasonTokenMismatch || reason == protocol.ReasonProtocolViolation:
		return superviseStep{}
	case reason == protocol.ReasonControlVersionMismatch:
		return superviseStep{}
	case h.Advice == protocol.AdviceRelayOnly || reason == protocol.ReasonUDPBlocked || reason == protocol.ReasonNoCommonFamily:
		next.kind, base, ceiling = superviseParked, time.Hour, 24*time.Hour
	case h.Advice == protocol.AdviceBackgroundViable:
		next.mode, base, ceiling = protocol.ModeBackground, 30*time.Second, 30*time.Minute
	case reason == protocol.ReasonHardSymmetricRandom:
		next.kind, base, ceiling = superviseParked, time.Hour, 24*time.Hour
	case reason.Class() == protocol.ClassNATHard:
		base, ceiling = 15*time.Second, 30*time.Minute
	case reason.Class() == protocol.ClassFatal && reason != protocol.ReasonLocalPortBindFailed && reason != protocol.ReasonInternal:
		return superviseStep{kind: superviseParked}
	}
	if source == nil {
		source = superviseRetrySource{}
	}
	delay := backoff.Config{Initial: base, Max: ceiling, Factor: 2, Jitter: 0.5, Below: true}
	next.delay = delay.Delay(failures, source)
	if floor := min(h.RetryAfter, ceiling); floor > 0 {
		next.delay = max(next.delay, floor+time.Duration(source.Int64N(int64(floor/4)+1)))
	}
	return next
}

type superviseRetrySource struct{}

func (superviseRetrySource) Int64N(n int64) int64 { return rand.Int64N(n) }
