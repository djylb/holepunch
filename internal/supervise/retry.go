// Package supervise maintains a bounded set of transport generations for one
// authenticated pairing intent. It never owns the transport's wire protocol.
package supervise

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
)

type step struct {
	kind  Kind // zero terminates the path
	delay time.Duration
	mode  protocol.SessionMode
}

func schedule(err error, failures int, jitter func(time.Duration) time.Duration) step {
	if err == nil || errors.Is(err, hp.ErrClosed) || errors.Is(err, hp.ErrDenied) || errors.Is(err, context.Canceled) {
		return step{}
	}
	h, _ := errors.AsType[*hp.Error](err)
	if h == nil {
		h = &hp.Error{}
	}
	next := step{kind: Retrying, mode: protocol.ModeInteractive}
	base, ceiling := time.Second, 5*time.Minute
	switch reason := h.Reason; {
	case reason == protocol.ReasonCanceled && h.AbortedBy == "" && !errors.Is(err, context.DeadlineExceeded):
		return step{}
	case reason == protocol.ReasonInvalidArgument || reason == protocol.ReasonTokenMismatch || reason == protocol.ReasonProtocolViolation:
		return step{}
	case reason == protocol.ReasonControlVersionMismatch:
		return step{kind: Parked}
	case h.Advice == protocol.AdviceRelayOnly || reason == protocol.ReasonUDPBlocked || reason == protocol.ReasonNoCommonFamily:
		next.kind, base, ceiling = Parked, time.Hour, 24*time.Hour
	case h.Advice == protocol.AdviceBackgroundViable:
		next.mode, base, ceiling = protocol.ModeBackground, 30*time.Second, 30*time.Minute
	case reason == protocol.ReasonHardSymmetricRandom:
		next.kind, base, ceiling = Parked, time.Hour, 24*time.Hour
	case reason.Class() == protocol.ClassNATHard:
		base, ceiling = 15*time.Second, 30*time.Minute
	case reason.Class() == protocol.ClassFatal && reason != protocol.ReasonLocalPortBindFailed && reason != protocol.ReasonInternal:
		return step{kind: Parked}
	}
	for n := 1; n < failures && base < ceiling; n++ {
		base = min(2*base, ceiling)
	}
	if jitter == nil {
		jitter = rand.N[time.Duration]
	}
	next.delay = base/2 + jitter(base/2+1)
	if floor := min(h.RetryAfter, ceiling); floor > 0 {
		next.delay = max(next.delay, floor+jitter(floor/4+1))
	}
	return next
}
