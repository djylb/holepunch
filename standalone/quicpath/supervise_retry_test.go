package quicpath

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
)

func TestSchedule(t *testing.T) {
	herr := func(r protocol.Reason, adv protocol.Advice, after time.Duration) error {
		return fmt.Errorf("wrapped: %w", &hp.Error{Reason: r, Advice: adv, RetryAfter: after})
	}
	for _, tc := range []struct {
		name     string
		err      error
		attempt  int
		action   string
		min, max time.Duration
	}{
		{"success", nil, 1, "stop", 0, 0},
		{"closed", &hp.Error{Reason: protocol.ReasonCanceled, Err: hp.ErrClosed}, 1, "stop", 0, 0},
		{"canceled", herr(protocol.ReasonCanceled, "", 0), 1, "stop", 0, 0},
		{"context", context.Canceled, 1, "stop", 0, 0},
		{"canceled by the server", &hp.Error{Reason: protocol.ReasonCanceled, AbortedBy: protocol.RoleServer}, 1, "retrying", 500 * time.Millisecond, time.Second},
		{"plain error", errors.New("dial"), 1, "retrying", 500 * time.Millisecond, time.Second},
		{"transient", herr(protocol.ReasonPeerOffline, "", 0), 1, "retrying", 500 * time.Millisecond, time.Second},
		{"transient third", herr(protocol.ReasonControlTimeout, "", 0), 3, "retrying", 2 * time.Second, 4 * time.Second},
		{"transient capped", herr(protocol.ReasonProbeTimeout, "", 0), 1000, "retrying", 150 * time.Second, 5 * time.Minute},
		{"zero attempt", herr(protocol.ReasonProbeTimeout, "", 0), 0, "retrying", 500 * time.Millisecond, time.Second},
		{"retry after", herr(protocol.ReasonServerBusy, "", time.Minute), 1, "retrying", time.Minute, 75 * time.Second},
		{"retry after capped", herr(protocol.ReasonServerBusy, "", 49*24*time.Hour), 1, "retrying", 5 * time.Minute, 375 * time.Second},
		{"relay only long run", herr(protocol.ReasonUDPBlocked, "", 0), 23, "parked", 12 * time.Hour, 24 * time.Hour},
		{"relay only longer", herr(protocol.ReasonUDPBlocked, "", 0), 30, "parked", 12 * time.Hour, 24 * time.Hour},
		{"background long run", herr(protocol.ReasonHardSymmetricRandom, protocol.AdviceBackgroundViable, 0), 30, "background", 15 * time.Minute, 30 * time.Minute},
		{"huge attempt", herr(protocol.ReasonProbeTimeout, "", 0), math.MaxInt, "retrying", 150 * time.Second, 5 * time.Minute},
		{"deadline", &hp.Error{Reason: protocol.ReasonCanceled, Err: context.DeadlineExceeded}, 1, "retrying", 500 * time.Millisecond, time.Second},
		{"plain deadline", context.DeadlineExceeded, 1, "retrying", 500 * time.Millisecond, time.Second},
		{"unknown reason", herr("future_reason", "", 0), 1, "retrying", 500 * time.Millisecond, time.Second},
		{"bind failed", herr(protocol.ReasonLocalPortBindFailed, "", 0), 1, "retrying", 500 * time.Millisecond, time.Second},
		{"nat hard retry", herr(protocol.ReasonCandidateTimeout, "", 0), 2, "retrying", 15 * time.Second, 30 * time.Second},
		{"nat hard", herr(protocol.ReasonHardSymmetricRandom, "", 0), 1, "parked", 30 * time.Minute, time.Hour},
		{"background advice", herr(protocol.ReasonProbeTimeout, protocol.AdviceBackgroundViable, 0), 2, "background", 30 * time.Second, time.Minute},
		{"background capped", herr(protocol.ReasonHardSymmetricRandom, protocol.AdviceBackgroundViable, 0), 40, "background", 15 * time.Minute, 30 * time.Minute},
		{"nat hard capped", herr(protocol.ReasonOneWayUDPOnly, "", 0), 100, "retrying", 15 * time.Minute, 30 * time.Minute},
		{"relay advice", herr(protocol.ReasonCandidateTimeout, protocol.AdviceRelayOnly, 0), 1, "parked", 30 * time.Minute, time.Hour},
		{"udp blocked", herr(protocol.ReasonUDPBlocked, "", 0), 2, "parked", time.Hour, 2 * time.Hour},
		{"relay capped", herr(protocol.ReasonNoCommonFamily, "", 0), 9, "parked", 12 * time.Hour, 24 * time.Hour},
		{"version", herr(protocol.ReasonControlVersionMismatch, "", 0), 1, "stop", 0, 0},
		{"token with advice", herr(protocol.ReasonTokenMismatch, protocol.AdviceBackgroundViable, 0), 1, "stop", 0, 0},
		{"fatal", herr(protocol.ReasonInvalidArgument, "", 0), 1, "stop", 0, 0},
		{"internal", herr(protocol.ReasonInternal, "", 0), 1, "retrying", 500 * time.Millisecond, time.Second},
		{"token", herr(protocol.ReasonTokenMismatch, "", 0), 1, "stop", 0, 0},
		{"fatal with advice", herr(protocol.ReasonTransportMismatch, protocol.AdviceRelayOnly, 0), 1, "parked", 30 * time.Minute, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, upper := range []bool{false, true} {
				a := superviseSchedule(tc.err, tc.attempt, superviseExtremeSample(upper))
				action := a.kind.String()
				if a.kind == 0 {
					action = "stop"
				}
				if a.mode == protocol.ModeBackground {
					action = "background"
				}
				want := tc.min
				if upper {
					want = tc.max
				}
				if action != tc.action || a.delay != want {
					t.Fatalf("got %s %v, want %s %v", action, a.delay, tc.action, want)
				}
			}
		})
	}
}

type superviseExtremeSample bool

func (upper superviseExtremeSample) Int64N(n int64) int64 {
	if upper {
		return n - 1
	}
	return 0
}
