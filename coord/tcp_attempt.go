package coord

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/timeshim"
)

// TCPOptions pairs two independently authenticated private signals in
// initiator, responder order. Use a dedicated pair per attempt.
type TCPOptions struct {
	Signals [2]tcppath.Signal
	Clock   timeshim.Clock
	Limits  tcppath.Limits
	// Introduce authenticates this round's observations and authorizes the
	// exact targets. Typically call Host.IntroduceTCP and return the two
	// Remote values in recipient order. Keep leases valid through the round.
	//holepunch:callback
	Introduce func(context.Context, uint16) ([2]netip.AddrPort, error)
	// Recheck runs immediately before committing a matching pair.
	//holepunch:callback
	Recheck func(context.Context, uint16) error
}

// TCPRound records the samples, planned waits and actual scheduling
// lateness in signal order. No session bindings are retained.
type TCPRound struct {
	Samples    [2][]time.Duration
	Delay, Lag [2]time.Duration
	Failure    [2]tcppath.Reason
	Modes      [2]tcppath.Mode
	Committed  bool
}

// CoordinateTCP drives two tcppath.Attempt calls. Reachability evidence is
// a scheduling hint only. A listener on the responder wins a tie. Bound
// the entire exchange with ctx and close both signals on return.
func CoordinateTCP(ctx context.Context, o TCPOptions) (rounds []TCPRound, err error) {
	if life.IsNil(ctx) || o.Clock != nil && life.IsNil(o.Clock) || o.Introduce == nil || o.Recheck == nil {
		return nil, errors.New("coord: TCP context, introduction and recheck required")
	}
	o.Limits, err = o.Limits.Defaults()
	if err != nil {
		return nil, err
	}
	o.Clock = timeshim.Or(o.Clock)
	var reachable [2]bool
	err = bothTCP(ctx, func(ctx context.Context, i int) error {
		m, err := o.Signals[i].Read(ctx, tcppath.KindProposal, 0)
		reachable[i] = m.Reachable
		return err
	})
	if err != nil {
		return nil, err
	}
	count := max(o.Limits.Rounds, 0)
	inbound := reachable[0] || reachable[1]
	if inbound {
		count++
	}
	if count == 0 {
		err = bothTCP(ctx, func(ctx context.Context, i int) error {
			return o.Signals[i].Write(ctx, tcppath.Message{Kind: tcppath.KindStart, Limits: o.Limits, Round: 1})
		})
		return nil, errors.Join(tcppath.ErrExhausted, err)
	}
	for index := range count {
		var r TCPRound
		r.Modes = [2]tcppath.Mode{tcppath.Simultaneous, tcppath.Simultaneous}
		if inbound && index == 0 {
			r.Modes = [2]tcppath.Mode{tcppath.Active, tcppath.Passive}
			if !reachable[1] {
				r.Modes[0], r.Modes[1] = r.Modes[1], r.Modes[0]
			}
		}
		retry, err := o.coordinateRound(ctx, uint16(index+1), &r, index+1 < count)
		rounds = append(rounds, r)
		if err != nil || r.Committed {
			return rounds, err
		}
		if !retry {
			break
		}
	}
	return rounds, tcppath.ErrExhausted
}

func bothTCP(ctx context.Context, fn func(context.Context, int) error) error {
	g := life.New(ctx)
	done := make(chan struct{}, 2)
	for i := range 2 {
		g.Go("coord.tcp", func(ctx context.Context) {
			if err := fn(ctx, i); err != nil {
				g.Fail(err)
			}
			done <- struct{}{}
		})
	}
	for range 2 {
		select {
		case <-done:
		case <-g.Context().Done():
		}
	}
	err := context.Cause(g.Context())
	_ = g.Close(-1)
	return err
}

func (o TCPOptions) coordinateRound(ctx context.Context, n uint16, r *TCPRound, more bool) (bool, error) {
	setup, cancel := deadline.WithBudget(ctx, o.Clock, o.Limits.Budget, 1)
	defer cancel()
	err := bothTCP(setup, func(ctx context.Context, i int) error {
		s := o.Signals[i]
		if err := s.Write(ctx, tcppath.Message{Kind: tcppath.KindStart, Limits: o.Limits, Round: n, Mode: r.Modes[i]}); err != nil {
			return err
		}
		if r.Modes[i] == tcppath.Simultaneous {
			for j := range o.Limits.Samples {
				ping := tcppath.Message{Kind: tcppath.KindEcho, Round: n, Sequence: uint16(j + 1)}
				start := o.Clock.Now()
				if err := s.Write(ctx, ping); err != nil {
					return err
				}
				reply, err := s.Read(ctx, tcppath.KindEcho, n)
				if err != nil {
					return err
				}
				if reply.Sequence != ping.Sequence {
					return &tcppath.Error{Reason: tcppath.ReasonSignaling, Err: errors.New("stale TCP echo")}
				}
				r.Samples[i] = append(r.Samples[i], o.Clock.Now().Sub(start))
			}
		}
		ready, err := s.Read(ctx, tcppath.KindReady, n)
		r.Failure[i] = ready.Failure
		return err
	})
	if err != nil {
		return false, err
	}
	var remote [2]netip.AddrPort
	failure := firstFailure(r.Failure)
	if failure == "" {
		if pe := life.Safe("tcp.introduce", func() { remote, err = o.Introduce(setup, n) }); pe != nil {
			return false, pe
		}
		if err != nil {
			return false, err
		}
	}
	start := o.Clock.Now()
	if failure == "" {
		remaining := time.Duration(1<<63 - 1)
		if end, ok := setup.Deadline(); ok {
			remaining = end.Sub(start)
		}
		r.Delay = tcpDelays(r.Samples, remaining)
	}
	err = bothTCP(setup, func(ctx context.Context, i int) error {
		due := start.Add(r.Delay[i])
		if wait := due.Sub(o.Clock.Now()); wait > 0 {
			if err := timeshim.Sleep(ctx, o.Clock, wait); err != nil {
				return err
			}
		}
		r.Lag[i] = o.Clock.Now().Sub(due)
		return o.Signals[i].Write(ctx, tcppath.Message{Kind: tcppath.KindTarget, Round: n, Remote: remote[i], Failure: failure})
	})
	if err != nil {
		return false, err
	}
	cancel()
	// Bound reporting even when a peer disappears after receiving its
	// target. Leave one budget for the open and one for private signaling.
	ctx, finish := deadline.WithBudget(ctx, o.Clock, o.Limits.Budget, 2)
	defer finish()
	var proofs [2][32]byte
	// A canceled endpoint has no proof or local failure when the other
	// endpoint failed readiness or the active open already failed.
	readResult := func(ctx context.Context, i int) error {
		result, err := o.Signals[i].Read(ctx, tcppath.KindResult, n)
		if err != nil {
			return err
		}
		if r.Failure[i] != "" && r.Failure[i] != result.Failure {
			return &tcppath.Error{Reason: tcppath.ReasonSignaling, Err: errors.New("changed readiness failure")}
		}
		if result.Failure == "" && result.Proof == [32]byte{} && failure == "" &&
			(r.Modes[i] != tcppath.Passive || r.Failure[1-i] == "") {
			return &tcppath.Error{Reason: tcppath.ReasonSignaling, Err: errors.New("missing TCP proof")}
		}
		r.Failure[i], proofs[i] = result.Failure, result.Proof
		return nil
	}
	if active := slices.Index(r.Modes[:], tcppath.Active); active >= 0 && failure == "" {
		// The passive side waits for this notice before sending its result.
		if err := readResult(ctx, active); err != nil {
			return false, err
		}
		notice := tcppath.Message{Kind: tcppath.KindActiveResult, Round: n, Failure: r.Failure[active]}
		if err := o.Signals[1-active].Write(ctx, notice); err != nil {
			return false, err
		}
		err = readResult(ctx, 1-active)
	} else {
		err = bothTCP(ctx, readResult)
	}
	if err != nil {
		return false, err
	}
	if failure == "" {
		failure = firstFailure(r.Failure)
	}
	if slices.Contains(r.Failure[:], tcppath.ReasonUnsupported) {
		more = false
	}
	individual := r.Failure
	if failure == "" && subtle.ConstantTimeCompare(proofs[0][:], proofs[1][:]) != 1 {
		failure = tcppath.ReasonAuthentication
		r.Failure = [2]tcppath.Reason{failure, failure}
	}
	if failure == "" {
		if pe := life.Safe("tcp.recheck", func() { err = o.Recheck(ctx, n) }); pe != nil {
			return false, pe
		}
		if err != nil {
			return false, err
		}
	}
	v := tcppath.Message{Kind: tcppath.KindVerdict, Round: n, Failure: failure, Commit: failure == "", Retry: failure != "" && more}
	err = bothTCP(ctx, func(ctx context.Context, i int) error {
		reply := v
		reply.PeerFailure = individual[1-i]
		return o.Signals[i].Write(ctx, reply)
	})
	r.Committed = err == nil && v.Commit
	return v.Retry, err
}

func firstFailure(f [2]tcppath.Reason) tcppath.Reason {
	if f[0] != "" {
		return f[0]
	}
	return f[1]
}

func tcpDelays(samples [2][]time.Duration, remaining time.Duration) (delay [2]time.Duration) {
	var best [2]time.Duration
	for i, link := range samples {
		for _, d := range link {
			if d > 0 && (best[i] == 0 || d < best[i]) {
				best[i] = d
			}
		}
		if best[i] == 0 {
			return delay
		}
	}
	for i := range best {
		if d := (best[1-i] - best[i]) / 2; d > 0 && d < remaining {
			delay[i] = d
		}
	}
	return delay
}
