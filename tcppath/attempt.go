package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/tcpsock"
	"github.com/djylb/timeshim"
)

// Limits are agreed by the two endpoints and coordinator. Each endpoint
// checks the normalized values in KindStart before any observation.
type Limits struct {
	// Rounds is the number of simultaneous rounds (default three).
	// Negative disables simultaneous opens.
	Rounds int
	// Budget bounds each socket attempt, including authentication (default
	// five seconds). Setup has a separate budget of the same size.
	// Negative leaves all stage deadlines to the caller.
	Budget time.Duration
	// Samples is the echo count per link and simultaneous round (default
	// three). Negative disables compensation.
	Samples int
}

// Defaults expands zero values and checks the local limits.
func (l Limits) Defaults() (Limits, error) {
	if l.Rounds == 0 {
		l.Rounds = 3
	}
	if l.Samples == 0 {
		l.Samples = 3
	}
	if l.Budget == 0 {
		l.Budget = 5 * time.Second
	}
	l.Budget = max(-1, l.Budget)
	l.Rounds = max(-1, l.Rounds)
	l.Samples = max(-1, l.Samples)
	if l.Rounds > (1<<16)-2 || l.Samples >= 1<<16 {
		return Limits{}, errors.New("tcppath: count exceeds 16-bit field")
	}
	return l, nil
}

// Kind identifies an application signaling message.
type Kind uint8

// Signaling steps in a coordinated TCP attempt.
const (
	KindProposal     Kind = iota + 1 // endpoint announces inbound evidence
	KindStart                        // coordinator assigns a mode
	KindEcho                         // challenge and reply with the same sequence
	KindReady                        // observation available, or local failure
	KindTarget                       // authorized address, or other endpoint's failure
	KindResult                       // endpoint failure or session binding
	KindActiveResult                 // active outcome sent to the passive endpoint
	KindVerdict                      // commit, retry, or exhausted
)

// Message is a logical value, without a wire format. Round starts at one
// after KindProposal. A nonempty Failure means the step failed. Only KindResult
// carries Proof, a nonzero binding unique to this authenticated stream.
// KindStart carries normalized Limits. KindVerdict carries the overall
// Failure and the other endpoint's individual PeerFailure.
type Message struct {
	Limits                   Limits
	Remote                   netip.AddrPort
	Failure, PeerFailure     Reason
	Proof                    [32]byte
	Round, Sequence          uint16
	Kind                     Kind
	Mode                     Mode
	Reachable, Commit, Retry bool
}

// Signal carries one attempt on an authenticated, confidential, ordered
// channel. Bound decoded fields, enforce local destination policy in Receive,
// honor cancellation and discard the channel on signaling failure.
type Signal struct {
	//holepunch:callback
	Send func(context.Context, Message) error
	//holepunch:callback
	Receive func(context.Context) (Message, error)
}

// Write calls Send under a panic boundary.
func (s Signal) Write(ctx context.Context, m Message) (err error) {
	if err := life.Cause(ctx); err != nil {
		return err
	}
	if pe := life.Safe("tcp.send", func() { err = s.Send(ctx, m) }); pe != nil {
		return classified(pe, ReasonSignaling)
	}
	return classified(err, ReasonSignaling)
}

// Read requires the next expected message and round.
func (s Signal) Read(ctx context.Context, kind Kind, round uint16) (m Message, err error) {
	if err := life.Cause(ctx); err != nil {
		return m, err
	}
	if pe := life.Safe("tcp.receive", func() { m, err = s.Receive(ctx) }); pe != nil {
		return Message{}, classified(pe, ReasonSignaling)
	}
	if err != nil {
		return Message{}, classified(err, ReasonSignaling)
	}
	if !m.Failure.Valid() || !m.PeerFailure.Valid() {
		return Message{}, protocolError("unknown failure")
	}
	if m.Kind != kind || m.Round != round || kind < KindProposal || kind > KindVerdict {
		return Message{}, protocolError("unexpected signaling message")
	}
	if kind != KindVerdict && (m.Commit || m.Retry || m.PeerFailure != "") ||
		(kind != KindResult || m.Failure != "") && m.Proof != [32]byte{} ||
		kind < KindReady && m.Failure != "" ||
		kind != KindEcho && m.Sequence != 0 ||
		kind != KindProposal && m.Reachable ||
		kind != KindTarget && m.Remote != (netip.AddrPort{}) ||
		kind != KindStart && (m.Mode != 0 || m.Limits != (Limits{})) {
		return Message{}, protocolError("invalid signaling fields")
	}
	return m, life.Cause(ctx)
}

// AttemptOptions configures one family and one private signal. Give the
// parent context a deadline covering setup, direct opens and decisions.
type AttemptOptions struct {
	Signal  Signal
	Limits  Limits
	Sockets tcpsock.Config
	Policy  Policy
	// Reachable means the application has evidence for an inbound open
	// (an unchanged public address, configured address or current lease).
	Reachable bool
	// Local supplies a concrete local IP for each round. Use port zero for
	// automatic allocation, or a different dedicated port each time.
	//holepunch:callback
	Local func(round uint16) netip.AddrPort
	// Observe opens and authenticates this round's observation with dial.
	// It may return a release function as in Options.Exchange.
	//holepunch:callback
	Observe func(context.Context, uint16, netip.AddrPort, DialFunc) (func() error, error)
	// Authenticate verifies the peer and returns the stream and a shared
	// attempt- and round-bound proof, e.g. a TLS exporter. Passive mode
	// can call it again on another stream after a rejection.
	//holepunch:callback
	Authenticate func(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error)
}

// Round separates the local outcome from the other endpoint's report.
// Either can be empty on an uncommitted round.
type Round struct {
	Failure, PeerFailure Reason
	DispatchLag          time.Duration
	Redials              int
	Mode                 Mode
	Accepted             bool
}

// ErrExhausted matches attempts with no remaining usable TCP candidates,
// including when either endpoint reports ReasonUnsupported.
var ErrExhausted = errors.New("candidates exhausted")

// ErrLimitsMismatch indicates that the coordinator sent different limits.
var ErrLimitsMismatch = errors.New("TCP limits mismatch")

var errPeerStopped = errors.New("peer unavailable")

// Attempt returns a stream only after both bindings match and the
// coordinator commits. On all other paths it closes provisional streams.
func Attempt(ctx context.Context, o AttemptOptions) (net.Conn, []Round, error) {
	return attempt(ctx, o, func(o Options) binder { return o.bind })
}

func attempt(ctx context.Context, o AttemptOptions, bind func(Options) binder) (net.Conn, []Round, error) {
	l, err := o.Limits.Defaults()
	if err != nil {
		return nil, nil, err
	}
	if life.IsNil(ctx) || o.Policy.Clock != nil && life.IsNil(o.Policy.Clock) || o.Local == nil || o.Observe == nil || o.Authenticate == nil || o.Signal.Send == nil || o.Signal.Receive == nil {
		return nil, nil, errors.New("tcppath: invalid attempt callback, clock or context")
	}
	o.Limits = l
	o.Policy.Clock = timeshim.Or(o.Policy.Clock)
	s := o.Signal
	if err := s.Write(ctx, Message{Kind: KindProposal, Reachable: o.Reachable}); err != nil {
		return nil, nil, err
	}
	var rounds []Round
	used := make(map[uint16]bool)
	left := max(l.Rounds, 0)
	for {
		n := uint16(len(rounds) + 1)
		start, err := s.Read(ctx, KindStart, n)
		if err != nil {
			return nil, rounds, err
		}
		if start.Limits != l {
			return nil, rounds, &Error{ReasonSignaling, ErrLimitsMismatch}
		}
		if start.Mode == 0 && left == 0 && n == 1 {
			return nil, nil, ErrExhausted
		}
		if start.Mode == Simultaneous {
			left--
		} else if n != 1 || start.Mode != Active && (start.Mode != Passive || !o.Reachable) {
			return nil, rounds, protocolError("invalid inbound plan")
		}
		if left < 0 {
			return nil, rounds, protocolError("too many rounds")
		}
		r, stats, again, err := o.round(ctx, start, used, bind)
		rounds = append(rounds, stats)
		if again && left == 0 {
			return nil, rounds, protocolError("retry beyond round limit")
		}
		if !again {
			return r, rounds, err
		}
	}
}

func (o AttemptOptions) round(ctx context.Context, start Message, used map[uint16]bool, bind func(Options) binder) (net.Conn, Round, bool, error) {
	n, s, clock := start.Round, o.Signal, o.Policy.Clock
	stats := Round{Mode: start.Mode}
	setup, end := deadline.WithBudget(ctx, clock, o.Limits.Budget, 1)
	defer end()
	probes := life.New(setup)
	defer func() { _ = probes.Close(-1) }()
	done := make(chan error, 1)
	probes.Go("tcp.echo", func(ctx context.Context) { done <- o.echo(ctx, start) })
	var target time.Time
	var proof [32]byte
	var signalErr error
	socket := life.New(ctx)
	defer func() { _ = socket.Close(-1) }()
	var activeDone chan error
	var activeFailure Reason
	ready := false
	exchange := func(failure Reason, local netip.AddrPort) (Message, error) {
		ready = true
		select {
		case signalErr = <-done:
		case <-probes.Context().Done():
			signalErr = life.Cause(probes.Context())
		}
		if signalErr == nil {
			signalErr = s.Write(setup, Message{Kind: KindReady, Round: n, Failure: failure})
		}
		var m Message
		if signalErr == nil {
			m, signalErr = s.Read(setup, KindTarget, n)
		}
		target = clock.Now()
		if signalErr != nil {
			return m, signalErr
		}
		if m.Failure != "" {
			return m, errPeerStopped
		}
		if failure != "" {
			signalErr = protocolError("target after failed readiness")
			return m, signalErr
		}
		if !validPeer(local, m.Remote) {
			signalErr = protocolError("invalid peer endpoint")
			return m, signalErr
		}
		if start.Mode == Passive {
			// Only this reader uses the signal until it has joined. A
			// refusal interrupts both Accept and any pending handshake.
			activeDone = make(chan error, 1)
			socket.Go("tcp.active", func(ctx context.Context) {
				report, stop := deadline.WithBudget(ctx, clock, o.Limits.Budget, 2)
				defer stop()
				notice, err := s.Read(report, KindActiveResult, n)
				activeFailure = notice.Failure
				if err != nil {
					socket.Fail(err)
				} else if notice.Failure != "" {
					socket.Fail(errPeerStopped)
				}
				activeDone <- err
			})
		}
		return m, nil
	}
	opts := Options{Mode: start.Mode, Sockets: o.Sockets, Policy: o.Policy}
	opts.Exchange = func(_ context.Context, local netip.AddrPort, dial DialFunc) (netip.AddrPort, func() error, error) {
		if used[local.Port()] {
			return netip.AddrPort{}, nil, &Error{ReasonPortBusy, errors.New("reused round port")}
		}
		used[local.Port()] = true
		release, err := o.Observe(setup, n, local, dial)
		if err != nil {
			return netip.AddrPort{}, release, err
		}
		m, err := exchange("", local)
		return m.Remote, release, err
	}
	opts.Authenticate = func(ctx context.Context, c net.Conn) (net.Conn, error) {
		conn, key, err := o.Authenticate(ctx, n, c)
		if err == nil && key == [32]byte{} {
			err = errors.New("empty proof")
		}
		proof = key
		return conn, err
	}
	var r opened
	if pe := life.Safe("tcp.local", func() { opts.Local = o.Local(n) }); pe != nil {
		r.err = pe
	} else {
		r = connectRound(socket.Context(), opts, bind(opts), o.Limits.Budget)
		if !r.started.IsZero() {
			stats.DispatchLag = r.started.Sub(target)
		}
	}
	stats.Accepted, stats.Redials, stats.Failure = r.accepted, r.redials, classify(r.err, ReasonSocket)
	if activeDone != nil {
		signalErr = <-activeDone
	}
	if errors.Is(r.err, errPeerStopped) {
		stats.Failure = ""
	}
	if !ready {
		_, _ = exchange(stats.Failure, netip.AddrPort{})
	}
	committed := false
	defer func() {
		if !committed && r.conn != nil {
			closeStream(r.conn)
		}
	}()
	if signalErr != nil {
		return nil, stats, false, signalErr
	}
	if r.err != nil {
		proof = [32]byte{}
	}
	// A fast refusal may have to wait out the peer's entire socket
	// budget plus signaling. Retain any earlier parent deadline.
	report, stop := deadline.WithBudget(ctx, clock, o.Limits.Budget, 2)
	defer stop()
	if err := s.Write(report, Message{Kind: KindResult, Round: n, Proof: proof, Failure: stats.Failure}); err != nil {
		return nil, stats, false, err
	}
	v, err := s.Read(report, KindVerdict, n)
	if err != nil {
		return nil, stats, false, err
	}
	if activeDone != nil && v.PeerFailure != activeFailure {
		return nil, stats, false, protocolError("inconsistent active outcome")
	}
	stats.PeerFailure = v.PeerFailure
	if v.Commit {
		if r.err != nil || v.Retry || v.Failure != "" || v.PeerFailure != "" {
			return nil, stats, false, protocolError("invalid commit")
		}
		committed = true
		return r.conn, stats, false, nil
	}
	if v.Failure == "" || v.Retry && (stats.Failure == ReasonUnsupported || stats.PeerFailure == ReasonUnsupported) {
		return nil, stats, false, protocolError("invalid failure verdict")
	}
	if stats.Failure == "" {
		if stats.PeerFailure != "" {
			r.err = &Error{ReasonPeer, errors.New(string(stats.PeerFailure))}
		} else {
			if v.Failure != ReasonAuthentication || r.err != nil {
				return nil, stats, false, protocolError("unexplained failure verdict")
			}
			stats.Failure = v.Failure
			r.err = &Error{stats.Failure, errors.New("uncommitted stream")}
		}
	}
	if v.Retry {
		return nil, stats, true, nil
	}
	return nil, stats, false, errors.Join(ErrExhausted, r.err)
}

func (o AttemptOptions) echo(ctx context.Context, start Message) error {
	if start.Mode != Simultaneous {
		return nil
	}
	for i := range o.Limits.Samples {
		m, err := o.Signal.Read(ctx, KindEcho, start.Round)
		if err != nil {
			return err
		}
		if m.Sequence != uint16(i+1) {
			return protocolError("unexpected echo")
		}
		if err := o.Signal.Write(ctx, Message{Kind: KindEcho, Round: start.Round, Sequence: m.Sequence}); err != nil {
			return err
		}
	}
	return nil
}
