package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/tcpsock"
	"github.com/djylb/timeshim"
)

// Limits are local settings agreed by the two endpoints and coordinator.
type Limits struct {
	// Rounds is the number of simultaneous rounds (default three).
	// Negative disables simultaneous opens.
	Rounds int
	// Budget bounds each socket attempt, including authentication (default
	// five seconds). Setup has a separate budget of the same size.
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
	if l.Budget < 0 || l.Rounds > (1<<16)-2 || l.Samples >= 1<<16 {
		return Limits{}, errors.New("tcppath: negative budget or count exceeds 16-bit field")
	}
	return l, nil
}

// Kind identifies an application signaling message.
type Kind uint8

const (
	Proposal Kind = iota + 1 // endpoint announces inbound evidence
	Start                    // coordinator assigns a mode
	Echo                     // challenge and reply with the same sequence
	Ready                    // observation available, or local failure
	Target                   // authorized address, or other endpoint's failure
	Result                   // endpoint failure or session binding
	Verdict                  // commit, retry, or exhausted
)

// Message is a logical value, without a wire format. Round starts at one
// after Proposal. A nonempty Failure means the step failed. Only Result
// carries Proof, a nonzero binding unique to this authenticated stream.
type Message struct {
	Remote                   netip.AddrPort
	Failure                  Reason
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
	if err = life.Cause(ctx); err != nil {
		return err
	}
	if pe := life.Safe("tcp.send", func() { err = s.Send(ctx, m) }); pe != nil {
		return pe
	}
	return err
}

// Read requires the next expected message and round.
func (s Signal) Read(ctx context.Context, kind Kind, round uint16) (m Message, err error) {
	if err = life.Cause(ctx); err != nil {
		return m, err
	}
	if pe := life.Safe("tcp.receive", func() { m, err = s.Receive(ctx) }); pe != nil {
		return Message{}, pe
	}
	if err != nil {
		return Message{}, err
	}
	switch m.Failure {
	case "", Reset, Timeout, WrongSource, Authentication, PortBusy, Unsupported, Canceled, Signaling, Socket:
	default:
		return Message{}, errors.New("tcppath: unknown failure")
	}
	if m.Kind != kind || m.Round != round {
		return Message{}, errors.New("tcppath: unexpected signaling message")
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
	// attempt- and round-bound proof, e.g. a TLS exporter.
	//holepunch:callback
	Authenticate func(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error)
}

// Round reports local diagnostics without addresses or authentication data.
type Round struct {
	Failure     Reason
	DispatchLag time.Duration
	Redials     int
	Mode        Mode
	Accepted    bool
}

// ErrExhausted matches attempts that used all available TCP candidates.
var ErrExhausted = errors.New("tcppath: candidates exhausted")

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
	if err = s.Write(ctx, Message{Kind: Proposal, Reachable: o.Reachable}); err != nil {
		return nil, nil, err
	}
	var rounds []Round
	used := make(map[uint16]bool)
	left := max(l.Rounds, 0)
	for {
		n := uint16(len(rounds) + 1)
		start, err := s.Read(ctx, Start, n)
		if err != nil {
			return nil, rounds, err
		}
		if start.Mode == 0 && left == 0 && n == 1 {
			return nil, nil, ErrExhausted
		}
		if start.Mode == Simultaneous {
			left--
		} else if n != 1 || start.Mode != Active && (start.Mode != Passive || !o.Reachable) {
			return nil, rounds, errors.New("tcppath: invalid inbound plan")
		}
		if left < 0 {
			return nil, rounds, errors.New("tcppath: too many rounds")
		}
		r, stats, again, err := o.round(ctx, start, used, bind)
		rounds = append(rounds, stats)
		if err != nil || !again {
			return r, rounds, err
		}
	}
}

func (o AttemptOptions) round(ctx context.Context, start Message, used map[uint16]bool, bind func(Options) binder) (net.Conn, Round, bool, error) {
	n, s, clock := start.Round, o.Signal, o.Policy.Clock
	stats := Round{Mode: start.Mode}
	setup, end := timeshim.WithTimeout(ctx, clock, o.Limits.Budget)
	defer end()
	probes := life.New(setup)
	defer probes.Close(-1)
	done := make(chan error, 1)
	probes.Go("tcp.echo", func(ctx context.Context) { done <- o.echo(ctx, start) })
	var target time.Time
	var proof [32]byte
	var signalErr error
	ready := false
	exchange := func(failure Reason) (Message, error) {
		ready = true
		select {
		case signalErr = <-done:
		case <-probes.Context().Done():
			signalErr = life.Cause(probes.Context())
		}
		if signalErr == nil {
			signalErr = s.Write(setup, Message{Kind: Ready, Round: n, Failure: failure})
		}
		var m Message
		if signalErr == nil {
			m, signalErr = s.Read(setup, Target, n)
		}
		target = clock.Now()
		if signalErr != nil {
			return m, signalErr
		}
		if m.Failure != "" {
			return m, &Error{m.Failure, errors.New("peer unavailable")}
		}
		return m, nil
	}
	opts := Options{Mode: start.Mode, Sockets: o.Sockets, Policy: o.Policy}
	opts.Exchange = func(_ context.Context, local netip.AddrPort, dial DialFunc) (netip.AddrPort, func() error, error) {
		if used[local.Port()] {
			return netip.AddrPort{}, nil, &Error{PortBusy, errors.New("reused round port")}
		}
		used[local.Port()] = true
		release, err := o.Observe(setup, n, local, dial)
		if err != nil {
			return netip.AddrPort{}, release, err
		}
		m, err := exchange("")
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
		r = connectRound(ctx, opts, bind(opts), o.Limits.Budget)
		if !r.started.IsZero() {
			stats.DispatchLag = r.started.Sub(target)
		}
	}
	stats.Accepted, stats.Redials, stats.Failure = r.accepted, r.redials, classify(r.err, Socket)
	if !ready {
		_, _ = exchange(stats.Failure)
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
	report, stop := timeshim.WithDeadline(ctx, clock, clock.Now().Add(o.Limits.Budget).Add(o.Limits.Budget))
	defer stop()
	if err := s.Write(report, Message{Kind: Result, Round: n, Proof: proof, Failure: stats.Failure}); err != nil {
		return nil, stats, false, err
	}
	v, err := s.Read(report, Verdict, n)
	if err != nil {
		return nil, stats, false, err
	}
	if v.Commit {
		if r.err != nil || v.Retry || v.Failure != "" {
			return nil, stats, false, errors.New("tcppath: invalid commit")
		}
		committed = true
		return r.conn, stats, false, nil
	}
	if stats.Failure == "" {
		stats.Failure = v.Failure
		if stats.Failure == "" {
			stats.Failure = Authentication
		}
		r.err = &Error{stats.Failure, errors.New("uncommitted stream")}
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
		m, err := o.Signal.Read(ctx, Echo, start.Round)
		if err != nil {
			return err
		}
		if m.Sequence != uint16(i+1) {
			return errors.New("tcppath: unexpected echo")
		}
		if err := o.Signal.Write(ctx, Message{Kind: Echo, Round: start.Round, Sequence: m.Sequence}); err != nil {
			return err
		}
	}
	return nil
}
