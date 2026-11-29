package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/timeshim"
)

// OpenRequest asks to pair the peer authenticated at ingress with a registered host.
type OpenRequest struct {
	Peer     holepunch.PeerID
	Mode     protocol.SessionMode
	HostID   string
	DialerID string // optional display name, self-declared
	Metadata map[string]string
}

// Session is a single-use rendezvous for two authorized streams.
type Session struct {
	b         *Broker
	host      *Host
	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	ready     chan struct{}
	info      proto.SessionInfo
	mode      protocol.SessionMode
	ticketSum secret
	deadline  time.Time
	// Guarded by b.mu. The request worker consumes the two signals exactly once.
	signals [2]holepunch.Signal
	joined  bool
	paired  bool
}

// Open reserves admission before authorization and notifies the current
// registration. The request ID and both role bindings belong to the broker.
func (b *Broker) Open(req OpenRequest) (*Session, error) {
	if !proto.ValidName(req.HostID) || req.DialerID != "" && !proto.ValidName(req.DialerID) ||
		len(req.Peer) == 0 || len(req.Peer) > proto.MaxPeerBytes ||
		!req.Mode.Valid() {
		return nil, fmt.Errorf("%w: host, peer or mode", ErrInvalidRequest)
	}
	b.mu.Lock()
	h := b.hosts[req.HostID]
	switch {
	case b.closed:
		b.mu.Unlock()
		return nil, ErrClosed
	case h == nil:
		b.mu.Unlock()
		return nil, ErrHostNotFound
	case b.pending >= b.maxPending:
		b.mu.Unlock()
		return nil, ErrPendingFull
	}
	b.pending++
	hi := h.infoLocked()
	b.mu.Unlock()
	indexed := false
	defer func() {
		if !indexed {
			b.mu.Lock()
			b.pending--
			b.mu.Unlock()
		}
	}()
	req.Peer = bytes.Clone(req.Peer)
	var timer *timeshim.ChanTimer
	var deadline time.Time
	if err := life.Safe("broker.join.timer", func() { deadline = b.clock.Now().Add(b.joinTimeout); timer = timeshim.NewTimer(b.clock, b.joinTimeout) }); err != nil {
		return nil, err
	}
	defer func() {
		if !indexed {
			_ = life.Safe("broker.join.stop", func() { timer.Stop() })
		}
	}()
	policy, err := b.policy(req, hi)
	if err != nil {
		return nil, err
	}
	select {
	case <-timer.C:
		return nil, context.DeadlineExceeded
	default:
	}
	ticket, sum := newSecret()
	ctx, cancel := context.WithCancel(b.group.Context())
	s := &Session{
		b: b, host: h, ctx: ctx, cancel: cancel, done: make(chan struct{}), ready: make(chan struct{}),
		deadline: deadline, ticketSum: sum, mode: req.Mode,
		info: proto.SessionInfo{
			SessionID: rand.Text(), HostID: req.HostID, DialerPeer: req.Peer, DialerID: req.DialerID,
			HostMetadata: maps.Clone(h.metadata), DialerMetadata: maps.Clone(req.Metadata), Policy: policy,
		},
	}
	b.mu.Lock()
	if b.closed || h.gone {
		closed := b.closed
		b.mu.Unlock()
		cancel()
		if closed {
			return nil, ErrClosed
		}
		return nil, ErrHostNotFound
	}
	b.sessions[s.ID()] = s
	h.sessions[s.ID()] = s
	indexed = true
	b.group.Go("broker.pair", func(context.Context) { s.run(timer) })
	b.mu.Unlock()
	in := proto.Incoming{SessionID: s.ID(), Ticket: ticket, DialerID: req.DialerID, DialerMetadata: maps.Clone(req.Metadata)}
	if err := h.notify(ctx, in); err != nil {
		s.Cancel()
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	return s, nil
}

// policy runs the Authorize hook and canonicalises its policy. The hook
// gets copies of the metadata, and its error is formatted inside the
// recover boundary, since the error's methods are the hook's code too.
func (b *Broker) policy(req OpenRequest, hi HostInfo) (proto.AccessPolicy, error) {
	if b.authorize == nil {
		return proto.AccessPolicy{}, nil
	}
	req.Metadata = maps.Clone(req.Metadata)
	req.Peer = bytes.Clone(req.Peer)
	var (
		p   proto.AccessPolicy
		err error
	)
	perr := life.Safe("broker.Authorize", func() {
		if p, err = b.authorize(req, hi); err != nil {
			err = fmt.Errorf("%w: %v", ErrRefused, err) //nolint:errorlint // Only the trusted sentinel enters the chain so callers cannot invoke the hook's error methods.
		}
	})
	if perr != nil {
		return proto.AccessPolicy{}, fmt.Errorf("%w: authorize failed", ErrRefused)
	}
	if err != nil {
		return proto.AccessPolicy{}, err
	}
	if len(p.Targets) > proto.MaxTargets {
		return proto.AccessPolicy{}, fmt.Errorf("broker: Authorize returned %d targets > %d", len(p.Targets), proto.MaxTargets)
	}
	out := proto.AccessPolicy{Targets: make([]string, 0, len(p.Targets))}
	for _, t := range p.Targets {
		c, err := proto.CanonicalTarget(t)
		if err != nil {
			return proto.AccessPolicy{}, fmt.Errorf("broker: Authorize returned target %q: %w", t, err)
		}
		out.Targets = append(out.Targets, c)
	}
	if len(out.Targets) == 0 {
		out.Targets = nil
	}
	return out, nil
}

// Join redeems the one-time ticket on the responder's dedicated stream.
func (b *Broker) Join(id, ticket string) (*Session, error) {
	var now time.Time
	if err := life.Safe("broker.clock", func() { now = b.clock.Now() }); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[id]
	if s == nil || s.joined || s.host.gone || s.ctx.Err() != nil || !now.Before(s.deadline) || !s.ticketSum.matches(ticket) {
		return nil, ErrSessionNotFound
	}
	s.joined = true
	return s, nil
}

// ID is the broker request identifier used on registration and reporting streams.
func (s *Session) ID() string { return s.info.SessionID }

// Info returns an independent copy of the description sent to both peers.
func (s *Session) Info() proto.SessionInfo { return s.info.Clone() }

// Offer consumes the dedicated signal for role. Once both are present,
// the broker transfers them together to the pairing host.
func (s *Session) Offer(role protocol.Role, sig holepunch.Signal) error {
	if life.IsNil(sig) {
		return ErrInvalidRequest
	}
	var err error
	b := s.b
	var now time.Time
	if err := life.Safe("broker.clock", func() { now = b.clock.Now() }); err != nil {
		closeSignal(sig)
		return err
	}
	b.mu.Lock()
	i := 0
	if role == protocol.RoleResponder {
		i = 1
	}
	switch {
	case role != protocol.RoleInitiator && role != protocol.RoleResponder:
		err = ErrInvalidRequest
	case b.closed:
		err = ErrClosed
	case b.sessions[s.ID()] != s || s.paired || s.host.gone || s.ctx.Err() != nil || !now.Before(s.deadline):
		err = ErrSessionNotFound
	case s.signals[i] != nil || i == 1 && !s.joined:
		err = ErrInvalidRequest
	default:
		s.signals[i] = sig
		if s.signals[0] != nil && s.signals[1] != nil {
			s.paired = true
			b.pending--
			close(s.ready)
		}
	}
	b.mu.Unlock()
	if err != nil {
		closeSignal(sig)
	}
	return err
}

func closeSignal(sig holepunch.Signal) {
	if !life.IsNil(sig) {
		_ = life.Safe("broker.signal.close", func() { _ = sig.Close() })
	}
}

// Cancel ends the rendezvous or cancels its running pairing, and waits for
// the two streams and the request's index entries to be released.
func (s *Session) Cancel() { s.cancel(); <-s.done }

func (s *Session) run(timer *timeshim.ChanTimer) {
	b := s.b
	var result coord.PairResult
	var err error
	var delivered bool
	defer func() {
		_ = life.Safe("broker.join.stop", func() { timer.Stop() })
		s.cancel()
		b.mu.Lock()
		if !s.paired {
			b.pending--
		}
		abandoned := s.signals
		s.signals = [2]holepunch.Signal{}
		delete(b.sessions, s.ID())
		delete(s.host.sessions, s.ID())
		b.mu.Unlock()
		for _, sig := range abandoned {
			closeSignal(sig)
		}
		close(s.done)
		if delivered && b.onResult != nil {
			_ = life.Safe("broker.OnResult", func() { b.onResult(s.ID(), result, err) })
		}
	}()
	select {
	case <-s.ctx.Done():
	case <-timer.C:
	case <-s.ready:
	}
	b.mu.Lock()
	if !s.paired {
		// Prevent a late Offer from winning between expiration and cleanup.
		s.cancel()
		b.mu.Unlock()
		return
	}
	signals := s.signals
	s.signals = [2]holepunch.Signal{}
	b.mu.Unlock()
	delivered = true
	var pair *coord.PendingPair
	pair, err = b.host.Open(s.ctx, coord.Peer{ID: s.info.DialerPeer, Signal: signals[0]}, holepunch.PeerID(s.host.id), coord.PairOptions{Mode: s.mode})
	if err != nil {
		closeSignal(signals[1])
		return
	}
	result, err = pair.Join(signals[1], coord.JoinOptions{})
}
