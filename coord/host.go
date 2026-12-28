package coord

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/authorize"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// HostConfig sets the trust policy, observer sockets and protocol budgets.
// Policy is required. Base is borrowed, already bound and initially has no
// deadlines. Its owner grants exclusive I/O until Close returns.
type HostConfig struct {
	Env    holepunch.Env
	Policy holepunch.Policy
	// Families restricts punching to the listed families. Empty allows both.
	Families []protocol.Family
	// Announce returns explicit observer addresses for one peer. These
	// addresses precede dynamic discovery. Called outside locks after authorization,
	// during Open for the initiator and Join for the responder.
	//holepunch:callback
	Announce func(context.Context, AnnounceInfo) []netip.Addr
	// PortMapping is the default policy sent to both peers of a pair.
	PortMapping   protocol.PortMappingPolicy
	Base          net.PacketConn
	PortCount     int
	ObserverRetry time.Duration // suppress unanswered probes per peer for this long; zero disables
	PublicAddrs   []netip.Addr
	Groups        []natprobe.ObserverGroup
	// STUN lists optional servers resolved and refreshed in the background.
	// With NoObserver they are what the peers learn their addresses from:
	// the coordinator hands them out without showing an address of its own,
	// and resolves them only when a pair opens.
	STUN           []string
	Timeouts       protocol.Timeouts
	Limits         Limits
	TTL            TTLConfig
	MaxPeerIDBytes int
	BasePort       uint16
	SharedPort     bool // reserve the first observer per address for AttachShared
	// AnnounceOnly restricts each peer to the addresses returned by
	// Announce, including when a socket has a concrete bind address.
	AnnounceOnly bool
	NoExtraReply bool
	NoObserver   bool
	Targets      TargetPolicy
	Budget       BudgetConfig
}

// Peer binds an authenticated identity to this attempt's exclusive channel.
// Signal must be comparable and equal to itself. A non-nil pointer to a signal
// implementation satisfies this requirement.
type Peer struct {
	ID        holepunch.PeerID
	Signal    holepunch.Signal
	Addresses PeerAddresses
}

// PeerAddresses describes the peer's control connection from the caller's view.
type PeerAddresses struct {
	// ReportedServer is the address reported by the peer. Leave zero when
	// the carrier passes through a proxy that makes the report unusable.
	ReportedServer netip.Addr
	ControlLocal   netip.Addr
	Source         netip.Addr
	Client         netip.Addr
}

// AnnounceInfo is the detached input to HostConfig.Announce.
type AnnounceInfo struct {
	PeerID holepunch.PeerID
	Shared []netip.Addr
	PeerAddresses
	Role         protocol.Role
	ClientPublic bool
}

// PairOptions sets the pairing mode, address families and mapping policy.
type PairOptions struct {
	// STUN overrides the host's STUN servers for this pair. Names are
	// resolved on demand. An empty non-nil slice disables STUN.
	STUN []string
	// Families further restricts HostConfig.Families. Empty inherits the host restriction.
	Families        []protocol.Family
	Mode            protocol.SessionMode
	PreferredFamily protocol.Family
	// PortMapping, when set, replaces HostConfig.PortMapping for this pair.
	PortMapping *protocol.PortMappingPolicy
}

// JoinOptions supplies information about the authenticated responder.
type JoinOptions struct {
	// Addresses describes the responder's control connection.
	Addresses PeerAddresses
}

// PairResult freezes the evidence obtained by the coordinator. Arrays are
// ordered by role, initiator first. Reported identifies final punch reports.
type PairResult struct {
	// SessionID is the identifier used on the signaling channel.
	SessionID string
	PairClass protocol.PairClass
	Mode      protocol.SessionMode
	Rounds    int
	Reported  [2]bool
	Path      [2]*protocol.PathInfo
	Stats     [2]protocol.Stats
	Duration  time.Duration
}

// HostDiag describes the sockets actually started and their announced addresses.
type HostDiag struct {
	Bound     []netip.AddrPort
	Announced []netip.AddrPort
	Warnings  []string
	IPv6      bool
}

// Host owns a coordinator and its observation service.
type Host struct {
	engine      *coordinator
	observer    *hostObserver
	stun        *stunDirectory // on-demand resolution for individual pairs
	defaultSTUN []string       // NoObserver only
	families    []protocol.Family
	group       *life.Group
	policy      holepunch.Policy
	maxID       int
	occupied    map[holepunch.Signal]struct{}
	mu          sync.Mutex
	pairs       sync.WaitGroup
	closed      bool
	closeOnce   sync.Once
	closeErr    error
}

// NewHost starts a host. ctx bounds startup only. A successful host runs
// until Close and returns a borrowed Base to its owner on every exit.
func NewHost(ctx context.Context, cfg HostConfig) (*Host, error) {
	if life.IsNil(ctx) || life.IsNil(cfg.Policy) || cfg.MaxPeerIDBytes < 0 {
		return nil, argumentError("host_config", "a context, policy and valid identity limit are required")
	}
	if cfg.Env.Clock != nil && life.IsNil(cfg.Env.Clock) || cfg.Env.Net != nil && life.IsNil(cfg.Env.Net) {
		return nil, argumentError("env", "typed nil clock or network")
	}
	if cfg.MaxPeerIDBytes == 0 {
		cfg.MaxPeerIDBytes = 4096
	}
	var h *Host
	var err error
	if pe := life.Safe("coord.new_host", func() { h, err = startHost(ctx, cfg) }); pe != nil {
		return nil, pe
	}
	return h, err
}

func startHost(ctx context.Context, cfg HostConfig) (*Host, error) {
	if ctx.Err() != nil {
		return nil, life.Cause(ctx)
	}
	if cfg.Targets != TargetsBounded && cfg.Targets != TargetsVerifiedOnly {
		return nil, argumentError("targets", "invalid target policy")
	}
	if err := cfg.Limits.validate(); err != nil {
		return nil, argumentError("limits", "%v", err)
	}
	if err := cfg.TTL.validate(); err != nil {
		return nil, argumentError("ttl", "%v", err)
	}
	families, err := socketconfig.Families(cfg.Families, nil)
	if err != nil {
		return nil, argumentError("families", "%v", err)
	}
	cfg.Env.Clock = timeshim.Or(cfg.Env.Clock)
	if cfg.Env.Net == nil {
		cfg.Env.Net = holepunch.SystemNetwork()
	}
	var obs *hostObserver
	if cfg.NoObserver {
		err = validateNoObserver(cfg)
	} else {
		obs, err = startHostObserver(ctx, cfg)
	}
	if err != nil {
		return nil, err
	}
	started := false
	defer func() {
		if !started && obs != nil {
			_ = obs.close()
		}
	}()
	ec := engineConfig{Clock: cfg.Env.Clock, NoObserver: cfg.NoObserver, Targets: cfg.Targets, Timeouts: cfg.Timeouts, Limits: cfg.Limits, TTL: cfg.TTL, Budget: cfg.Budget}
	if logger := cfg.Env.Logger; logger != nil {
		ec.Observer = func(e event) {
			level := slog.LevelDebug
			if e.Kind == evClosed && e.Reason == "" {
				level = slog.LevelInfo
			}
			if e.Kind == evInternalError || e.Reason == protocol.ReasonInternal {
				level = slog.LevelWarn
			}
			ctx := context.Background()
			if !logger.Enabled(ctx, level) {
				return
			}
			rec := slog.NewRecord(e.At, level, "holepunch: coordination", 0)
			rec.AddAttrs(slog.String("event", e.Kind.String()), slog.String("role", string(e.Role)), slog.Int("round", e.Round), slog.String("reason", string(e.Reason)))
			_ = logger.Handler().Handle(ctx, rec)
		}
	}
	ec.Policy = &protocol.Policy{PortMapping: cfg.PortMapping.Clone()}
	if cfg.Budget.AllowExtreme {
		ec.Policy.Budget = protocol.SessionBudgetLimit(true)
	}
	if obs != nil {
		ec.Registry = obs.reg
	}
	engine, err := newEngine(ec)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		_ = engine.Close()
		return nil, life.Cause(ctx)
	}
	started = true
	var defaults []string
	if cfg.NoObserver {
		defaults = slices.Clone(cfg.STUN)
	}
	return &Host{group: life.New(context.Background()), engine: engine, observer: obs, stun: &stunDirectory{env: cfg.Env}, defaultSTUN: defaults, families: families, policy: cfg.Policy, maxID: cfg.MaxPeerIDBytes, occupied: make(map[holepunch.Signal]struct{})}, nil
}

// AttachShared gives the host a probe-only view of a shared UDP listener.
// On success the host owns pc. Closing pc must leave the other users running.
func (h *Host) AttachShared(f protocol.Family, pc net.PacketConn) bool {
	return h.observer != nil && h.observer.server != nil && h.observer.server.AttachShared(f, pc)
}

// Diagnose takes a detached snapshot of the host's observers.
func (h *Host) Diagnose() HostDiag {
	if h == nil || h.observer == nil {
		return HostDiag{}
	}
	return h.observer.diagnose()
}

// PendingPair is an open pairing whose initiator can already probe.
type PendingPair struct {
	host           *Host
	s              *session
	cause          error
	done           chan struct{}
	responderProbe func(context.Context, PeerAddresses) protocol.ProbeSpec
	sigs           [2]holepunch.Signal // protected by host.mu
}

// Open authorizes both identities and attaches the initiator. The context
// governs the whole pairing. The initiator's signal is consumed on every
// outcome, except when already owned by this host. Join must supply the
// signal authenticated as responder before the bind deadline.
func (h *Host) Open(ctx context.Context, initiator Peer, responder holepunch.PeerID, opt PairOptions) (pair *PendingPair, err error) {
	sig := initiator.Signal
	owned, claimed := true, false
	defer func() {
		if owned {
			err = errors.Join(err, closePairSignal(sig))
		}
		if claimed && pair == nil {
			h.releaseSignals([2]holepunch.Signal{sig})
			h.pairs.Done()
		}
	}()
	if h == nil || h.engine == nil {
		return nil, argumentError("pair", "uninitialized host")
	}
	if !validPairSignal(sig) {
		return nil, argumentError("signal", "invalid initiator signal")
	}
	h.mu.Lock()
	if _, exists := h.occupied[sig]; exists {
		h.mu.Unlock()
		owned = false
		return nil, argumentError("signal", "signal already in use")
	}
	if h.closed {
		h.mu.Unlock()
		return nil, holepunch.ErrClosed
	}
	h.occupied[sig] = struct{}{}
	h.pairs.Add(1)
	claimed = true
	h.mu.Unlock()
	if life.IsNil(ctx) || len(initiator.ID) == 0 || len(responder) == 0 ||
		len(initiator.ID) > h.maxID || len(responder) > h.maxID ||
		!opt.Mode.Valid() || opt.PreferredFamily != "" && !opt.PreferredFamily.Valid() {
		return nil, argumentError("pair", "invalid context, peer identities or options")
	}
	run, cancel := context.WithCancelCause(ctx)
	stop := context.AfterFunc(h.group.Context(), func() { cancel(holepunch.ErrClosed) })
	defer func() {
		if pair == nil {
			stop()
			cancel(nil)
		}
	}()
	var session *session
	var responderProbe func(context.Context, PeerAddresses) protocol.ProbeSpec
	panicErr := life.Safe("coord.open", func() {
		session, responderProbe, err = h.openSession(run, initiator, responder, opt)
	})
	if panicErr != nil {
		return nil, panicErr
	}
	if err != nil {
		return nil, err
	}
	var consumed bool
	consumed, err = session.attachSignal(0, sig, nil)
	owned = !consumed
	if err != nil {
		session.finish(internalTerm(err))
		<-session.Done()
		if cause := context.Cause(run); cause != nil {
			return nil, cause
		}
		return nil, err
	}
	pair = &PendingPair{host: h, s: session, done: make(chan struct{}), responderProbe: responderProbe, sigs: [2]holepunch.Signal{sig}}
	h.group.Go("coord.pair_cleanup", func(context.Context) { pair.cleanup(run, stop, cancel) })
	return pair, nil
}

func (p *PendingPair) cleanup(run context.Context, stop func() bool, cancel context.CancelCauseFunc) {
	defer p.host.pairs.Done()
	defer close(p.done)
	<-p.s.Done()
	stop()
	if o := p.host.observer; o != nil && o.retry > 0 {
		now := p.s.result.Load().Timing.Closed
		for i, rep := range p.s.st.reports {
			if rep != nil {
				o.learn(p.s.keys[i], p.s.starts[i].Probe, rep, now)
			}
		}
	}
	p.host.releaseSignals(p.sigs)
	p.cause = context.Cause(run)
	cancel(nil)
}

func (h *Host) releaseSignals(signals [2]holepunch.Signal) {
	h.mu.Lock()
	for _, sig := range signals {
		delete(h.occupied, sig)
	}
	h.mu.Unlock()
}

func validPairSignal(sig holepunch.Signal) bool {
	// A comparable value containing NaN cannot be looked up as a map key.
	//goland:noinspection GoDfaConstantCondition
	return !life.IsNil(sig) && reflect.ValueOf(sig).Comparable() && sig == sig //nolint:gocritic,revive // Comparing a signal to itself rejects NaN map keys.
}

func closePairSignal(sig holepunch.Signal) error {
	if life.IsNil(sig) {
		return nil
	}
	var err error
	if pe := life.Safe("coord.signal_close", func() { err = sig.Close() }); pe != nil {
		return pe
	}
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Join attaches the expected responder and waits for protocol termination
// and cleanup. It consumes the signal unless the host already owns it.
// Only one responder can join a pair. A rejected signal leaves the pair open.
func (p *PendingPair) Join(sig holepunch.Signal, opt JoinOptions) (PairResult, error) {
	if p == nil || p.s == nil || !validPairSignal(sig) {
		return PairResult{}, errors.Join(argumentError("signal", "invalid responder signal"), closePairSignal(sig))
	}
	h := p.host
	h.mu.Lock()
	if _, exists := h.occupied[sig]; exists {
		h.mu.Unlock()
		return PairResult{}, argumentError("signal", "signal already in use")
	}
	if p.sigs[1] != nil {
		h.mu.Unlock()
		return PairResult{}, errors.Join(argumentError("pair", "responder already joined"), closePairSignal(sig))
	}
	if !p.s.acquireOpen() {
		h.mu.Unlock()
		<-p.done
		result, err := p.result(nil)
		return result, errors.Join(err, closePairSignal(sig))
	}
	h.occupied[sig] = struct{}{}
	p.sigs[1] = sig
	h.mu.Unlock()

	var probe *protocol.ProbeSpec
	var bindErr error
	if p.responderProbe != nil {
		bindErr = life.Safe("coord.announce", func() {
			// Use the same authorized pair context for both announcements.
			spec := p.responderProbe(p.s.parent, opt.Addresses)
			probe = &spec
		})
	}
	var consumed bool
	if bindErr == nil {
		consumed, bindErr = p.s.attachSignal(1, sig, probe)
	}
	var closeErr error
	if !consumed {
		closeErr = closePairSignal(sig)
	}
	if bindErr != nil && !errors.Is(bindErr, errSessionDone) {
		p.s.finish(internalTerm(bindErr))
	}
	p.s.release()
	<-p.done
	result, err := p.result(bindErr)
	return result, errors.Join(err, closeErr)
}

// Done returns a channel that closes when the pairing ends, before cleanup
// completes. For a nil or zero PendingPair, Done returns nil.
func (p *PendingPair) Done() <-chan struct{} {
	if p == nil || p.s == nil {
		return nil
	}
	return p.s.quit
}

// Result waits for the pairing to end and its cleanup to complete, then
// returns the same outcome Join reports. Use it after Done when no responder
// joined, for example when the initiator left while waiting.
func (p *PendingPair) Result() (PairResult, error) {
	if p == nil || p.s == nil {
		return PairResult{}, argumentError("pair", "invalid pending pair")
	}
	<-p.done
	return p.result(nil)
}

// Abort ends the pairing and sends the reason and detail to each attached
// peer that is still awaiting a path. It waits for cleanup and is idempotent.
func (p *PendingPair) Abort(reason protocol.Reason, detail protocol.Detail) {
	if p != nil && p.s != nil {
		p.s.Abort(reason, detail)
		<-p.done
	}
}

func (h *Host) openSession(ctx context.Context, a Peer, responder holepunch.PeerID, opt PairOptions) (*session, func(context.Context, PeerAddresses) protocol.ProbeSpec, error) {
	families, err := socketconfig.Families(opt.Families, nil)
	if err != nil {
		return nil, nil, argumentError("families", "%v", err)
	}
	if len(families) == 0 {
		families = h.families
	} else {
		families = slices.DeleteFunc(families, func(f protocol.Family) bool { return !socketconfig.AllowsFamily(f, h.families) })
		if len(families) == 0 {
			return nil, nil, argumentError("families", "host and pair restrictions have no common family")
		}
	}
	pending, err := h.engine.limiter.beginAdmission()
	if err != nil {
		return nil, nil, err
	}
	defer h.engine.limiter.leavePending(&pending)
	keys := [2]string{string(a.ID), string(responder)}
	if err := h.allow(ctx, a.ID, responder); err != nil {
		return nil, nil, err
	}
	opts := sessionOptions{admission: &pending, ClientKeys: keys, Parent: ctx, Mode: opt.Mode, PreferredFamily: opt.PreferredFamily, Families: families}
	if opt.PortMapping != nil {
		p := h.engine.cfg.Policy.Clone()
		p.PortMapping = opt.PortMapping.Clone()
		opts.Policy = &p
	}
	var responderProbe func(context.Context, PeerAddresses) protocol.ProbeSpec
	servers := opt.STUN
	if servers == nil {
		servers = h.defaultSTUN
	}
	if h.observer != nil {
		spec, addrs, err := h.observer.spec(ctx)
		if err != nil {
			return nil, nil, err
		}
		if servers != nil {
			spec.STUN = h.stun.addrs(ctx, servers)
		}
		opts.InitiatorProbe, opts.ResponderProbe = &spec, &spec
		if h.observer.announce != nil || h.observer.retry > 0 {
			initiator := h.observer.peerSpec(ctx, spec, addrs, a, protocol.RoleInitiator)
			opts.InitiatorProbe = &initiator
			responderProbe = func(ctx context.Context, addresses PeerAddresses) protocol.ProbeSpec {
				return h.observer.peerSpec(ctx, spec, addrs, Peer{ID: holepunch.PeerID(keys[1]), Addresses: addresses}, protocol.RoleResponder)
			}
		}
	}
	if h.observer == nil && len(servers) != 0 {
		spec := protocol.ProbeSpec{V: protocol.ProbeSpecVersion, STUN: h.stun.addrs(ctx, servers)}
		opts.InitiatorProbe, opts.ResponderProbe = &spec, &spec
	}
	if ctx.Err() != nil {
		return nil, nil, life.Cause(ctx)
	}
	s, err := h.engine.createSession(opts)
	return s, responderProbe, err
}

func (p *PendingPair) result(bindErr error) (PairResult, error) {
	s := p.s
	r := s.result.Load()
	result := PairResult{SessionID: r.SessionID, PairClass: r.PairClass, Mode: r.mode, Rounds: r.roundCount, Duration: r.Timing.Closed.Sub(r.Timing.Created)}
	for i, final := range r.Clients {
		if final != nil {
			result.Reported[i] = true
			result.Path[i] = clonePath(final.Path)
			result.Stats[i] = final.Stats
			result.Stats[i].Drops = maps.Clone(final.Stats.Drops)
		}
	}
	if r.Reason == protocol.ReasonServerShutdown && errors.Is(p.cause, holepunch.ErrClosed) {
		return result, holepunch.ErrClosed
	}
	if r.Reason == protocol.ReasonCanceled && p.cause != nil {
		return result, p.cause
	}
	if r.Reason != "" {
		return result, &holepunch.Error{Reason: r.Reason, PairClass: r.PairClass, Round: r.roundCount, Detail: r.Detail, AbortedBy: r.FailedRole, Advice: r.Retry.Advice, RetryAfter: r.Retry.After, Err: errors.Join(context.Cause(s.Context()), bindErr)}
	}
	return result, nil
}

func (h *Host) allow(ctx context.Context, a, b holepunch.PeerID) error {
	bound, cancel := timeshim.WithTimeout(ctx, h.engine.set.clock, h.engine.cfg.TTL.resolve(h.engine.set.timeouts).bind)
	defer cancel()
	err := authorize.Pair(bound, h.policy, a, b)
	if ctx.Err() != nil {
		return life.Cause(ctx)
	}
	if bound.Err() != nil {
		return &holepunch.Error{Reason: protocol.ReasonControlTimeout, Err: life.Cause(bound)}
	}
	return err
}

// Close stops admission, cancels and joins in-flight pairs and releases
// the observer sockets. Concurrent callers wait for the same shutdown.
func (h *Host) Close() error {
	if h == nil || h.engine == nil {
		return nil
	}
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		h.mu.Unlock()
		h.group.Fail(holepunch.ErrClosed)
		h.pairs.Wait()
		h.closeErr = errors.Join(h.group.Close(-1), h.engine.Close())
		if h.observer != nil {
			h.closeErr = errors.Join(h.closeErr, h.observer.close())
		}
	})
	return h.closeErr
}
