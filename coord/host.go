package coord

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/authorize"
	"github.com/djylb/holepunch/internal/life"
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
	// Announce returns additional observer addresses for one peer. The shared
	// groups are kept first. Called after authorization, outside locks.
	//holepunch:callback
	Announce func(context.Context, AnnounceInfo) []netip.Addr
	// PortMapping is the default policy sent to both peers of a pair.
	PortMapping    protocol.PortMappingPolicy
	Base           net.PacketConn
	PortCount      int
	PublicAddrs    []netip.Addr
	Groups         []natprobe.ObserverGroup
	STUN           []string
	Timeouts       protocol.Timeouts
	Limits         Limits
	TTL            TTLConfig
	MaxPeerIDBytes int
	BasePort       uint16
	NoExtraReply   bool
	NoObserver     bool
	Targets        TargetPolicy
	NoWarm         bool
	Budget         BudgetConfig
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

// PairOptions offers a mode and a preferred address family.
type PairOptions struct {
	Mode            protocol.SessionMode
	PreferredFamily protocol.Family
	// PortMapping, when set, replaces HostConfig.PortMapping for this pair.
	PortMapping *protocol.PortMappingPolicy
}

// PairResult freezes the evidence obtained by the coordinator. Arrays are
// ordered by role, initiator first. Reported identifies final punch reports.
type PairResult struct {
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
	engine    *coordinator
	observer  *hostObserver
	ctx       context.Context
	cancel    context.CancelCauseFunc
	policy    holepunch.Policy
	maxID     int
	occupied  map[holepunch.Signal]struct{}
	mu        sync.Mutex
	pairs     sync.WaitGroup
	closed    bool
	closeOnce sync.Once
	closeErr  error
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
	cfg.Env.Clock = timeshim.Or(cfg.Env.Clock)
	if cfg.Env.Net == nil {
		cfg.Env.Net = holepunch.SystemNetwork()
	}
	var obs *hostObserver
	var err error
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
	ec := engineConfig{RequireDirectV2: true, Clock: cfg.Env.Clock, NoObserver: cfg.NoObserver, Targets: cfg.Targets, Timeouts: cfg.Timeouts, Limits: cfg.Limits, TTL: cfg.TTL, Budget: cfg.Budget, NoWarm: cfg.NoWarm}
	if logger := cfg.Env.Logger; logger != nil {
		ec.Observer = func(e event) {
			level := slog.LevelDebug
			if e.Kind == evClosed {
				level = slog.LevelInfo
			}
			if e.Reason != "" || e.Kind == evInternalError {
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
	hctx, cancel := context.WithCancelCause(context.Background())
	started = true
	return &Host{ctx: hctx, cancel: cancel, engine: engine, observer: obs, policy: cfg.Policy, maxID: cfg.MaxPeerIDBytes, occupied: make(map[holepunch.Signal]struct{})}, nil
}

// Diagnose takes a detached snapshot of the host's observers.
func (h *Host) Diagnose() HostDiag {
	if h == nil || h.observer == nil {
		return HostDiag{}
	}
	return h.observer.diagnose()
}

// Pair consumes both channels, including when arguments or authorization
// fail. It waits for protocol termination and resource cleanup before return.
func (h *Host) Pair(ctx context.Context, a, b Peer, opt PairOptions) (res PairResult, err error) {
	sigs := [2]holepunch.Signal{a.Signal, b.Signal}
	var claimed [2]holepunch.Signal
	active := false
	defer func() {
		if active {
			defer h.pairs.Done()
			defer func() {
				h.mu.Lock()
				for _, sig := range claimed {
					if sig != nil {
						delete(h.occupied, sig)
					}
				}
				h.mu.Unlock()
			}()
		}
		for _, sig := range sigs {
			if life.IsNil(sig) {
				continue
			}
			var cerr error
			pe := life.Safe("coord.signal_close", func() {
				cerr = sig.Close()
				if errors.Is(cerr, net.ErrClosed) {
					cerr = nil
				}
			})
			if pe != nil {
				cerr = pe
			}
			if cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
	}()
	var valid [2]bool
	for i, sig := range sigs {
		// A comparable value containing NaN also fails to identify its map entry.
		//goland:noinspection GoDfaConstantCondition
		valid[i] = !life.IsNil(sig) && reflect.ValueOf(sig).Comparable() && sig == sig //nolint:gocritic,revive // A signal containing NaN cannot be looked up as a map key.
	}
	if valid[0] && valid[1] && sigs[0] == sigs[1] {
		sigs[1] = nil
		valid[1] = false
	}
	if h == nil || h.engine == nil {
		return res, argumentError("pair", "uninitialized host")
	}
	h.mu.Lock()
	for i, sig := range sigs {
		if !valid[i] {
			continue
		}
		if _, owned := h.occupied[sig]; owned {
			// The existing pair retains the exclusive right to close it.
			sigs[i] = nil
			valid[i] = false
		} else if !h.closed {
			h.occupied[sig] = struct{}{}
			claimed[i] = sig
		}
	}
	if h.closed {
		h.mu.Unlock()
		return res, holepunch.ErrClosed
	}
	h.pairs.Add(1)
	active = true
	h.mu.Unlock()
	if life.IsNil(ctx) {
		return res, argumentError("context", "missing pair context")
	}
	pe := life.Safe("coord.pair", func() {
		if err = life.Cause(ctx); err != nil {
			return
		}
		if !valid[0] || !valid[1] ||
			len(a.ID) == 0 || len(b.ID) == 0 || len(a.ID) > h.maxID || len(b.ID) > h.maxID ||
			!opt.Mode.Valid() || opt.PreferredFamily != "" && !opt.PreferredFamily.Valid() {
			err = argumentError("pair", "invalid peer identities, signals or options")
			return
		}
		res, err = h.pair(ctx, &sigs, a, b, opt)
	})
	if pe != nil {
		err = pe
	}
	return res, err
}

func (h *Host) pair(parent context.Context, sigs *[2]holepunch.Signal, a, b Peer, opt PairOptions) (PairResult, error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	stop := context.AfterFunc(h.ctx, func() { cancel(holepunch.ErrClosed) })
	defer stop()
	if h.ctx.Err() != nil {
		return PairResult{}, holepunch.ErrClosed
	}
	pending, err := h.engine.limiter.beginAdmission()
	if err != nil {
		return PairResult{}, err
	}
	defer h.engine.limiter.leavePending(&pending)
	keys := [2]string{string(a.ID), string(b.ID)}
	if err := h.allow(ctx, a.ID, b.ID); err != nil {
		return PairResult{}, err
	}
	opts := sessionOptions{admission: &pending, ClientKeys: keys, Parent: ctx, Mode: opt.Mode, PreferredFamily: opt.PreferredFamily}
	if opt.PortMapping != nil {
		p := h.engine.cfg.Policy.Clone()
		p.PortMapping = opt.PortMapping.Clone()
		opts.Policy = &p
	}
	if h.observer != nil {
		spec, addrs, err := h.observer.spec(ctx)
		if err != nil {
			return PairResult{}, err
		}
		opts.InitiatorProbe, opts.ResponderProbe = &spec, &spec
		if h.observer.announce != nil {
			initiator := h.observer.peerSpec(ctx, spec, addrs, a, protocol.RoleInitiator)
			responder := h.observer.peerSpec(ctx, spec, addrs, b, protocol.RoleResponder)
			opts.InitiatorProbe, opts.ResponderProbe = &initiator, &responder
		}
	}
	if ctx.Err() != nil {
		return PairResult{}, life.Cause(ctx)
	}
	s, err := h.engine.createSession(opts)
	if err != nil {
		return PairResult{}, err
	}
	defer func() { // Also releases ownership when an injected dependency panics.
		select {
		case <-s.Done():
		default:
			s.Abort(protocol.ReasonInternal, "pair_interrupted")
			<-s.Done()
		}
	}()
	bindErr := s.bindSignals(sigs)
	if bindErr != nil && !errors.Is(bindErr, errSessionDone) {
		s.finish(internalTerm(bindErr))
	}
	<-s.Done()
	r := s.result.Load()
	result := PairResult{PairClass: r.PairClass, Mode: r.mode, Rounds: r.roundCount, Duration: r.Timing.Closed.Sub(r.Timing.Created)}
	for i, final := range r.Clients {
		if final != nil {
			result.Reported[i] = true
			result.Path[i] = clonePath(final.Path)
			result.Stats[i] = final.Stats
			result.Stats[i].Drops = maps.Clone(final.Stats.Drops)
		}
	}
	if ctx.Err() != nil {
		return result, life.Cause(ctx)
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
		h.cancel(holepunch.ErrClosed)
		h.pairs.Wait()
		h.closeErr = h.engine.Close()
		if h.observer != nil {
			h.closeErr = errors.Join(h.closeErr, h.observer.close())
		}
	})
	return h.closeErr
}
