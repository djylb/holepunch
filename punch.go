package holepunch

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/ablation"
	"github.com/djylb/holepunch/internal/candidate"
	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// Session-wide waits.
const (
	// StartWait bounds the wait for punch_start.
	startWait = 15 * time.Second
	// totalSlack is the last term of the session cap T.
	totalSlack = 3 * time.Second
	// maxTotal is the hard upper bound of T; beyond it summary_wait and
	// handshake shrink in proportion.
	maxTotal = 150 * time.Second
)

// Fault-injection points of the session entry and waits.
const (
	fiAttachReadStart = "attach.read_start"
	fiWaitSummary     = "wait.summary"
	fiWaitGo          = "wait.go"
)

// Env selects the clock, network and logger used by the library. Nil fields
// select the real clock, system network and silent logging.
type Env struct {
	Clock  timeshim.Clock
	Net    Network
	Logger *slog.Logger
	// AllowSTUN filters third-party STUN destinations before probing.
	// It is called only when SocketOptions.ThirdPartySTUN is enabled.
	// A nil function permits the advertised STUN servers.
	//holepunch:callback
	AllowSTUN func(netip.AddrPort) bool
}

// SocketOptions controls local UDP sockets and tightens the negotiated
// probing budget. Each address family can have one preferred local address.
// The zero value binds wildcard addresses on ephemeral ports for one path.
type SocketOptions struct {
	// LocalAddrs may name one preferred address per family. When Families
	// is empty, these addresses also select the allowed families.
	LocalAddrs []netip.Addr
	// Families selects the allowed UDP families. An empty list infers
	// them from LocalAddrs, or allows both when LocalAddrs is empty. A
	// nonempty list must include the family of every LocalAddrs entry.
	Families []protocol.Family
	// LocalInterface selects the primary sockets' interface by name.
	LocalInterface string
	// PortMapper enables external mappings. SharedPorts owns the lease on a shared socket.
	PortMapper PortMapper
	// Limits tightens the coordinator's protocol probing policy.
	Limits *protocol.Policy
	// MaxPaths is the maximum number of confirmed paths to retain. Zero selects
	// one. Explicit values range from one through protocol.MaxPaths.
	MaxPaths int
	// LocalPort pins the primary port of each family. Zero chooses an ephemeral port.
	LocalPort uint16
	// ThirdPartySTUN permits queries to STUN servers announced by the coordinator.
	ThirdPartySTUN bool
	// ExcludeOverlay omits overlay candidates from announcements and attempts.
	ExcludeOverlay bool
}

// ValidatedCopy validates the address, family, path and probing limits,
// canonicalizes the local addresses and returns an independent copy of the
// slices and limits. The PortMapper, if set, is shared.
func (o SocketOptions) ValidatedCopy() (SocketOptions, error) {
	addrs, limits, err := socketconfig.Copy(o.LocalAddrs, o.MaxPaths, o.Limits)
	if err != nil {
		return SocketOptions{}, err
	}
	families, err := socketconfig.Families(o.Families, addrs)
	if err != nil {
		return SocketOptions{}, err
	}
	o.LocalAddrs, o.Limits, o.Families = addrs, limits, families
	return o, nil
}

// Options configures one UDP attempt. Set ExpectRole to bind it to a role
// assigned by the application. Only a background offer and a local background
// request permit the longer background probe.
type Options struct {
	Env           Env
	Sockets       SocketOptions
	SharedPorts   *SharedPorts
	ExpectRole    protocol.Role
	Mode          protocol.SessionMode
	TransportMode string
	TransportData []byte
	OnProgress    func(protocol.Progress) //holepunch:callback
}

// Punch consumes an authenticated Signal and attempts one UDP handover.
// The returned Session owns the confirmed sockets and their port mappings.
// It remains usable after ctx ends. Punch closes the supplied Signal on
// every outcome, including cancellation and invalid options.
func Punch(ctx context.Context, sig Signal, opts Options) (*Session, error) {
	if life.IsNil(sig) {
		return nil, argError("nil_signal", nil)
	}
	var sess *Session
	var err error
	if pe := life.Safe("punch", func() { sess, err = punch(ctx, sig, opts) }); pe != nil {
		return nil, &Error{Reason: protocol.ReasonInternal, Phase: protocol.PhaseCreated, Detail: "panic:punch", Err: pe}
	}
	return sess, err
}

func punch(ctx context.Context, sig Signal, opts Options) (*Session, error) {
	// Until the dispatcher accepts the signal this call still owns it.
	owned := true
	defer func() {
		if owned {
			_ = life.Safe("signal.close", func() { _ = sig.Close() })
		}
	}()
	if life.IsNil(ctx) {
		return nil, argError("nil_context", nil)
	}
	if ctx.Err() != nil {
		return nil, &Error{Reason: protocol.ReasonCanceled, Phase: protocol.PhaseCreated, Err: life.Cause(ctx)}
	}
	if e := validateOptions(&opts); e != nil {
		return nil, e
	}
	rt := newRuntime(ctx, opts)
	defer func() { _ = rt.g.Close(-1) }()
	if err := rt.ctl.open(sig); err != nil {
		r, d := msgframe.ReasonOr(err, protocol.ReasonInvalidArgument, "control")
		return nil, &Error{Reason: r, Phase: protocol.PhaseCreated, Detail: d, Err: err}
	}
	owned = false
	defer func() { _ = rt.ctl.conn.Close() }()
	if rt.sink != nil {
		rt.g.Go("progress", rt.sink.run)
	}
	var win *candidate.Action
	var cause error
	if pe := life.Safe("punch", func() { win, cause = rt.run() }); pe != nil {
		win, cause = nil, pe
	}
	return rt.finish(win, cause)
}

func argError(detail protocol.Detail, err error) *Error {
	return &Error{Reason: protocol.ReasonInvalidArgument, Phase: protocol.PhaseCreated, Detail: detail, Err: err}
}

// validateOptions checks and snapshots every mutable input before doing I/O.
func validateOptions(o *Options) *Error {
	switch {
	case protocol.CheckTransportMode(o.TransportMode) != nil:
		return argError("transport_mode", nil)
	case len(o.TransportData) > protocol.MaxTransportData:
		return argError("transport_data", nil)
	case o.Env.Net != nil && life.IsNil(o.Env.Net):
		return argError("nil_network", nil)
	case o.Sockets.PortMapper != nil && life.IsNil(o.Sockets.PortMapper):
		return argError("nil_port_mapper", nil)
	case o.Env.Clock != nil && life.IsNil(o.Env.Clock):
		return argError("nil_clock", nil)
	case o.ExpectRole != "" && !o.ExpectRole.IsPunch():
		return argError("expect_role", nil)
	case !o.Mode.Valid():
		return argError("mode", nil)
	}
	sockets, err := o.Sockets.ValidatedCopy()
	if err != nil {
		return argError(protocol.Detail(err.Error()), err)
	}
	o.Sockets = sockets
	o.TransportData = slices.Clone(o.TransportData)
	return nil
}

// waitPlan holds the local waits derived from the timeouts.
type waitPlan struct {
	summary   time.Duration // the summary wait, from reading punch_start
	goWait    time.Duration // the go wait, after punch_ready and between rounds
	handshake time.Duration // the handshake timeout, from the first go
	total     time.Duration // the session deadline, from reading punch_start
}

// sessionCounters are the session-level counts outside any family.
type sessionCounters struct {
	progressDropped atomic.Int64
	callbackPanics  atomic.Int64
}

type timings struct{ probe, summaryWait, goWait, handover, total time.Duration }

// runtime is one Punch. The orchestrator — the caller's goroutine —
// drives the phases; the session group owns every socket, mapping release
// and goroutine; the punching group holds the goroutines that may write the
// winning socket, so the handover can join them before handing it out.
type runtime struct {
	callerCtx context.Context
	opts      Options
	clk       timeshim.Clock
	netw      Network
	mapper    PortMapper
	abl       ablation.Set
	// started is set when punch_start is read and read-only afterwards;
	// fired and birthdayRan are orchestrator state.
	started     bool
	fired       bool
	birthdayRan bool
	attachAt    time.Time

	g      *life.Group
	probes *life.Group // joins every prober and its final report before handoff
	pg     *life.Group
	ctl    *control
	prog   progressState
	sink   *progressSink
	phases *phaseTracker
	cnt    sessionCounters
	fams   [2]*famState
	// punch and nom exist from the runtime's creation and are never
	// replaced: the read loops, which start with the probing sockets, read
	// both pointers without synchronisation. The summary only opens them
	// (startPunching): it starts the nomination goroutine with the settled
	// handover timeout and activates punch.
	punch *punchState
	nom   *nominator

	// set when punch_start is read; read-only afterwards
	start       protocol.PunchStart
	startAt     time.Time
	role        protocol.Role
	codec       *udpwire.Codec
	pace        *pacer
	sender      *sender
	socks       *socketPool
	policy      protocol.Policy
	features    []protocol.Feature
	timeouts    protocol.Timeouts
	udpBlocked  atomic.Bool // set by a round goroutine
	waits       waitPlan
	deadline    timeshim.Timer // the session deadline
	localIPs    map[netip.Addr]struct{}
	observers   map[netip.AddrPort]bool // punch_start's natprobe observers, main and alternate
	hosts       []hostAddr              // the host's addresses, read once at punch_start
	ifacePrefer []netip.Addr
	serverWin   seqWindow
	peerWin     seqWindow
	followUps   chan struct{}

	// set at the summary; read-only afterwards
	summary    protocol.ProbeSummary
	summaryAt  time.Time
	sessBudget protocol.Budget
	transport  protocol.TransportPick
	readyAt    time.Time

	// orchestrator state
	workers      []*worker // in activation order
	curRound     atomic.Pointer[roundRun]
	roundsRun    []protocol.RoundPlan
	firstGoAt    time.Time
	lastRTT      time.Duration
	timing       timings
	traitsSource [2]atomic.Bool
	primaryPath  protocol.PathInfo   // set by finish: the primary path handed over
	extraPaths   []protocol.PathInfo // set by finish: the extra paths handed over

	warnMu sync.Mutex
	warn   []protocol.Warning
}

func newRuntime(ctx context.Context, o Options) *runtime {
	rt := &runtime{
		callerCtx: ctx, opts: o, clk: o.Env.Clock, netw: o.Env.Net, mapper: o.Sockets.PortMapper,
		abl: ablation.From(ctx),
		g:   life.New(ctx), phases: newPhaseTracker(), followUps: make(chan struct{}, maxFollowUps),
		localIPs: map[netip.Addr]struct{}{}, punch: newPunchState(),
	}
	rt.clk = timeshim.Or(rt.clk)
	rt.nom = newNominator(rt.clk, rt)
	if rt.netw == nil {
		rt.netw = SystemNetwork()
	}
	rt.attachAt = rt.clk.Now()
	rt.prog.bucket = newBucket(wireProgressRate, wireProgressBurst)
	for i, f := range []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6} {
		rt.fams[i] = &famState{fam: f}
	}
	rt.ctl = newControl(rt)
	if o.Env.Logger != nil {
		rt.phases.onMove = rt.logPhase
	}
	if o.OnProgress != nil {
		rt.sink = newProgressSink(rt, o.OnProgress)
	}
	return rt
}

// fam returns the state of family f.
func (rt *runtime) fam(f protocol.Family) *famState { return rt.fams[f.Index()] }

// isObserver reports whether ap is one of punch_start's natprobe observers.
func (rt *runtime) isObserver(ap netip.AddrPort) bool { return rt.observers[netaddr.Canon(ap)] }

// run drives the phases up to the handover decision.
func (rt *runtime) run() (*candidate.Action, error) {
	st, err := rt.waitStart()
	if err != nil {
		return nil, err
	}
	if err := rt.acceptStart(st); err != nil {
		return nil, err
	}
	if err := rt.probePhase(); err != nil {
		return nil, err
	}
	sum, err := rt.waitSummary()
	if err != nil {
		return nil, err
	}
	if err := rt.prepare(sum); err != nil {
		return nil, err
	}
	return rt.punchLoop()
}

// waitStart waits for the first library frame.
func (rt *runtime) waitStart() (startMsg, error) {
	ctx := rt.g.Context()
	t := timeshim.NewTimer(rt.clk, startWait)
	defer t.Stop()
	if err := faultinject.Point(fiAttachReadStart); err != nil {
		return startMsg{}, err
	}
	s, w, err := waitControl(ctx, rt.ctl, rt.ctl.startCh, t.C, nil)
	switch {
	case err != nil:
		return startMsg{}, err
	case w == wokeTick:
		return startMsg{}, fail(protocol.ReasonControlTimeout, "start_wait", nil)
	}
	return s, nil
}

// acceptStart validates punch_start and sets the session up
// (setupSession), reads the host's addresses, accepts the session on the
// control link and arms the session deadline. A start that names its
// session but is invalid is answered with punch_result{ok:false} by finish;
// a version mismatch is answered with nothing.
func (rt *runtime) acceptStart(s startMsg) error {
	m := s.msg
	if s.err != nil {
		r, d := msgframe.ReasonOr(s.err, protocol.ReasonProtocolViolation, "punch_start")
		if r != protocol.ReasonControlVersionMismatch && m.Role.IsPunch() && m.SessionID != "" {
			rt.start, rt.role, rt.startAt, rt.started = m, m.Role, s.at, true
			rt.initCounters()
		}
		return fail(r, d, s.err)
	}
	if rt.opts.ExpectRole != "" && m.Role != rt.opts.ExpectRole {
		return fail(protocol.ReasonProtocolViolation, "role", ErrRole)
	}
	m, _ = m.Normalize()
	if err := rt.setupSession(m, s.at); err != nil {
		return err
	}
	if err := rt.readHosts(); err != nil {
		return err
	}
	rt.ctl.accept(m.SessionID)
	rt.logStart(rt.start)
	deadline := rt.waits.total
	rt.deadline = timeshim.AfterFuncAt(rt.clk, s.at.Add(deadline), func() {
		_ = life.Safe("session_deadline", func() { rt.g.Fail(fail(protocol.ReasonControlTimeout, "session_deadline", nil)) })
	})
	now := rt.clk.Now()
	rt.phases.advance(protocol.PhaseProbing, "start_received", now)
	rt.progress(progressEvent{stage: stageProbeStarted, status: protocol.StatusInfo})
	return nil
}

// setupSession installs the normalized punch_start m, read at `at`: codec,
// timeouts and waits, merged policy, accepted features, pacer,
// send gate, socket pool and the natprobe observers.
func (rt *runtime) setupSession(m protocol.PunchStart, at time.Time) error {
	if !rt.opts.Sockets.ThirdPartySTUN {
		m.Probe.STUN = nil
	} else if allow := rt.opts.Env.AllowSTUN; allow != nil {
		err := life.Safe("env.AllowSTUN", func() {
			m.Probe.STUN = slices.DeleteFunc(slices.Clone(m.Probe.STUN), func(addr netip.AddrPort) bool { return !allow(addr) })
		})
		if err != nil {
			return fail(protocol.ReasonProtocolViolation, "stun_policy", err)
		}
	}
	rt.start, rt.role, rt.startAt, rt.started = m, m.Role, at, true
	codec, err := udpwire.NewCodec(m.Token, m.Wire.RouteID, udpwire.Role(m.Role.Code()),
		udpwire.PadPolicy{Min: m.Wire.PayloadMin, Max: m.Wire.PayloadMax}, rt.clk.Now)
	if err != nil {
		rt.initCounters()
		return fail(protocol.ReasonProtocolViolation, "wire", err)
	}
	rt.codec = codec
	rt.timeouts = m.Timeouts.Normalize()
	rt.computeWaits()
	rt.policy = protocol.Tighten(m.Policy, rt.opts.Sockets.Limits)
	rt.features = protocol.AcceptFeatures(m.Control.Features, protocol.SupportedFeatures())
	rt.pace = newPacer(m.Token, m.Wire.RouteID, codec.Role())
	rt.initCounters()
	rt.observers = map[netip.AddrPort]bool{}
	for _, o := range m.Probe.Observers {
		rt.observers[netaddr.Canon(o.Addr)] = true
	}
	return nil
}

// initCounters creates the send gate and the socket pool: the counting
// objects the cleanup reads even when the session failed early.
func (rt *runtime) initCounters() {
	if rt.sender != nil {
		return
	}
	cnt := [2]*famCounters{&rt.fams[0].cnt, &rt.fams[1].cnt}
	rt.sender = newSender(rt.codec, rt.clk, rt.pace, cnt, rt, rt.punch)
	limit := int(rt.policy.Budget.MaxSockets)
	if limit == 0 {
		limit = int(protocol.DefaultBudget().MaxSockets)
	}
	pin := pinSpec{clock: rt.clk, port: rt.opts.Sockets.LocalPort, shared: rt.opts.SharedPorts, codec: rt.codec}
	var op *opener
	if rt.codec != nil {
		op = newOpener(rt.codec)
	}
	rt.socks = newSocketPool(poolDeps{op: op, g: rt.g, netw: rt.netw, pace: rt.pace, cnt: cnt,
		panics: &rt.cnt.callbackPanics, sink: rt, pin: pin}, limit)
}

// computeWaits derives the local waits from the timeouts: client waits that
// mirror a server deadline add 2 s, and T is compressed to 150 s by
// shrinking summary_wait and handshake in proportion.
func (rt *runtime) computeWaits() {
	ms := func(v uint32) time.Duration { return time.Duration(v) * time.Millisecond }
	t := rt.timeouts
	summary, handshake := ms(t.SummaryWaitMs), ms(t.HandshakeTimeoutMs)
	fixed := startWait + ms(t.ProbeTimeoutMs) + 2*waitSlack + ms(t.GoWaitMs) + ms(t.HandoverTimeoutMs) + totalSlack
	if over := fixed + summary + handshake - maxTotal; over > 0 && summary+handshake > 0 {
		keep := float64(summary+handshake-over) / float64(summary+handshake)
		summary = time.Duration(float64(summary) * keep)
		handshake = time.Duration(float64(handshake) * keep)
	}
	rt.waits = waitPlan{
		summary:   summary + waitSlack,
		goWait:    ms(t.GoWaitMs) + waitSlack,
		handshake: handshake,
		total:     fixed + summary + handshake - startWait,
	}
}

// waitSummary waits for probe_summary (counted from punch_start),
// refreshing the probing mappings every 10 s. Assists before the summary are
// ignored, but for round 1's anchor refresh, which the server sends
// right after the summary.
func (rt *runtime) waitSummary() (stamped[protocol.ProbeSummary], error) {
	ctx := rt.g.Context()
	var zero stamped[protocol.ProbeSummary]
	if err := faultinject.Point(fiWaitSummary); err != nil {
		return zero, err
	}
	deadline := rt.startAt.Add(rt.waits.summary)
	keepalive := rt.clk.Now().Add(rt.pace.spread(keepaliveInterval, 0.1))
	t := timeshim.NewTimer(rt.clk, time.Hour)
	defer t.Stop()
	for {
		t.ResetAt(earliest(deadline, keepalive))
		s, w, err := waitControl(ctx, rt.ctl, rt.ctl.summaryCh, t.C, func(a stamped[protocol.Assist]) {
			// Round 1's anchor refresh follows the summary on the link: when
			// both wait here, the select may take it first.
			if a.msg.Kind == protocol.AssistRefresh && !rt.abl.NoAssistRelay {
				rt.refreshAnchor(a.msg)
			}
		})
		switch {
		case err != nil:
			return zero, err
		case w == wokeValue:
			return s, nil
		case w == wokeTick:
			now := rt.clk.Now()
			if !now.Before(deadline) {
				return zero, fail(protocol.ReasonControlTimeout, "summary_wait", nil)
			}
			if !now.Before(keepalive) {
				rt.sendKeepalive()
				keepalive = now.Add(rt.pace.spread(keepaliveInterval, 0.1))
			}
		}
	}
}
