package coord

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/ablation"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/trunc"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// SessionOptions configures one session.
type SessionOptions struct {
	// PreferredFamily hints which family last carried authenticated traffic
	// for this peer. The default planner gives it priority only after both
	// current public primary endpoints have been verified. Empty uses
	// normal IPv6-first ordering. The other family remains eligible.
	PreferredFamily protocol.Family
	// SessionID and Token are generated when empty (18 B id and 32 B token,
	// base64url). A Token given here must be the base64url of 32 bytes.
	SessionID, Token string
	// Wire is generated when zero: a random route and a per-session random
	// payload range. A given Wire needs a route, payload_min in [48, 160],
	// payload_max − payload_min in [64, 256] and payload_max <= 1024.
	Wire protocol.WireSpec
	// Timeouts replaces Config.Timeouts.
	Timeouts *protocol.Timeouts
	// InitiatorProbe and ResponderProbe replace Config.Probe for one role.
	InitiatorProbe, ResponderProbe *protocol.ProbeSpec
	// Policy replaces Config.Policy; its budget is clamped to the operator
	// ceiling.
	Policy *protocol.Policy
	// ClientKeys are the [initiator, responder] keys of the per-key limits
	// and packet quotas (Limits: sessions and session rate per initiator
	// key, sessions per responder key, packets per minute); an empty key is
	// not limited. A key is the unit those limits protect from each other:
	// one per device or process keeps several devices that share an account
	// from crowding each other out, and a caller that wants a total per
	// account as well counts it itself before NewSession.
	ClientKeys [2]string
	// Parent, when set, aborts the session with canceled when it is done.
	Parent context.Context
	// Labels are copied into events and the Result, never onto the wire.
	Labels map[string]string
	// Mode offers the clients a Background session: the caller already
	// relays their traffic and nobody waits.
	// It runs in Background only when both clients accept; a PDF × RND
	// pair then runs the slow birthday. A Background offer defaults the
	// session budget to protocol.BackgroundBudget and, without Timeouts,
	// the handshake to 60 s. The zero value is interactive.
	Mode protocol.SessionMode
}

// AttachOptions configures one Attach.
type AttachOptions struct {
	// Probe, when set, replaces this role's ProbeSpec — the one
	// SessionOptions or Config.Probe gave NewSession — in the punch_start
	// written on this stream: the observers' addresses the client is known
	// to reach only now, such as the server address it reports when it
	// joins (natprobe.Server.ProbeSpecAt builds one). Session.PunchStart
	// reports it once Attach has returned.
	Probe *protocol.ProbeSpec
	// Security vouches for the control stream: the default,
	// protocol.ControlSecurityAuto, accepts a TLS connection and completes
	// its handshake if it has not run yet; Declared trusts the caller's
	// outer encryption; InsecureForTesting accepts anything and warns
	// insecure_control_for_testing.
	Security protocol.ControlSecurity
}

// State is a session's state. States only move
// forward; whether a closed session succeeded is in its Result.
type State string

// States.
const (
	StateCreated    State = "created"    // no link yet
	StateBinding    State = "binding"    // one link attached
	StateProbing    State = "probing"    // both attached, waiting for both reports
	StateSummarized State = "summarized" // summaries written, waiting for both readies
	StatePunching   State = "punching"   // round k under way
	StateConfirming State = "confirming" // at least one confirmation
	StateClosed     State = "closed"
)

// Snapshot is a small copy of a session's state.
type Snapshot struct {
	ID                   string
	State                State
	Round                int
	Attached, Reported   [2]bool // index 0 initiator, 1 responder
	Ready, Confirmed     [2]bool
	LastStage            [2]string
	RTT                  [2]time.Duration
	Variant              string
	CreatedAt, UpdatedAt time.Time
}

// Session is one punch between two clients. Its methods are safe for
// concurrent use.
type Session struct {
	c               *Coordinator
	id              string
	epoch           time.Time // creation: the origin of session time
	labels          map[string]string
	parent          context.Context
	keys            [2]string
	token           protocol.Token
	starts          [2]protocol.PunchStart
	wire            protocol.WireSpec
	to              protocol.Timeouts
	ttl             ttl
	budget          protocol.Budget // the session budget of each side
	preferredFamily protocol.Family
	offer           protocol.SessionMode // SessionOptions.Mode, in punch_start
	handle          nat.ProbeHandle      // nil without natprobe (Config.NoObserver)
	// regAt is the natprobe registration on session time (ProbeHandle.Registered,
	// registeredAt): the origin of the planner's FireAt axis, the one
	// Traits.PortAnchorMs is on. Relay-only sessions have no registration and
	// use the session's creation.
	regAt time.Duration
	// unobserved are the families no natprobe observer of the probe specs
	// covers: the server cannot verify them. Sessions without natprobe leave
	// it empty; every family of theirs is unverified. Guarded by mu: an
	// Attach with its own ProbeSpec recomputes it.
	unobserved []protocol.Family
	group      *life.Group
	timer      timeshim.Timer
	wake       chan struct{} // capacity 1: work for the session goroutine
	quit       chan struct{} // closed when the session ends
	done       chan struct{}
	ablate     ablation.Set
	refs       atomic.Int32 // finish's share, the session goroutine, Attach and timer calls in flight
	result     atomic.Pointer[Result]

	stopParent func() bool
	stopWatch  func() bool

	mu sync.Mutex
	st sessionState // guarded by mu
}

// sessionState is everything the session mutex guards: the session's
// lifecycle here, each concern in its own part.
type sessionState struct {
	state     State
	links     [2]*link
	attaching [2]bool
	loop      bool // the session goroutine was started
	work      work // requests for the session goroutine
	updated   time.Duration
	deadline  time.Duration // the stage deadline, session time
	expireAt  time.Duration // the defensive lifetime cap
	deferred  *terminal     // NoEarlyAbort: an end waiting for the stage deadline
	rng       *rand.Rand    // round seeds and plan ids
	quota     quota

	reports    [2]*protocol.ProbeReport // the final reports
	early      [2]*protocol.ProbeReport // the early reports of warm sides (ProbeSpec.Warm)
	summaryAt  time.Duration
	summarized bool
	ready      [2]bool
	gone       [2]bool // punching: the side's control link is lost

	rtt       [2]rttEstimator
	offset    [2]time.Duration
	offsetRTT [2]time.Duration // the sample behind offset (smallest wins)
	warn      []protocol.Warning
	ctr       Counters
	timeline  [timelineCap]StageMark
	tlN       int
	lastStage [2]string

	plan    planState
	adm     admission
	audit   audit
	rounds  roundsState
	confirm confirmState
	refresh refreshState // the anchor refresh of the next round
	sand    sandwichState
}

// planState is the session plan and the planning under way.
type planState struct {
	gen      uint64       // changes invalidate planning done outside the lock (planTicket)
	planner  plan.Planner // switches to the default planner after a panic
	cls      plan.Classification
	cin      plan.ClassifyInput // kept for a fallback classification
	order    []plan.VariantID
	views    [2]protocol.PeerView // merged views as sent (wire)
	rawViews [2]protocol.PeerView // merged without the traits memory: this session's own evidence
	pviews   [2]protocol.PeerView // the planner's views: the wire views and the endpoints admitted since
	memory   StrategyMemory       // nil once disabled for the session
	planning bool                 // the planner runs outside the lock
	planned  bool
	memKey   StrategyKey
	hasKey   bool
	memHit   bool
	promoted bool
	// bgOnly: the strategy memory saw this pair connect only through the
	// slow birthday (engine.BackgroundOnly).
	bgOnly   bool
	pairRND  bool
	finalRaw [2]bool // rawViews contains the processed final report for this role
	// mode is the session's mode: background when it was offered and both
	// clients accepted it.
	mode      protocol.SessionMode
	transport string
	// warm is how each side started; a WarmHit side's final report is
	// still to refine the plan when it comes (refine).
	warm       [2]WarmStart
	lateFamily [2]protocol.FamilyView // verified public views, indexed by role
	familyFrom [2]int
}

// admission is what each side's peer may aim at (admission.index): the
// pair facts and the addresses admitted per side and family.
type admission struct {
	reported  [2]map[protocol.Family][]netip.Addr
	endpoints [2]map[netip.AddrPort]bool
	pair      protocol.PairFacts
	verified  [2]map[protocol.Family][]netip.Addr
	lan       [2]map[protocol.Family][]netip.Addr
	overlay   [2]map[protocol.Family][]netip.Addr     // overlay addresses
	upstream  [2]map[protocol.Family][]netip.AddrPort // private port mappings: upstream-LAN candidates
}

// audit is each side's packet account (auditLocked).
type audit struct {
	granted [2]int  // packets granted so far, per side, pushed targets included
	credit  [2]int  // pushed targets' packets the audit has not yet paid
	strikes [2]int  // consecutive audit violations
	halve   [2]bool // the side's grants are halved after a violation
}

// roundsState is the punch: the round under way, the rounds before it and
// the assists queued for the next go.
type roundsState struct {
	round         int // current round, 0 before the first go
	cur           roundState
	firstGoAt     time.Duration
	punchDeadline time.Duration
	rescueUsed    bool
	nonRescue     int
	prev          []plan.RoundOutcome
	records       []RoundRecord
	ev            plan.Evidence
	lastGranted   protocol.BudgetClass
	recentPorts   [protocol.MaxRound + 1][2]int        // distinct ports granted per round and side (10 s window)
	fireAt        [protocol.MaxRound + 1]time.Duration // each round's expected fire time, session time
	mappings      [2][]plan.MappingSample              // each side's mappings its peer saw while punching

	portmap [2][]protocol.Assist    // port mappings for each side, sent with the next go (≤ maxQueuedAssists)
	pending [2][]protocol.Assist    // drifted mappings for each side, sent with the next go (≤ maxQueuedAssists)
	remaps  [2][2]*protocol.Remap   // each side's latest remap echo per family index
	drifted map[netip.AddrPort]bool // drifted mappings already pushed (≤ protocol.MaxDrifted)
}

// confirmState is the confirmations and what they reported.
type confirmState struct {
	finals    [2]*ClientFinal
	paths     [2]*protocol.PathInfo
	confirmAt [2]time.Duration
	winFam    protocol.Family
	winRound  int
	confirmed [2]bool
	okResult  [2]bool
	winVar    plan.VariantID
}

// sandwichState is the sandwich probe: whether it was negotiated and the
// probes natprobe handed over.
type sandwichState struct {
	echoed     [2]bool // the side accepted the sandwich feature
	negotiated bool    // natprobe hands the sandwich probes to the session
	box        []nat.SandwichEvent
	half       [2][2]sandwichHalf // per side and family
}

// roundState is the round under way.
type roundState struct {
	n          int
	name       string
	class      protocol.BudgetClass
	variant    plan.VariantID
	rescue     bool
	final      bool
	window     time.Duration
	align      alignment
	goAt       time.Duration
	deadline   time.Duration
	plans      [2]protocol.RoundPlan
	results    [2]*protocol.RoundResult
	granted    [2]int
	reanchored [2]bool            // round 1's plan of the side was re-aimed after its summary: the go carries it
	sandwich   [2][2]bool         // the sandwich probe runs, per side and family
	evaluating bool               // ended; the next round is being decided
	targets    [2]int             // peer_targets sent to each side
	pushed     [2][2]int          // their targets and window ports, per side and family
	assists    [2][2]int          // peer_seen accepted per side and family
	families   []plan.FamilyRound // the decision's families, as the outcome returns them
}

// work is what the session goroutine has to do besides frames.
type work struct {
	plan      bool    // both reports are in: plan the session
	evalRound bool    // a round ended: plan the next one
	refreshed bool    // an anchor refresh ended: plan its round again
	refine    [2]bool // the final report of a side planned warm came: check it against the plan
}

// timelineCap bounds the progress timeline.
const timelineCap = 32

// ID returns the session id.
func (s *Session) ID() string { return s.id }

// PunchStart returns a copy of the punch_start pre-generated for role, for
// announcing the session out of band (a caller may signal the responder with
// it); the same message is written on the stream at Attach, with the
// AttachOptions.Probe given there. It returns the zero value for an invalid
// role.
func (s *Session) PunchStart(role protocol.Role) protocol.PunchStart {
	i, ok := roleIndex(role)
	if !ok {
		return protocol.PunchStart{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts[i].Clone()
}

// Context is canceled when the session ends; its cause is ErrSessionDone
// after a success, the recovered panic after a panic in a session goroutine,
// and a *ReasonError with the end's reason and detail otherwise (server_shutdown
// after Coordinator.Close). Callers can tie their own resources to it.
func (s *Session) Context() context.Context { return s.group.Context() }

// Done is closed once the session has ended, every resource is released and
// every goroutine of the session has returned.
func (s *Session) Done() <-chan struct{} { return s.done }

// Result returns the session's Result once Done is closed.
func (s *Session) Result() (Result, bool) {
	select {
	case <-s.done:
		return s.result.Load().clone(), true
	default:
		return Result{}, false
	}
}

// Wait blocks until the session has ended — Done is closed — and returns
// its Result, or returns ctx's cause first if ctx ends.
func (s *Session) Wait(ctx context.Context) (Result, error) {
	select {
	case <-s.done:
		return s.result.Load().clone(), nil
	case <-ctx.Done():
		return Result{}, context.Cause(ctx)
	}
}

// Snapshot returns a copy of the session's state.
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.st
	snap := Snapshot{
		ID:        s.id,
		State:     st.state,
		Round:     st.rounds.round,
		Ready:     st.ready,
		Confirmed: st.confirm.confirmed,
		LastStage: st.lastStage,
		Variant:   st.rounds.cur.name,
		CreatedAt: s.epoch,
		UpdatedAt: s.epoch.Add(st.updated),
	}
	for r := range 2 {
		snap.Attached[r] = st.links[r] != nil
		snap.Reported[r] = s.reportLocked(r) != nil
		snap.RTT[r], _ = st.rtt[r].min()
	}
	return snap
}

// Abort ends the session with reason (an unknown reason means canceled) and
// detail: each client still connected and not yet confirmed gets
// punch_abort{by: server, code: reason}, within one shared 500 ms deadline, and the
// links are closed. It is idempotent and returns when the session's own
// cleanup is done.
func (s *Session) Abort(reason protocol.Reason, detail string) {
	if !reason.Known() {
		reason = protocol.ReasonCanceled
	}
	s.guard("coord.abort", func() { s.finish(terminal{code: reason, detail: trunc.String(detail, protocol.MaxDetail)}) })
}

// acquire takes a reference for work that must finish before Done closes;
// it fails once the session has released its last reference.
func (s *Session) acquire() bool {
	for {
		n := s.refs.Load()
		if n <= 0 {
			return false
		}
		if s.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// release drops a reference; the last one closes Done and delivers the
// Result (EvClosed through the event queue, OnResult directly). The
// coordinator counts the session until the Result is delivered, so that
// Close neither stops the event dispatcher before EvClosed is queued nor
// returns while OnResult runs.
func (s *Session) release() {
	if s.refs.Add(-1) != 0 {
		return
	}
	res := s.result.Load()
	close(s.done)
	defer s.c.sessionGone()
	s.c.emit(Event{Kind: EvClosed, At: res.Timing.Closed, SessionID: s.id, Reason: res.Reason, Detail: res.Detail,
		Labels: s.labels, Result: res})
	if fn := s.c.cfg.OnResult; fn != nil {
		s.callout("coord.on_result", fiCallback, func() { fn(res.clone()) })
	}
}

// since converts a clock reading to session time.
func (s *Session) since(t time.Time) time.Duration { return t.Sub(s.epoch) }

// at converts session time back to a clock reading.
func (s *Session) at(d time.Duration) time.Time { return s.epoch.Add(d) }

// kick wakes the session goroutine.
func (s *Session) kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func roleIndex(r protocol.Role) (int, bool) {
	switch r {
	case protocol.RoleInitiator:
		return 0, true
	case protocol.RoleResponder:
		return 1, true
	}
	return 0, false
}

func roleOf(i int) protocol.Role {
	if i == 0 {
		return protocol.RoleInitiator
	}
	return protocol.RoleResponder
}
