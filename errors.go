package holepunch

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/msgframe"
	engine "github.com/djylb/holepunch/internal/plan"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// Error describes a protocol or configuration failure. Match it with errors.As and compare Reason.
type Error struct {
	PairClass  protocol.PairClass // coordinator classification, when available
	Reason     protocol.Reason
	Phase      protocol.Phase
	Round      int                // the round the session was in; 0 before punching
	LastEvent  protocol.EventName // the last recorded event
	AbortedBy  protocol.Role      // "", initiator, responder or server: punch_abort.by
	Detail     protocol.Detail    // fine-grained cause, at most 256 bytes; the peer's or server's abort detail verbatim
	RetryAfter time.Duration      // punch_abort.retry_after_ms (server_busy and the like)
	// Advice is the latest server suggestion from the summary, a later
	// round, or the terminal abort:
	// background_viable — stay on the relay and punch again in Background
	// mode — relay_only, or "" (retry as before, or failed before the
	// summary). Diagnostics.Plan.BackgroundOnly tells whether the server
	// saw this pair connect only in Background mode before.
	Advice      protocol.Advice
	Diagnostics *Diagnostics // nil when the session failed before punch_start was read
	Err         error        // the underlying error: I/O, context, decoding or *PanicError
}

// Error reports the reason with any recorded phase and detail.
func (e *Error) Error() string {
	s := "holepunch: " + string(e.Reason)
	if e.Phase != "" {
		s += " in " + string(e.Phase)
	}
	if e.Detail != "" {
		s += ": " + string(e.Detail)
	}
	return s
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// ErrClosed means the operation ended because its owning handle was closed.
var ErrClosed = errors.New("holepunch: closed")

// ErrRole means the coordinator assigned a role other than the one expected.
var ErrRole = errors.New("holepunch: unexpected peer role")

// PanicError is a panic the library recovered: reachable through Error.Err
// (Reason internal, Detail "panic:<goroutine>"), and returned by
// coord.Host.Close and portmapper.Mapper.Map. Its methods are
// Error, Where (where it was recovered), Stack (for local logs only; the
// textual forms never contain it) and Unwrap (the panic value when it was an
// error). Match it with errors.As.
type PanicError = life.PanicError

// RecoverCallback calls fn and returns a *PanicError if it panics. The name
// identifies the callback in the error. Call it without holding locks.
//
//holepunch:callback
func RecoverCallback(name string, fn func()) error { return life.Safe(name, fn) }

// failure is the structured cause the runtime fails its groups with; the
// final *Error is built from it.
type failure struct {
	advice     protocol.Advice
	pairClass  protocol.PairClass
	reason     protocol.Reason
	detail     protocol.Detail
	abortedBy  protocol.Role
	retryAfter time.Duration
	err        error
}

func (f *failure) Error() string {
	if f.detail != "" {
		return string(f.reason) + ": " + string(f.detail)
	}
	return string(f.reason)
}

func (f *failure) Unwrap() error { return f.err }

func fail(r protocol.Reason, detail protocol.Detail, err error) *failure {
	return &failure{reason: r, detail: detail, err: err}
}

// classify turns a cause into its reason and detail. A recovered panic is
// tested first because a panic value may wrap anything — unless the runtime
// already made the panic its own internal failure, whose detail names it
// (ctlCause names the control link's side); then the caller's own
// cancellation — Canceled and DeadlineExceeded alike — then the runtime's
// structured causes and the wire errors. It never returns nil. Walking the
// chain calls the methods of whatever errors it holds, the caller's among
// them (a context cause, a connection's error), so it runs inside a recover
// boundary.
func classify(callerCtx context.Context, cause error) *failure {
	if pe, ok := errors.AsType[*life.PanicError](cause); ok {
		if f := (*failure)(nil); errors.As(cause, &f) && f.reason == protocol.ReasonInternal {
			return f
		}
		return fail(protocol.ReasonInternal, protocol.Detail("panic:"+pe.Where()), cause)
	}
	if callerCtx.Err() != nil {
		return fail(protocol.ReasonCanceled, "", life.Cause(callerCtx))
	}
	if f, ok := errors.AsType[*failure](cause); ok {
		return f
	}
	if r, d, ok := msgframe.Reason(cause); ok {
		return fail(r, d, cause)
	}
	if errors.Is(cause, context.Canceled) || errors.Is(cause, context.DeadlineExceeded) {
		return fail(protocol.ReasonCanceled, "", cause)
	}
	return fail(protocol.ReasonInternal, "unclassified", cause)
}

// punchEvidence is the client's own evidence when punching ends without a
// confirmation: the input of attributePunch.
type punchEvidence struct {
	role          protocol.Role
	rxVerified    int // valid peer packets received
	seenFrom      int // distinct peer sources seen
	sent          int // initiated packets
	budgetUsedPct int
	tokenMismatch int
	icmpUnreach   int  // the highest per-round ICMP count
	hit           bool // a peer success arrived
	peerSeenUs    bool // a peer_seen about us arrived
	fired         bool // at least one round fired
	udpBlocked    bool // every socket write failed for at least 1 s while punching
	bothRND       bool // both sides' traits fall in the RND category
	birthdayRan   bool // a multi-socket random round was run
}

// tokenMismatchMin is the number of AEAD failures from a verified peer IP that
// make token_mismatch the explanation.
const tokenMismatchMin = 3

// attributePunch explains a punch that ended without a confirmation. The
// rules shared with the coordinator are engine.AttributeDetail's; the
// client-only ones (udp_blocked from local writes, the budget,
// token_mismatch, hard_symmetric_random once birthday ran) wrap it. engine's
// one-way details name the direction from the initiator's side; a client
// reports its own: peer_hears_us or we_hear_peer.
func attributePunch(ev punchEvidence) (protocol.Reason, protocol.Detail) {
	switch {
	case ev.udpBlocked:
		return protocol.ReasonUDPBlocked, "send_failed"
	case ev.rxVerified == 0 && ev.budgetUsedPct >= 100:
		return protocol.ReasonPacketBudgetExceeded, ""
	case ev.rxVerified == 0 && ev.tokenMismatch >= tokenMismatchMin:
		return protocol.ReasonTokenMismatch, ""
	}
	own, peer := 0, 1
	if ev.role == protocol.RoleResponder {
		own, peer = 1, 0
	}
	var pe plan.Evidence
	if ev.seenFrom > 0 || ev.rxVerified > 0 {
		pe.SeenFrom[own] = make([]netip.AddrPort, max(ev.seenFrom, 1))
	}
	pe.Hit[own] = ev.hit
	pe.PeerSeenUs[own] = ev.peerSeenUs
	pe.Sent[own] = uint32(ev.sent)
	pe.Fired[own] = ev.fired
	pe.ICMPUnreach[own] = uint16(min(ev.icmpUnreach, 0xFFFF))
	// The peer's side is unknown to this client: assume it fired and sent,
	// so that only our own evidence can make the result not_synchronized.
	pe.Sent[peer] = 1
	pe.Fired[peer] = true
	r, d := engine.AttributeDetail(pe)
	switch {
	case r == protocol.ReasonOneWayUDPOnly && ev.rxVerified > 0:
		d = "we_hear_peer"
	case r == protocol.ReasonOneWayUDPOnly:
		d = "peer_hears_us"
	case r == protocol.ReasonCandidateTimeout && d == "" && ev.rxVerified == 0 && ev.bothRND && ev.birthdayRan:
		return protocol.ReasonHardSymmetricRandom, ""
	}
	return r, d
}

// attribute explains an unconfirmed end of punching from this side's
// evidence.
func (rt *runtime) attribute() *failure {
	_, _, pct := rt.sender.usage()
	se := rt.punch.evidence()
	ev := punchEvidence{
		role: rt.role, rxVerified: int(rt.punch.received()), sent: rt.sentTotal(), fired: rt.fired,
		budgetUsedPct: pct, udpBlocked: rt.udpBlocked.Load(), birthdayRan: rt.birthdayRan,
		hit: se.hit, seenFrom: se.seenFrom, peerSeenUs: se.peerSeen, icmpUnreach: se.icmpMax,
	}
	ev.bothRND = len(rt.workers) > 0
	for _, w := range rt.workers {
		ev.tokenMismatch += int(w.fs.cnt.tokenMismatch.Load())
		if engine.CategoryOf(w.selfTraits) != engine.CatRND || engine.CategoryOf(w.peerTraits) != engine.CatRND {
			ev.bothRND = false
		}
	}
	r, d := attributePunch(ev)
	return fail(r, d, nil)
}

// sentTotal is the number of initiated packets of the session.
func (rt *runtime) sentTotal() int {
	n := 0
	for _, fs := range rt.fams {
		n += int(fs.cnt.tx.Load())
	}
	return n
}
