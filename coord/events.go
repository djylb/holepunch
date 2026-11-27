package coord

import (
	"context"
	"maps"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// EventKind is the kind of an Event.
type eventKind uint8

// Event kinds.
const (
	evCreated        eventKind = iota + 1
	evAttached                 // Role; Data: AttachedData
	evReported                 // Role
	evPlanned                  // Data: PlannedData
	evGo                       // Round; Data: GoData
	evRoundEnded               // Round; Data: RoundEndedData
	evConfirmed                // Role, Round; Data: protocol.PathInfo
	evPeerTargets              // Role (receiver), Round; Data: PeerTargetsData
	evProgress                 // Role; Data: ProgressData (only with engineConfig.ObserveProgress)
	evRateLimited              // Data: RateLimitedData
	evPlanClamped              // Round; Data: PlanClampedData
	evTargetRejected           // Round; Data: TargetRejectedData
	evInternalError            // Detail: location; Data: PanicInfo
	evClosed                   // Result
)

var evNames = [...]string{"", "created", "attached", "reported", "planned", "go", "round_ended", "confirmed",
	"peer_targets", "progress", "rate_limited", "plan_clamped", "target_rejected", "internal_error", "closed"}

// String returns the event name.
func (k eventKind) String() string {
	if int(k) < len(evNames) && k != 0 {
		return evNames[k]
	}
	return "unknown"
}

// Event is an observation of a session. Events of one session are delivered
// in order; the queue drops events it cannot hold, so an Observer must not
// rely on seeing every one (the reliable end is engineConfig.OnResult).
type event struct {
	Kind      eventKind
	At        time.Time
	SessionID string
	Role      protocol.Role
	Round     int
	Reason    protocol.Reason
	Detail    protocol.Detail
	Labels    map[string]string // independent snapshot
	Result    *sessionResult    // EvClosed only
	Data      any               // the Kind's data type
}

// AttachedData is the data of EvAttached.
type attachedData struct {
	ClientKey string
}

// PlannedData is the data of EvPlanned.
type plannedData struct {
	PairClass protocol.PairClass
	Variant   string // round 1
	Budget    protocol.BudgetClass
	MemoryHit bool
	Rejected  protocol.Reason
	Transport string
}

// GoData is the data of EvGo.
type goData struct {
	Delay   [2]time.Duration
	RTT     [2]time.Duration
	Variant string
	Budget  protocol.BudgetClass
	Granted [2]int
	Rescue  bool
	// Eager reports a round 1 started right after the summaries, without
	// waiting for the readies (nothing to prepare on either side).
	Eager bool
	// Sandwich are, by role, the families whose sandwich probe runs this
	// round.
	Sandwich [2][]protocol.Family
}

// RoundEndedData is the data of EvRoundEnded.
type roundEndedData struct {
	Sent  [2]int
	Hit   [2]bool
	Class plan.RoundClass
}

// PeerTargetsData is the data of EvPeerTargets.
type peerTargetsData struct {
	Source  protocol.TargetSource
	Targets []netip.AddrPort
	Window  *protocol.PortWindow
}

// ProgressData is the data of EvProgress.
type progressData struct {
	Stage  protocol.EventName
	Status protocol.ProgressStatus
	Round  int
}

// RateLimitedData is the data of EvRateLimited: the refused dimension and
// the client key it concerned ("" for global limits).
type rateLimitedData struct {
	Dimension string
	Key       string
}

// PlanClampedData is the data of EvPlanClamped: a plan field the coordinator
// changed (budget classes are given by rank).
type planClampedData struct {
	Field    string
	From, To int64
}

// TargetRejectedData is the data of EvTargetRejected: the admission rule and
// the refused address.
type targetRejectedData struct {
	Rule string
	Addr netip.AddrPort
}

// PanicInfo is the data of EvInternalError. The stack is for local logs only;
// it never reaches a wire frame or a Result.
type panicInfo struct {
	Value string
	Stack []byte
}

// dispatcher delivers events to engineConfig.Observer from one goroutine.
type dispatcher struct {
	q       chan event
	fn      func(event)
	dropped func()
	panics  func()
}

// emit queues ev without blocking; a full queue drops it. It may be called
// with a session lock held.
func (d *dispatcher) emit(ev event) {
	if d == nil {
		return
	}
	ev.Labels = maps.Clone(ev.Labels)
	if ev.Result != nil {
		snapshot := ev.Result.clone()
		ev.Result = &snapshot
	}
	select {
	case d.q <- ev:
	default:
		d.dropped()
	}
}

// run delivers events until ctx ends, then delivers what is already queued.
func (d *dispatcher) run(ctx context.Context) {
	for {
		select {
		case ev := <-d.q:
			d.deliver(ev)
		case <-ctx.Done():
			for {
				select {
				case ev := <-d.q:
					d.deliver(ev)
				default:
					return
				}
			}
		}
	}
}

func (d *dispatcher) deliver(ev event) {
	// Not coordinator.callout: a panic of the observer is counted, never
	// reported to it as an event.
	if callout("coord.observer", fiCallback, func() { d.fn(ev) }) != nil {
		d.panics()
	}
}
