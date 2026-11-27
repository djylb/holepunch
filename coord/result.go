package coord

import (
	"maps"
	"slices"
	"time"

	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// Outcome is how a session ended.
type Outcome uint8

// Outcomes.
const (
	// OutcomeSucceeded means at least one client confirmed a UDP path, which
	// includes one-sided confirmations and quiet handovers.
	OutcomeSucceeded Outcome = iota + 1
	// OutcomeFailed means the punch failed — a NATHard reason, or
	// probe_timeout, not_synchronized, udp_blocked, no_common_family,
	// no_probe_endpoint, local_port_bind_failed or transport_mismatch.
	OutcomeFailed
	// OutcomeAborted means everything else — control plane, caller, limits,
	// protocol, internal.
	OutcomeAborted
)

// String returns the outcome name.
func (o Outcome) String() string {
	switch o {
	case OutcomeSucceeded:
		return "succeeded"
	case OutcomeFailed:
		return "failed"
	case OutcomeAborted:
		return "aborted"
	}
	return "unknown"
}

// Result is a session's end, produced exactly once; when it is delivered,
// all of the session's resources have been released.
type Result struct {
	SessionID  string
	Reason     protocol.Reason // "" on success, otherwise one of the 26 reasons
	Detail     string          // human readable, standard details (join_timeout, ...), never a stack
	FailedRole protocol.Role   // the side that caused the failure; "" for the server or the caller
	Outcome    Outcome
	Attached   [2]bool            // [initiator, responder]
	Confirmed  [2]bool            // the role reported round_result{confirmed} or punch_result{ok}
	MemoryHit  bool               // the first round's variant came from the strategy memory
	Warn       []protocol.Warning // at most 8: the server's own, such as peer_result_missing and unverified_targets
	Winner     *WinnerInfo        // non-nil on success
	PairClass  string             // the Planner's diagnostic pair class
	// StrategyKey is the hex StrategyKey of the pair ("" when no key was
	// derived); it contains no plain address.
	StrategyKey string
	Warm        [2]WarmStart  // how each side started (warm starts: Config.NoWarm)
	Rounds      []RoundRecord // <= 8, rescue round included
	RTT         [2]time.Duration
	ClockOffset [2]time.Duration // diagnostic only (pong.client_unix_ms)
	Timing      Timing
	Counters    Counters
	Timeline    []StageMark     // the latest <= 32 progress marks
	Clients     [2]*ClientFinal // the clients' punch_result, nil when none arrived
	Retry       RetryAdvice
	Labels      map[string]string // SessionOptions.Labels
}

func (r Result) clone() Result {
	r.Warn = slices.Clone(r.Warn)
	r.Rounds = slices.Clone(r.Rounds)
	r.Timeline = slices.Clone(r.Timeline)
	r.Labels = maps.Clone(r.Labels)
	if r.Winner != nil {
		w := *r.Winner
		for i := range w.Path {
			w.Path[i] = clonePath(w.Path[i])
			w.ExtraPaths[i] = slices.Clone(w.ExtraPaths[i])
		}
		r.Winner = &w
	}
	for i, c := range r.Clients {
		if c == nil {
			continue
		}
		out := *c
		out.Path = clonePath(out.Path)
		out.ExtraPaths = slices.Clone(out.ExtraPaths)
		out.Warn = slices.Clone(out.Warn)
		out.Stats.Drops = maps.Clone(out.Stats.Drops)
		out.Traits = slices.Clone(out.Traits)
		for j := range out.Traits {
			out.Traits[j] = out.Traits[j].Clone()
		}
		r.Clients[i] = &out
	}
	return r
}

// WarmStart is how a side of a session started (Config.NoWarm).
type WarmStart string

// Warm starts.
const (
	// WarmOff means the side started cold: not offered, its early report
	// never came, or its final report came before the session was planned.
	WarmOff WarmStart = ""
	// WarmHit means the session was planned on the side's early report and the
	// remembered traits, and its final report, if it came before the
	// session confirmed, did not overturn them.
	WarmHit WarmStart = "hit"
	// WarmCold means the early report was not enough (no remembered mapping, a
	// new public IP, an observation that contradicted the memory): the
	// session waited for the final report.
	WarmCold WarmStart = "cold"
	// WarmMeasured means a completed family started while its sibling was still probing.
	WarmMeasured WarmStart = "measured"
	// WarmContradicted means the session was planned on the early report, and
	// the final report overturned the remembered traits; the rounds after
	// it were planned on the final report.
	WarmContradicted WarmStart = "contradicted"
)

func (w WarmStart) early() bool { return w == WarmHit || w == WarmMeasured }

// RoundRecord describes one round.
type RoundRecord struct {
	// GoQueued and GoWritten are the native-clock instants of queue admission
	// and full socket write by role. A missing event has a zero timestamp.
	// StartedAt and Duration use the coordinator's configured protocol clock.
	GoQueued, GoWritten [2]time.Time
	Usage               [2][2]RoundFamilyUsage // indexed by role and Family.Index()
	StartedAt           time.Time
	Budget              protocol.BudgetClass // the class actually granted
	Granted             [2]int               // MaxPackets granted to each side
	Sent                [2]int               // initiated packets each side reported
	Round               int
	Duration            time.Duration
	Variant             plan.VariantID
	Rescue              bool
	Class               plan.RoundClass
}

// RoundFamilyUsage is the planned and reported work of one role and family.
type RoundFamilyUsage struct {
	SocketLimit                      protocol.SocketLimit
	DistinctTargets, NewDestinations uint16
	PlannedSockets, SocketsUsed      uint16
	// For clients reporting only Sent, Reserved and Attempted are lower bounds equal to Sent.
	Reserved, Attempted, Sent           uint32
	DistinctPorts, BindFailed, Rejected uint16
	Hit, BudgetHit                      bool
	FirstWrite                          time.Duration // since this client's go read, meaningful when Sent > 0
}

// WinnerInfo is the confirmed path.
type WinnerInfo struct {
	Round   int
	Variant plan.VariantID
	Family  protocol.Family
	Path    [2]*protocol.PathInfo // by role; nil for a side that did not report its path
	// ExtraPaths are, by role, the other paths each side handed over with
	// Path, from its punch_result; empty with one
	// path or without the report.
	ExtraPaths [2][]protocol.PathInfo
}

// ClientFinal is a client's punch_result.
type ClientFinal struct {
	Reason     protocol.Reason
	Phase      protocol.Phase
	Detail     string
	Path       *protocol.PathInfo
	ExtraPaths []protocol.PathInfo // punch_result.extra_paths: the other paths handed over with Path
	Stats      protocol.Stats
	OK         bool
	Timing     protocol.Timing
	Traits     []protocol.TraitsUpdate
	Warn       []protocol.Warning
}

// Timing are the instants of a session's milestones (zero: not reached).
type Timing struct {
	Created      time.Time
	Attached     [2]time.Time
	Summary      time.Time
	FirstGo      time.Time
	FirstConfirm time.Time
	Closed       time.Time
}

// Counters are a session's frame and relay counters.
type Counters struct {
	FramesIn        [2]uint64 // frames read per link, discarded ones included
	FramesOut       [2]uint64 // frames written per link
	UnknownFrames   uint64    // reserved or wrong-direction frames read and dropped
	AssistForwarded uint64
	AssistDropped   uint64 // over a rate or quota, or the peer link busy
	AssistRejected  uint64 // not peer_seen, server-only fields set, bad round or address
	ProgressDropped uint64
	TargetRejected  uint64 // targets refused by admission
	BudgetViolation uint64 // rounds a side sent more than granted × 1.1
	PlanClamped     uint64 // plan fields the coordinator changed
	PeerTargets     uint64 // peer_targets sent
	PingsSent       uint64
	STUNConflicts   uint64 // STUN values that contradicted natprobe's records; only counted
	Refreshes       uint64 // anchor refreshes asked of a side and family before a round
}

// StageMark is one progress report.
type StageMark struct {
	Role     protocol.Role
	Stage    string
	Status   protocol.ProgressStatus
	Round    int
	OffsetMs int64 // since the session was created
}

// RetryAdvice tells the caller whether and when a new attempt makes sense, and
// in which mode.
type RetryAdvice struct {
	// Advice is what a failed session suggests: background_viable — relay
	// and punch again with SessionOptions.Mode background — or relay_only;
	// "" after a success or for a pair a retry as before suits.
	Advice    protocol.Advice
	After     time.Duration
	Retryable bool
	// BackgroundOnly reports that the strategy memory saw this pair of exits
	// connect only through the slow birthday; the next session may go to the
	// relay and Background at once.
	BackgroundOnly bool
}

// outcomeOf maps an end code to its Outcome ("" is success).
func outcomeOf(code protocol.Reason) Outcome {
	switch code {
	case "":
		return OutcomeSucceeded
	case protocol.ReasonProbeTimeout, protocol.ReasonNotSynchronized, protocol.ReasonUDPBlocked,
		protocol.ReasonNoCommonFamily, protocol.ReasonNoProbeEndpoint, protocol.ReasonLocalPortBindFailed,
		protocol.ReasonTransportMismatch:
		return OutcomeFailed
	}
	if code.Class() == protocol.ClassNATHard {
		return OutcomeFailed
	}
	return OutcomeAborted
}

// Retry delays.
const (
	retryDisconnect   = 500 * time.Millisecond
	retryStalled      = time.Second
	retryShort        = time.Second
	retryBindFailed   = 5 * time.Second
	retryOneWay       = 15 * time.Second
	retryBudget       = time.Minute
	retryStreakStart  = 15 * time.Second
	retryStreakMax    = 2 * time.Minute
	retryStreakTrials = 3
)

// classifiedRetry makes the wire delay and public retry result agree with
// the pair's measured advice. Relay-only holds until the network changes.
func classifiedRetry(code protocol.Reason, detail string, streak int, advice protocol.Advice) RetryAdvice {
	r := retryFor(code, detail, streak)
	if code == "" {
		return r
	}
	switch {
	case code == protocol.ReasonUDPBlocked, code == protocol.ReasonNoCommonFamily,
		advice == protocol.AdviceRelayOnly, code == protocol.ReasonHardSymmetricRandom && advice == "":
		return RetryAdvice{Advice: protocol.AdviceRelayOnly}
	case advice == protocol.AdviceBackgroundViable:
		return RetryAdvice{Advice: advice, Retryable: true, After: max(r.After, retryOneWay)}
	}
	return r
}

// retryFor is the retry advice of an end code. streak counts the initiator
// key's consecutive candidate_timeout results, this one included.
func retryFor(code protocol.Reason, detail string, streak int) RetryAdvice {
	never := RetryAdvice{}
	at := func(d time.Duration) RetryAdvice { return RetryAdvice{Retryable: true, After: d} }
	switch code {
	case "":
		return never
	case protocol.ReasonPeerOffline:
		switch detail {
		case detailJoinTimeout:
			return at(0)
		case detailWriteTimeout, detailStalled:
			return at(retryStalled)
		}
		return at(retryDisconnect)
	case protocol.ReasonCandidateTimeout:
		if streak >= retryStreakTrials {
			d := retryStreakStart << min(streak-retryStreakTrials, 4)
			return at(min(d, retryStreakMax))
		}
		return at(retryShort)
	case protocol.ReasonLocalPortBindFailed:
		return at(retryBindFailed)
	case protocol.ReasonOneWayUDPOnly:
		return at(retryOneWay)
	case protocol.ReasonPacketBudgetExceeded:
		return at(retryBudget)
	case protocol.ReasonControlInterrupted, protocol.ReasonSessionExpired, protocol.ReasonCanceled,
		protocol.ReasonServerShutdown:
		return at(0)
	case protocol.ReasonProbeTimeout, protocol.ReasonNotSynchronized, protocol.ReasonInternal,
		protocol.ReasonServerBusy:
		return at(retryShort)
	}
	if code.Class() == protocol.ClassTransient {
		return at(retryShort)
	}
	return never
}
