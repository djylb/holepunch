package coord

import (
	"net/netip"
	"slices"
	"time"

	engine "github.com/djylb/holepunch/internal/plan"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// Round rules.
const (
	minRoundBudget = 60  // BudgetLeft below this ends the punch (packet_budget_exceeded)
	auditTolerance = 1.1 // a side may send granted × 1.1
	auditStrikes   = 2   // consecutive violations end the session
	icmpBlocked    = 50  // icmp_unreach of a round marking the path blocked
	maxSeenFrom    = 8   // evidence: peer sources kept per side
	maxMappings    = 16  // planner input: punch-time mappings kept per side
	recentWindow   = 10 * time.Second
)

// decision is a planner's round decision; after a panic the default planner
// took over and classified the pair again.
type decision struct {
	dec      plan.RoundDecision
	cls      plan.Classification
	planner  plan.Planner
	switched bool
	ok       bool
}

// decide runs the planner's Round outside the lock. A panicking planner is
// replaced by the default one (which classifies the pair again from the same
// input); a panicking default planner fails the decision.
func (s *session) decide(p plan.Planner, cin plan.ClassifyInput, in plan.RoundInput) decision {
	d := decision{planner: p, cls: in.Class}
	d.planner, d.switched, d.ok = s.callPlanner(p, func(p plan.Planner) { d.dec = p.Round(in) }, func(def plan.Planner) {
		d.cls = def.Classify(cin)
		in.Class, in.Order, in.MemoryPromoted = d.cls, nil, false
		d.dec = def.Round(in)
		if d.cls.Reject != "" {
			d.dec = plan.RoundDecision{Stop: d.cls.Reject}
		}
	})
	return d
}

// takeDecisionLocked adopts the planner switch of a decision.
func (s *session) takeDecisionLocked(d decision) bool {
	if !d.ok {
		return false
	}
	if d.switched {
		st := &s.st
		st.plan.planner, st.plan.cls = d.planner, d.cls
		st.plan.order, st.plan.promoted = slices.Clone(d.cls.Ladder), false
	}
	return true
}

// roundInputLocked is the planner input of round k at session time now.
func (s *session) roundInputLocked(k int, now time.Duration) plan.RoundInput {
	st := &s.st
	a := align([2]*rttEstimator{&st.rtt[0], &st.rtt[1]}, s.ablate.NoRTTAlign)
	in := plan.RoundInput{
		Round:             k,
		Class:             st.plan.cls,
		Order:             st.plan.order,
		Prev:              st.rounds.prev,
		Evidence:          st.rounds.ev,
		RTT:               a.rtt,
		Remaining:         s.remainingLocked(now),
		D:                 a.d,
		BudgetLeft:        [2]int{s.budgetLeftLocked(0, now), s.budgetLeftLocked(1, now)},
		Recent10sDistinct: s.recentDistinctLocked(now),
		FamilyFrom:        st.plan.familyFrom,
		Gone:              st.gone,
		RescueUsed:        st.rounds.rescueUsed || s.ablate.NoRounds,
		Views:             st.plan.pviews,
		Measured:          st.plan.cin.Measured,
		Pair:              st.plan.cin.Pair,
		Mode:              st.plan.cin.Mode,
		Policy:            *s.starts[0].Policy,
		AllowExtreme:      s.c.cfg.Budget.AllowExtreme,
		MaxRounds:         int(s.to.MaxRounds),
		HandshakeMs:       s.to.HandshakeTimeoutMs,
		SandwichOK:        st.sand.negotiated,
		MemoryPromoted:    st.plan.promoted && k == 1,
		FireAt:            s.fireAtLocked(a, now),
		Mappings:          st.rounds.mappings,
	}
	for r := range in.LowTTL {
		if rep := s.reportLocked(r); rep != nil {
			for _, f := range []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6} {
				in.LowTTL[r][f.Index()] = s.lowTTLOK(rep.Caps, f)
			}
		}
	}
	// The planner runs outside the lock and may write its input: nothing
	// of it is shared with the session state.
	return in.Clone()
}

// fireAtLocked is when the round planned now is expected to fire, on the
// FireAt axis: (now + D) − the registration, as its go leaves now
// and fires D later. The first round's go also waits for the summaries to
// reach both sides and their ready to come back, about one round trip of the
// slower side — what is left of it once the summaries are out (an anchor
// refresh plans round 1 again then).
func (s *session) fireAtLocked(a alignment, now time.Duration) time.Duration {
	at := now + a.d - s.regAt
	if st := &s.st; st.rounds.round == 0 {
		wait := max(a.rtt[0], a.rtt[1])
		if st.summarized {
			wait = max(st.summaryAt+wait-now, 0)
		}
		at += wait
	}
	return at
}

// addMappingLocked records addr as one of side r's external mappings, seen
// by its peer in round k, at that round's fire time on the FireAt axis (the
// planner's estimate). A mapping keeps its first sighting; past
// maxMappings the oldest goes.
func (s *session) addMappingLocked(r, k int, addr netip.AddrPort) {
	if !addr.IsValid() || addr.Port() == 0 {
		return
	}
	list := &s.st.rounds.mappings[r]
	if slices.ContainsFunc(*list, func(m plan.MappingSample) bool { return m.Addr == addr }) {
		return
	}
	if len(*list) >= maxMappings {
		*list = slices.Delete(*list, 0, 1)
	}
	*list = append(*list, plan.MappingSample{Addr: addr, At: s.st.rounds.fireAt[k] - s.regAt, Round: k})
}

// remainingLocked is punchDeadline − now; before the first go the whole
// handshake budget is ahead.
func (s *session) remainingLocked(now time.Duration) time.Duration {
	if s.st.rounds.round == 0 {
		return ms(s.to.HandshakeTimeoutMs) + s.ttl.punchSlack
	}
	return s.st.rounds.punchDeadline - now
}

// budgetLeftLocked is how many packets side r may still be granted: the
// session budget minus the grants, and the client key's quota.
func (s *session) budgetLeftLocked(r int, now time.Duration) int {
	left := int(s.budget.MaxPackets) - s.st.audit.granted[r]
	if k := s.c.limiter.packetsLeft(s.at(now), r, s.keys[r]); k >= 0 {
		left = min(left, k)
	}
	return max(left, 0)
}

// recentDistinctLocked sums the distinct ports granted to each side in the
// rounds started within the last 10 s (a sliding window).
func (s *session) recentDistinctLocked(now time.Duration) [2]int {
	var out [2]int
	for _, rr := range s.st.rounds.records {
		if s.since(rr.StartedAt) < now-recentWindow {
			continue
		}
		for r := range out {
			out[r] += s.st.rounds.recentPorts[rr.Round][r]
		}
	}
	return out
}

// startRoundLocked writes the go frames of the prepared round to both sides
// in one critical section, each with its own delay so that both fire D after
// the write, and arms the round deadline.
func (s *session) startRoundLocked(now time.Duration) effects {
	st := &s.st
	cur := &st.rounds.cur
	var fx effects
	a := align([2]*rttEstimator{&st.rtt[0], &st.rtt[1]}, s.ablate.NoRTTAlign)
	cur.align = a
	cur.goAt = now
	st.rounds.round = cur.n
	st.rounds.fireAt[cur.n] = now + a.d
	if cur.n == 1 {
		st.state = statePunching
		st.rounds.firstGoAt = now
		st.rounds.punchDeadline = now + ms(s.to.HandshakeTimeoutMs) + s.ttl.punchSlack
	}
	// A final report can arrive while waiting for ready or an anchor
	// refresh. Once that go is committed we can preempt it too.
	if (cur.n == 1 || st.refresh.k == cur.n) && st.plan.finalRaw[0] && st.plan.finalRaw[1] &&
		len(st.adm.pair.SharedFamilies) == 1 && (st.early[0] != nil || st.early[1] != nil) {
		st.work.lateFamily = true
		s.kick()
	}
	push := s.goPushLocked()
	for r, l := range st.links {
		if l == nil || l.dead || st.gone[r] {
			continue
		}
		pl := cur.plans[r]
		g := protocol.PunchGo{
			SessionID: s.id,
			Round:     uint8(cur.n),
			DelayMs:   uint16(a.delay[r] / time.Millisecond),
			WindowMs:  pl.WindowMs,
			Final:     pl.Final,
			RTTMs:     uint16(min(a.rtt[r], 65535*time.Millisecond) / time.Millisecond),
		}
		if cur.n > 1 {
			g.Retry = &protocol.RetryHint{Advice: st.currentAdvice()}
			if isName(st.plan.cls.PairClass) {
				g.Retry.PairClass = st.plan.cls.PairClass
			}
		}
		if cur.n > 1 || cur.reanchored[r] {
			// Round 1's plan travels in the summary; a round-1 go carries
			// it again only re-aimed by an anchor refresh.
			g.Plan = &pl
		}
		if v := st.plan.lateFamily[r]; v.Family.Valid() && slices.ContainsFunc(pl.Sides, func(side protocol.FamilySide) bool { return side.Family == v.Family }) {
			g.AddFamily = &protocol.FamilyAddition{Self: v, Peer: st.plan.lateFamily[1-r]}
		}
		fx.merge(s.sendMarkedLocked(r, g, &l.markGo[cur.n], &l.goTiming[cur.n], s.at(now)))
	}
	cur.deadline = now + a.d + cur.window + max(a.rtt[0], a.rtt[1]) + roundTailSlack
	st.deadline = min(cur.deadline, st.rounds.punchDeadline)
	for r := range push {
		for _, t := range push[r] {
			if s.sendTargetsLocked(r, t, now) == nil && t.Source == protocol.TargetsDrift {
				for _, a := range t.Targets {
					s.adoptDriftLocked(1-r, t.Family, a, cur.n-1)
				}
			}
		}
	}
	s.rearmLocked(now)
	s.c.emit(event{Kind: evGo, At: s.at(now), SessionID: s.id, Round: cur.n, Labels: s.labels, Data: goData{
		Delay: a.delay, RTT: a.rtt, Variant: cur.name, Budget: cur.class, Granted: cur.granted,
		Rescue: cur.rescue, Sandwich: sandwichFamilies(cur), Eager: cur.n == 1 && (!st.ready[0] || !st.ready[1]),
	}})
	return fx
}

// eagerGoLocked reports whether round 1 may start right after the
// summaries: neither side prepares anything for it — each binds only its
// primary socket before firing, opens no fresh sockets, runs no hairpin
// test (the pair leaves through one public IP) and has no port mapping
// still to report — so the readies would only cost a round trip.
// They are still taken when they come (onReadyLocked): an RTT sample, and
// a late port mapping queued for the next go.
func (s *session) eagerGoLocked() bool {
	st := &s.st
	if s.ablate.NoEagerGo {
		return false
	}
	for r := range st.links {
		for _, side := range st.rounds.cur.plans[r].Sides {
			if side.SocketsBeforeFiring() > 1 || side.FreshSockets() > 0 || st.adm.pair.SamePublicIP[side.Family] ||
				portMapPending(s.reportLocked(r), side.Family) {
				return false
			}
		}
	}
	return true
}

// portMapPending reports whether a client may still report a port mapping
// of family f in punch_ready: it has port mapping enabled and its probe
// report carried neither a mapping nor the attempt's failure for f.
func portMapPending(rep *protocol.ProbeReport, f protocol.Family) bool {
	if rep == nil || len(rep.Caps.PortMap) == 0 {
		return false
	}
	for _, fr := range rep.Families {
		if fr.Family == f {
			return fr.PortMap == nil && !fr.PortMapFailed
		}
	}
	return true
}

// goPushLocked collects the peer_targets that follow the go to each side,
// in the order the per-round limit (TargetsPerRound) keeps them: the peer's
// upstream-LAN candidates, every round while both sides leave through the
// same public IP, then the port mappings and the drifted
// mappings queued since the last go.
func (s *session) goPushLocked() [2][]protocol.Assist {
	st := &s.st
	var push [2][]protocol.Assist
	for r := range push {
		for _, f := range st.adm.pair.SharedFamilies {
			if t := st.adm.upstream[1-r][f]; len(t) > 0 && st.adm.pair.SamePublicIP[f] {
				push[r] = append(push[r], protocol.Assist{Family: f, Targets: slices.Clone(t), Source: protocol.TargetsPortmap})
			}
		}
		push[r] = append(append(push[r], st.rounds.portmap[r]...), st.rounds.pending[r]...)
	}
	st.rounds.portmap, st.rounds.pending = [2][]protocol.Assist{}, [2][]protocol.Assist{}
	return push
}

// onRoundResultLocked handles a round_result. A confirmation is taken in
// punching and confirming; other results only count in punching: for the
// current round (once per side) they end the round when both are in, a late
// one (the previous round, or the current one after its deadline) only adds
// evidence. Every result is audited against the grant.
func (s *session) onRoundResultLocked(r int, m *protocol.RoundResult, now time.Duration) effects {
	st := &s.st
	var fx effects
	switch st.state {
	case statePunching:
	case stateConfirming:
		cur := &st.rounds.cur
		if int(m.Round) == cur.n && cur.results[r] == nil {
			cur.results[r] = m
			records := st.rounds.records
			if n := len(records); n != 0 && records[n-1].Round == cur.n {
				old := records[n-1]
				records[n-1] = s.recordLocked(old.Class, old.StartedAt.Add(old.Duration))
			}
		}
		if m.Status == protocol.RoundConfirmed {
			fx.merge(s.confirmLocked(r, m.Path, now))
		}
		return fx
	default:
		fx.end(violation(r, detailUnexpected))
		return fx
	}
	k := int(m.Round)
	switch {
	case k > st.rounds.round:
		fx.end(violation(r, "round"))
		return fx
	case k < st.rounds.round-1:
		return fx
	}
	s.addEvidenceLocked(r, m)
	current := k == st.rounds.round && !st.rounds.cur.evaluating && st.rounds.cur.results[r] == nil
	if current {
		st.rounds.cur.results[r] = m
		if sent, ok := sentAt(&st.links[r].markGo[k]); ok {
			st.rtt[r].add(now - sent - ms(m.ElapsedMs))
		}
		if queued, written := st.links[r].goTiming[k].Times(); !written.IsZero() {
			// Both peers target one firing time. Include any head start the
			// other frame got while the coordinator encoded and queued this one.
			if other := st.links[1-r]; other != nil {
				if first, _ := other.goTiming[k].Times(); !first.IsZero() && first.Before(queued) {
					queued = first
				}
			}
			lag := written.Sub(queued) + time.Duration(m.FireSkewMs)*time.Millisecond
			st.rtt[r].dispatchLag = 0
			if lag > marginBase {
				st.rtt[r].dispatchLag = min(lag, jitterCap)
			}
		}
		if term := s.auditLocked(r, m); term != nil {
			fx.end(term)
			return fx
		}
	}
	if m.Status == protocol.RoundConfirmed {
		fx.merge(s.confirmLocked(r, m.Path, now))
		return fx
	}
	if st.rounds.ev.Fatal[0] == protocol.ReasonUDPBlocked && st.rounds.ev.Fatal[1] == protocol.ReasonUDPBlocked {
		fx.end(&terminal{code: protocol.ReasonUDPBlocked})
		return fx
	}
	if current && st.rounds.cur.results[1-r] != nil {
		fx.merge(s.endRoundLocked(now))
	}
	return fx
}

// addEvidenceLocked accumulates a round result into the cross-round evidence.
func (s *session) addEvidenceLocked(r int, m *protocol.RoundResult) {
	ev := &s.st.rounds.ev
	var bindFailed uint16
	for _, f := range m.Families {
		ev.Hit[r] = ev.Hit[r] || f.Hit
		ev.PeerSeenUs[r] = ev.PeerSeenUs[r] || f.PeerSeenUs
		ev.Drift[r] = ev.Drift[r] || f.Drift
		ev.BudgetHit[r] = ev.BudgetHit[r] || f.BudgetHit
		ev.Sent[r] += f.Sent
		ev.ICMPUnreach[r] = uint16(min(int(ev.ICMPUnreach[r])+int(f.ICMPUnreach), 0xffff))
		bindFailed += f.BindFailed
		for _, a := range f.SeenFrom {
			addSeen(&ev.SeenFrom[r], a)
			s.addMappingLocked(1-r, int(m.Round), a)
		}
	}
	ev.BindFailed[r] = bindFailed
	for _, f := range m.Families {
		if f.Remap != nil {
			echo := *f.Remap
			s.st.rounds.remaps[r][f.Family.Index()] = &echo
		}
	}
	if m.Status == protocol.RoundFatal {
		ev.Fatal[r] = m.Reason
	}
	if m.Status != protocol.RoundFatal || sentOf(m) > 0 {
		ev.Fired[r] = true
	}
}

func addSeen(list *[]netip.AddrPort, a netip.AddrPort) {
	if !a.IsValid() || slices.Contains(*list, a) || len(*list) >= maxSeenFrom {
		return
	}
	*list = append(*list, a)
}

func sentOf(m *protocol.RoundResult) int {
	n := 0
	for _, f := range m.Families {
		n += int(f.Sent)
	}
	return n
}

// auditLocked compares what side r sent with its grant. Packets
// beyond the grant are first taken as the pushed targets' and paid from the
// side's push credit, whichever round the client sent them in; more
// than granted × 1.1 beyond that halves the side's later grants, twice in a
// row is a protocol violation.
func (s *session) auditLocked(r int, m *protocol.RoundResult) *terminal {
	st := &s.st
	violated, fatal := st.audit.check(r, st.rounds.cur.granted[r], sentOf(m))
	if violated {
		st.ctr.BudgetViolation++
	}
	if fatal {
		return violation(r, detailBudgetViolation)
	}
	return nil
}

// check audits side r's round: granted packets, sent reported. It reports
// whether the side sent more than its grant allows (halving its later
// grants) and whether that was the auditStrikes-th time in a row.
func (a *audit) check(r, granted, sent int) (violated, fatal bool) {
	paid := min(max(sent-granted, 0), a.credit[r])
	a.credit[r] -= paid
	sent -= paid
	if granted <= 0 || float64(sent) <= float64(granted)*auditTolerance {
		a.strikes[r] = 0
		return false, false
	}
	a.halve[r] = true
	a.strikes[r]++
	return true, a.strikes[r] >= auditStrikes
}

// roundClass reads a round from both results.
func roundClass(res [2]*protocol.RoundResult) plan.RoundClass {
	if res[0] == nil || res[1] == nil {
		return plan.RoundNoReport
	}
	var seen [2]bool
	blocked := false
	for r, m := range res {
		for _, f := range m.Families {
			seen[r] = seen[r] || f.Contact()
			blocked = blocked || f.ICMPUnreach >= icmpBlocked
		}
		blocked = blocked || m.Status == protocol.RoundFatal && m.Reason == protocol.ReasonUDPBlocked
	}
	switch {
	case seen[0] && seen[1]:
		// Both directions carried packets: the confirmation was lost.
		return plan.RoundConfirmLost
	case seen[0] != seen[1]:
		return plan.RoundOneWay
	case blocked:
		return plan.RoundBlocked
	}
	return plan.RoundNoContact
}

// familyNoContact reports whether both results of a round show family fam
// without any contact — no hit, no peer source — and without a blocked
// path or a fatal write failure (FamilyRound.NoContact). A missing
// result says nothing.
func familyNoContact(res [2]*protocol.RoundResult, fam protocol.Family) bool {
	for _, m := range res {
		if m == nil || m.Status == protocol.RoundFatal {
			return false
		}
		if !slices.ContainsFunc(m.Families, func(f protocol.FamilyOutcome) bool {
			return f.Family == fam && !f.Contact() && f.ICMPUnreach < icmpBlocked
		}) {
			return false
		}
	}
	return true
}

// familyHeard reports, by role, whether a side heard its peer in family
// fam during a round: a hit or a peer source in its result
// (FamilyRound.Heard).
func familyHeard(res [2]*protocol.RoundResult, fam protocol.Family) [2]bool {
	var out [2]bool
	for r, m := range res {
		if m == nil {
			continue
		}
		for _, f := range m.Families {
			out[r] = out[r] || f.Family == fam && f.Contact()
		}
	}
	return out
}

// classNow is the class of the round under way as far as its results go.
func (c *roundState) classNow() plan.RoundClass { return roundClass(c.results) }

// recordLocked describes the round under way, ended now with class.
func (s *session) recordLocked(class plan.RoundClass, now time.Time) roundRecord {
	cur := &s.st.rounds.cur
	rec := roundRecord{
		Round:     cur.n,
		Variant:   cur.variant,
		Budget:    cur.class,
		Rescue:    cur.rescue,
		Class:     class,
		Granted:   cur.granted,
		StartedAt: s.at(cur.goAt),
		Duration:  max(now.Sub(s.at(cur.goAt)), 0),
	}
	for r, m := range cur.results {
		for _, side := range cur.plans[r].Sides {
			rec.Usage[r][side.Family.Index()].PlannedSockets = side.Sockets + uint16(side.FreshSockets())
		}
		if m == nil {
			continue
		}
		rec.Sent[r] = sentOf(m)
		for _, f := range m.Families {
			u := &rec.Usage[r][f.Family.Index()]
			u.SocketLimit, u.DistinctTargets = f.SocketLimit, f.DistinctTargets
			u.NewDestinations = f.NewDestinations
			u.SocketsUsed, u.BindFailed, u.Rejected = f.SocketsUsed, f.BindFailed, f.Rejected
			u.Reserved, u.Attempted, u.Sent = f.Reserved, f.Attempted, f.Sent
			if f.Reserved == 0 && f.Sent > 0 {
				u.Reserved, u.Attempted = f.Sent, f.Sent
			}
			u.FirstWrite, u.DistinctPorts = ms(f.FirstWriteMs), f.DistinctPorts
			u.Hit, u.BudgetHit = f.Hit, f.BudgetHit
		}
	}
	return rec
}

// endRoundLocked ends the round under way (both results in, deadline, or a late family)
// and applies the coordinator's stop rules before the planner is asked for
// the next round on the session goroutine.
func (s *session) endRoundLocked(now time.Duration) effects {
	return s.endRoundAsLocked(now, s.st.rounds.cur.classNow())
}

func (s *session) endRoundAsLocked(now time.Duration, class plan.RoundClass) effects {
	st := &s.st
	cur := &st.rounds.cur
	var fx effects
	cur.evaluating = true
	st.rounds.records = append(st.rounds.records, s.recordLocked(class, s.at(now)))
	st.rounds.prev = append(st.rounds.prev, s.outcomeLocked(class))
	rec := st.rounds.records[len(st.rounds.records)-1]
	s.c.emit(event{Kind: evRoundEnded, At: s.at(now), SessionID: s.id, Round: cur.n, Labels: s.labels,
		Data: roundEndedData{Class: class, Sent: rec.Sent, Hit: st.rounds.ev.Hit}})
	if noAdmissibleTarget(cur.results) {
		// Neither client may send to anything the round aimed at: later
		// rounds aim at the same addresses.
		s.planEndLocked(&fx, &terminal{code: protocol.ReasonCandidateTimeout, detail: detailNoAdmissible}, now)
		return fx
	}
	if term := s.stopRulesLocked(class, now); term != nil {
		if term.code == protocol.ReasonControlInterrupted {
			fx.end(term) // a lost link, not a planning decision
		} else {
			s.planEndLocked(&fx, term, now)
		}
		return fx
	}
	st.plan.begin(&st.work.evalRound)
	st.deadline = st.rounds.punchDeadline
	s.rearmLocked(now)
	s.kick()
	return fx
}

// noAdmissibleTarget reports whether both sides' results of a round show
// nothing sent and targets refused by admission.
func noAdmissibleTarget(res [2]*protocol.RoundResult) bool {
	for _, m := range res {
		if m == nil || sentOf(m) > 0 {
			return false
		}
		rejected := 0
		for _, f := range m.Families {
			rejected += int(f.Rejected)
		}
		if rejected == 0 {
			return false
		}
	}
	return true
}

// outcomeLocked is the planner's summary of the round under way, ended with
// class: the granted class, the decision's families with the mappings
// each side made in them (mappedLocked), whether they saw any
// contact and which side heard the other, and the round's
// own seen_from and hits, not the cumulative evidence.
func (s *session) outcomeLocked(class plan.RoundClass) plan.RoundOutcome {
	cur := &s.st.rounds.cur
	out := plan.RoundOutcome{Round: cur.n, Variant: cur.variant, Class: class, Rescue: cur.rescue, Budget: cur.class,
		Families: slices.Clone(cur.families)}
	for i := range out.Families {
		for r := range 2 {
			out.Families[i].Mapped[r] = s.mappedLocked(r, out.Families[i].Family)
		}
		out.Families[i].NoContact = familyNoContact(cur.results, out.Families[i].Family)
		out.Families[i].Heard = familyHeard(cur.results, out.Families[i].Family)
	}
	for r, m := range cur.results {
		if m == nil {
			continue
		}
		for _, f := range m.Families {
			out.Hit[r] = out.Hit[r] || f.Hit
			for _, a := range f.SeenFrom {
				addSeen(&out.SeenFrom[r], a)
			}
		}
	}
	return out
}

// sandwichFamilies lists, by role, the families whose sandwich probe runs
// in the round (GoData.Sandwich).
func sandwichFamilies(cur *roundState) [2][]protocol.Family {
	var out [2][]protocol.Family
	for r := range out {
		for _, fs := range cur.plans[r].Sides {
			if cur.sandwich[r][fs.Family.Index()] {
				out[r] = append(out[r], fs.Family)
			}
		}
	}
	return out
}

// mappedLocked estimates new endpoint-dependent mappings from completed
// public writes and from the probe packets that produced observations.
func (s *session) mappedLocked(r int, fam protocol.Family) int {
	st := &s.st
	cur := &st.rounds.cur
	fi := fam.Index()
	n := 0
	if m := cur.results[r]; m != nil {
		for _, f := range m.Families {
			if f.Family == fam {
				n += int(min(uint32(f.NewDestinations), f.Sent, protocol.CeilingBudget().MaxPackets))
				if f.Remap != nil {
					n++
				}
			}
		}
	}
	if st.refresh.k == cur.n {
		for _, p := range st.refresh.got[r][fi] {
			if p.addr.IsValid() {
				n++
			}
		}
	}
	if h := st.sand.half[r][fi]; h.round == cur.n {
		if h.before.IsValid() {
			n++
		}
		if h.after.IsValid() {
			n++
		}
	}
	return n
}

// stopRulesLocked are the coordinator's stop rules, checked before the
// planner: a lost control link, too little time left, the last round
// (announced final, or max_rounds reached with no rescue to come), or too
// little budget.
func (s *session) stopRulesLocked(class plan.RoundClass, now time.Duration) *terminal {
	st := &s.st
	for r, g := range st.gone {
		if g {
			return goneTerm(roleOf(r))
		}
	}
	a := align([2]*rttEstimator{&st.rtt[0], &st.rtt[1]}, s.ablate.NoRTTAlign)
	rescueNext := class == plan.RoundOneWay && !st.rounds.rescueUsed && !s.ablate.NoRounds
	switch {
	case s.remainingLocked(now) < minWindow+a.d,
		st.rounds.cur.final,
		st.rounds.nonRescue >= int(s.to.MaxRounds) && !rescueNext:
		return s.stopTermLocked("", "")
	}
	for r := range 2 {
		if s.budgetLeftLocked(r, now) < minRoundBudget {
			return &terminal{code: protocol.ReasonPacketBudgetExceeded}
		}
	}
	return nil
}

// stopTermLocked is the end of an unconfirmed punch: the planner's stop
// reason and detail, or the attribution from both sides' evidence (engine.Attribute;
// hard_symmetric_random only when both sides are RND, or when natprobe
// measured the pair as one only the two cheap rounds can open and they ran
// — whether the planner ended the ladder or max_rounds did).
func (s *session) stopTermLocked(reason protocol.Reason, stopDetail protocol.Detail) *terminal {
	st := &s.st
	code, detail := engine.AttributeDetail(st.rounds.ev)
	if reason == "" {
		reason = engine.TerminalReason(st.rounds.ev, st.hopelessFamilies())
	}
	if reason != code {
		detail = ""
	}
	if stopDetail != "" {
		detail = stopDetail
	}
	return plannerEnd(reason, detail)
}

// hopelessFamilies applies the same no-contact verdict to each active
// family. A hard primary cannot rule out a viable alternative.
func (st *sessionState) hopelessFamilies() bool {
	for _, f := range st.plan.cls.Families {
		if engine.CheapRoundsDone(st.rounds.prev, st.plan.familyFrom[f.Index()]) && engine.SeqRndVerdict(st.plan.cin.Measured, f) {
			continue
		}
		for _, v := range st.plan.views {
			fv, ok := familyView(v, f)
			if !ok || engine.CategoryOf(fv.Traits) != engine.CatRND {
				return false
			}
		}
	}
	return len(st.plan.cls.Families) > 0
}

// nextRound runs on the session goroutine after a round ended: it asks the
// planner for the next round outside the lock and starts it if the session
// is still waiting for it.
func (s *session) nextRound() {
	drift := s.observeDrift()
	offLock(s, func(now time.Duration) (planTicket, roundJob, bool) {
		st := &s.st
		if st.state != statePunching || !st.rounds.cur.evaluating || !st.plan.planning {
			return planTicket{}, roundJob{}, false
		}
		s.takeDriftLocked(drift)
		k := st.rounds.cur.n + 1
		return s.ticketLocked(k, false), roundJob{p: st.plan.planner, cin: st.plan.cin, in: s.roundInputLocked(k, now)}, true
	}, s.decideJob, func(t planTicket, j roundJob, d decision, now time.Time) effects {
		if t.k <= protocol.MaxRound && s.beginRefreshLocked(t, d, j.cin, j.in, s.since(now)) {
			return effects{} // the round waits for its anchor refresh
		}
		return s.applyRoundLocked(t.k, d, now)
	})
}

// applyRoundLocked starts round k with decision d, or ends the session as
// d says.
func (s *session) applyRoundLocked(k int, d decision, nowT time.Time) effects {
	st := &s.st
	var fx effects
	st.plan.end()
	now := s.since(nowT)
	switch {
	case !s.takeDecisionLocked(d):
		fx.end(&terminal{code: protocol.ReasonInternal, detail: "panic:planner"})
	case d.dec.Stop != "":
		s.planEndLocked(&fx, s.stopTermLocked(d.dec.Stop, d.dec.StopDetail), now)
	case k > protocol.MaxRound:
		s.planEndLocked(&fx, s.stopTermLocked("", ""), now)
	default:
		if term := s.prepareRoundLocked(k, d.dec, now); term != nil {
			s.planEndLocked(&fx, term, now)
			return fx
		}
		fx.merge(s.startRoundLocked(now))
	}
	return fx
}
