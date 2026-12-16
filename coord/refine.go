package coord

import (
	"slices"
	"time"

	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// refineIn is the input of refining the plan with a warm side's final
// report, taken under the lock.
type refineIn struct {
	r       int
	gen     uint64
	report  protocol.ProbeReport
	views   [2]protocol.PeerView // the merged views the plan stands on
	cin     plan.ClassifyInput
	planner plan.Planner
	memory  strategyMemory
}

// refineOut is what refining computed outside the lock.
type refineOut struct {
	raw          protocol.PeerView // the final report's merge without the memory: the side's evidence
	views        [2]protocol.PeerView
	cin          plan.ClassifyInput
	cls          plan.Classification
	planner      plan.Planner
	po           planOut // the strategy memory's view of the new classification (recommend)
	contradicted bool    // the final report overturns a family's remembered mapping (overturns)
	classified   bool
}

// refine checks side r's final report against the plan the session made on
// its early report and the remembered traits (WarmHit): the final report's
// own evidence replaces the early one's for the traits memory at the end,
// a port mapping it carries is taken as punch_ready's would be
// (latePortMapLocked: the client reported it here, and punch_ready will
// not), and when it overturns a family's remembered mapping — the memory
// was wrong — the side is WarmContradicted and the rounds from the next
// one on are planned on the final report's traits, classified again.
// Otherwise the plan keeps its traits: the recalled ones stand for what
// the early sample could not show. A new family goes into the planner and the
// clients' admission sets together at a later go (activateLateFamily).
func (s *session) refine(r int) {
	var in refineIn
	ok := func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		st := &s.st
		if st.state == stateClosed || st.reports[r] == nil || !st.plan.warm[r].early() || !st.plan.planned {
			return false
		}
		in = refineIn{r: r, gen: st.plan.gen, report: *st.reports[r], views: [2]protocol.PeerView{st.plan.views[0].Clone(), st.plan.views[1].Clone()},
			cin: st.plan.cin.Clone(), planner: st.plan.planner, memory: st.plan.memory}
		return true
	}()
	if !ok {
		return
	}
	out := s.refineWork(in)
	now := s.since(s.c.set.clock.Now()) // the Clock is the caller's: never called under the lock
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.st
	if st.state == stateClosed || !st.plan.warm[r].early() {
		return
	}
	if out.raw.Families != nil {
		for _, f := range s.unobserved {
			out.raw = withoutFamily(out.raw, f)
		}
		st.plan.rawViews[r] = out.raw
		st.plan.finalRaw[r] = true
	}
	switch st.state {
	case stateProbing, stateSummarized, statePunching:
	default:
		if out.contradicted {
			st.plan.warm[r] = warmContradicted
		}
		return
	}
	if st.plan.gen == in.gen {
		for _, fr := range in.report.Families {
			if fr.PortMap != nil {
				s.latePortMapLocked(r, fr.Family, *fr.PortMap, now)
			}
		}
	}
	if !out.contradicted {
		return
	}
	st.plan.warm[r] = warmContradicted
	if st.plan.gen != in.gen {
		return
	}
	adoptTraits(&st.plan.views[r], out.views[r])
	adoptTraits(&st.plan.pviews[r], out.views[r])
	st.plan.cin = out.cin
	if out.classified {
		st.plan.cls, st.plan.planner = out.cls, out.planner
		// The strategy memory keeps the session's key: round 1 ran on it.
		st.plan.order, st.plan.bgOnly = out.po.order, out.po.bgOnly
		st.plan.pairRND = pairRND(st.plan.views, st.plan.cls)
	}
}

// refineWork merges the final report and, when it contradicts the plan,
// classifies the pair again, outside the lock.
func (s *session) refineWork(in refineIn) refineOut {
	var out refineOut
	mem := s.c.set.traits
	if s.ablate.NoMemory {
		mem = nil
	}
	m, err := s.handle.Merge(roleOf(in.r), in.report, nat.MergeOptions{Memory: mem, ClientKey: s.keys[in.r],
		VerifiedOnly: s.c.cfg.Targets == TargetsVerifiedOnly})
	if err != nil {
		return out
	}
	out.raw = m.Raw
	out.views = in.views
	for _, fv := range m.View.Families {
		old, ok := familyView(in.views[in.r], fv.Family)
		if ok && overturns(old.Traits, fv.Traits) {
			out.contradicted = true
		}
	}
	if !out.contradicted {
		return out
	}
	adoptTraits(&out.views[in.r], m.View)
	out.cin = in.cin
	if in.r == 0 {
		adoptTraits(&out.cin.Initiator, m.View)
	} else {
		adoptTraits(&out.cin.Responder, m.View)
	}
	out.cin.Measured[in.r] = m.Raw.Clone()
	cls, p, ok := s.classify(in.planner, out.cin)
	if !ok || cls.Reject != "" || len(cls.Families) == 0 {
		return out // the plan's classification stands
	}
	out.cls, out.planner, out.classified = cls, p, true
	out.po = planOut{views: out.views, cls: cls, memory: in.memory}
	s.recommend(&out.po)
	return out
}

// overturns reports whether a family's final traits overturn the warm ones
// a plan used: the warm merge planned the side endpoint independent (a
// remembered EIM), and the final report shows a dependent mapping or
// several exits. Finer differences — a filtering or allocation the early
// sample could not show — are what the final report adds, and no
// contradiction.
func overturns(warm, final protocol.Traits) bool {
	dependent := final.Mapping == protocol.MapADM || final.Mapping == protocol.MapAPDM
	return dependent && final.Mapping != warm.Mapping || final.MultiExit && !warm.MultiExit
}

// adoptTraits replaces the traits of every family of v that from merged
// too, keeping v's endpoints.
func adoptTraits(v *protocol.PeerView, from protocol.PeerView) {
	for i := range v.Families {
		if fv, ok := familyView(from, v.Families[i].Family); ok {
			v.Families[i].Traits = fv.Traits
		}
	}
}

type lateFamilyIn struct {
	views   [2]protocol.FamilyView
	cin     plan.ClassifyInput
	planner plan.Planner
}

// activateLateFamily checks the final reports as soon as both have been
// merged, and again at a normal round boundary. Only a classification
// that accepts the verified family can cut a running round short.
func (s *session) activateLateFamily() {
	offLock(s, s.lateFamilyInputLocked, func(in lateFamilyIn) decision {
		cls, planner, ok := s.classify(in.planner, in.cin)
		return decision{cls: cls, planner: planner, ok: ok}
	}, s.applyLateFamilyLocked)
}

// Both endpoints must come from a cookie-verified public primary observation
// of this registration. No unverified or LAN endpoints cross this boundary.
func (s *session) lateFamilyInputLocked(now time.Duration) (planTicket, lateFamilyIn, bool) {
	st := &s.st
	if st.state != statePunching || !st.plan.finalRaw[0] || !st.plan.finalRaw[1] || st.plan.lateFamily[0].Family.Valid() || s.handle == nil || len(st.adm.pair.SharedFamilies) != 1 {
		return planTicket{}, lateFamilyIn{}, false
	}
	// While evaluating, prev ends with the round just completed. During
	// its retry the same outcome remains last until that retry finishes.
	if prev := st.rounds.prev; len(prev) > 0 && prev[len(prev)-1].Class == plan.RoundConfirmLost {
		return planTicket{}, lateFamilyIn{}, false
	}
	cur := &st.rounds.cur
	t := s.ticketLocked(cur.n+1, false)
	t.preempt = !cur.evaluating
	if !s.validLocked(t) || st.refresh.pending || st.refresh.ready || t.preempt && !s.canPreemptLocked(now) {
		return planTicket{}, lateFamilyIn{}, false
	}
	for r := range 2 {
		if !st.reports[r].Control.Has(protocol.FeatureLateFamily) {
			return planTicket{}, lateFamilyIn{}, false
		}
	}
	f := protocol.FamilyUDP6
	if st.adm.pair.SharedFamilies[0] == f {
		f = protocol.FamilyUDP4
	}
	var views [2]protocol.FamilyView
	for r := range views {
		fv, ok := familyView(st.plan.rawViews[r], f)
		if !ok {
			return planTicket{}, lateFamilyIn{}, false
		}
		idx := slices.IndexFunc(fv.Endpoints, func(e protocol.Endpoint) bool { return e.VerifiedPublicPrimary(f) })
		if idx < 0 {
			return planTicket{}, lateFamilyIn{}, false
		}
		fv.Endpoints = []protocol.Endpoint{fv.Endpoints[idx]}
		views[r] = fv
	}
	cin := st.plan.cin.Clone()
	cin.Pair.SharedFamilies = []protocol.Family{protocol.FamilyUDP6, protocol.FamilyUDP4}
	for r, pv := range []*protocol.PeerView{&cin.Initiator, &cin.Responder} {
		*pv = withFamily(*pv, views[r])
		cin.Measured[r] = withFamily(cin.Measured[r], views[r])
	}
	return t, lateFamilyIn{views: views, cin: cin, planner: st.plan.planner}, true
}

// Let a rescue or a round with contact or results finish: both results
// determine whether to rescue or repeat the rung on a lost confirmation.
// Never cut a window short if the coordinator cannot grant another round.
func (s *session) canPreemptLocked(now time.Duration) bool {
	cur := &s.st.rounds.cur
	return !cur.rescue && cur.results == [2]*protocol.RoundResult{} && cur.assists == [2][2]int{} &&
		s.stopRulesLocked(plan.RoundPreempted, now) == nil
}

func (s *session) applyLateFamilyLocked(t planTicket, in lateFamilyIn, d decision, nowT time.Time) effects {
	st := &s.st
	cls := d.cls
	f := in.views[0].Family
	if !d.ok || cls.Reject != "" || !slices.Contains(cls.Families, f) {
		return effects{}
	}
	var fx effects
	if t.preempt {
		now := s.since(nowT)
		if !s.canPreemptLocked(now) {
			return fx
		}
		// Record the interrupted round before setting the new ladder's
		// starting index. Its grants remain charged.
		fx = s.endRoundAsLocked(now, plan.RoundPreempted)
	}
	// Keep existing admission sets (including drift and port mappings).
	st.plan.lateFamily, st.plan.familyFrom[f.Index()] = in.views, len(st.rounds.prev)
	st.plan.cin, st.plan.cls, st.plan.planner = in.cin, cls, d.planner
	st.plan.order, st.plan.promoted = slices.Clone(cls.Ladder), false
	// A round now spans a different pair of networks. Its feedback cannot
	// be attributed to the strategy key chosen for the original pair.
	st.plan.hasKey, st.plan.bgOnly = false, false
	st.adm.pair.SharedFamilies = slices.Clone(in.cin.Pair.SharedFamilies)
	for r, fv := range in.views {
		st.plan.views[r] = withFamily(st.plan.views[r], fv)
		st.plan.pviews[r] = withFamily(st.plan.pviews[r], fv)
		st.adm.indexFamily(r, fv)
	}
	st.plan.pairRND = pairRND(st.plan.views, cls)
	return fx
}

func withFamily(v protocol.PeerView, fv protocol.FamilyView) protocol.PeerView {
	v = withoutFamily(v, fv.Family)
	v.Families = append(v.Families, fv)
	return v
}
