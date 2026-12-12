package plan

import (
	"cmp"
	"slices"

	api "github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// The catalogue ids (plan.VariantID, at most 32, so StrategyMemory can index
// scores by them). 0 is invalid; each ladder is a fixed sequence of these.
const (
	VInvalid api.VariantID = iota

	vEasy1
	vEasy2
	vEasy3
	vEasy4
	vEasy5

	vOpenEDM1
	vOpenEDM2
	vOpenEDM3
	vOpenEDM4

	vPDFSeq1
	vPDFSeq2
	vPDFSeq3
	vPDFSeq4
	vPDFSeq5

	vPDFRnd1
	vPDFRnd2
	vPDFRnd3
	vPDFRnd4

	vSeqSeq1
	vSeqSeq2
	vSeqSeq3

	vSeqRnd1
	vSeqRnd2
	vSeqRnd3

	vRndRnd1
	vRndRnd2
	vRndRnd3

	vPres1
	vPres2

	vPDFRndSlow

	vRescue

	numVariants // keep last
)

// Ladder-value constants: normal rounds pace at 150 pps,
// birthday rounds at 300 pps, and the new-targets ladder value is 100/s.
const (
	ladderPPS         = 150
	ladderBirthdayPPS = 300
	ladderNPS         = 100
)

// The slow birthday of a Background session.
const (
	slowSockets = 120  // the RND side's sockets
	slowOpen    = 16   // sockets opened a second
	slowNPS     = 25   // the PDF side's new ports a second
	slowStartMs = 4000 // the spray starts when half the sockets are open
	slowSpray   = 1025 // 25 a second from 4 s to 45 s
	slowPPS     = 32
)

// backgroundLadder is pdf_x_rnd in a Background session: the cheap round,
// then the slow birthday instead of the bursty one-sided birthday rounds.
func backgroundLadder() []api.VariantID { return []api.VariantID{vPDFRnd1, vPDFRndSlow} }

// birthdaySide marks which canonical side of a birthday variant performs the
// gated spray, so Round can check that side's opensBirthday.
type birthdaySide uint8

const (
	bsNone birthdaySide = iota
	bsA                 // canonical A side sprays
	bsB                 // canonical B side sprays
	bsBoth              // both sides spray
)

// stageTmpl is a stage before its concrete targets/anchor are filled from the
// peer view at Round time.
type stageTmpl struct {
	kind    protocol.StageKind
	atMs    uint16
	span    uint16 // predict
	count   uint16 // random; fresh: the sockets
	repeats uint8  // direct
	// ttl is the preferred low-TTL hop of the stage's packets, 0 for the
	// normal TTL. Every kind carries it onto the wire stage unchanged, or 0
	// with low TTL disabled (stageTTL): a predict stage may be a low-TTL
	// receiver's too, as in seq_x_seq_r2.
	ttl uint8
}

// sideTmpl is one canonical side (A or B) of a round.
type sideTmpl struct {
	role        protocol.SideRole
	sendDelayMs uint16
	sockets     uint16
	// nominalPackets is the ladder table's "packets per side",
	// written for one Direct target. It only orders rounds for the
	// budget_hit rule: a side's MaxPackets is what its stages expand to
	// against the peer's actual endpoints.
	nominalPackets uint32
	maxPPS         uint16
	// newPerSec caps the side's new destinations per second below the
	// session's (0: the session's); openPerSec paces its sockets beyond
	// the primary (FamilySide.OpenPerSec, 0: all before firing). Both are
	// the slow birthday's.
	newPerSec  uint16
	openPerSec uint16
	stages     []stageTmpl
}

// variant is one round template.
type variant struct {
	name     string
	budget   protocol.BudgetClass // template ceiling class
	id       api.VariantID
	windowMs uint16 // base window; extended by extendWindow

	// extendWindow extends the round window to the birthday floor
	// ceil((targets−16)/MaxNewPerSec) s, so the full birthday target set can be
	// emitted at the new-targets rate. Fixed-window rounds
	// leave it false and clamp the grant instead.
	extendWindow bool
	// twoSided marks the two-sided birthday round: it also needs
	// AllowExtreme and a handshake of at least minHandshakeMs.
	twoSided bool
	// reqTier is the lowest BirthdayTier at which this variant may run; "" runs
	// at any tier. A variant above the session tier is skipped.
	reqTier        protocol.BirthdayTier
	minHandshakeMs uint32
	// sprayer is the side whose opensBirthday gates a tiered birthday round.
	sprayer birthdaySide
	// swapIfOpen swaps the A and B templates when both sides are OPEN:
	// easy's third round exchanges the roles, but a PDF side always stays
	// the receiver because it must send first.
	swapIfOpen bool

	a, b sideTmpl
}

// forFamily returns vr as family fp runs it, and false when it cannot run
// there: easy's third round swaps the sides of an OPEN×OPEN pair,
// and an unverified family runs the variant's Direct stages only
// (directOnly), so a variant without one does not run in it.
func forFamily(vr variant, fp familyPlan) (variant, bool) {
	if fp.LowTTL {
		vr = opened(vr)
	}
	if vr.swapIfOpen && fp.CatA == CatOpen && fp.CatB == CatOpen {
		vr.a, vr.b = vr.b, vr.a
	}
	if !fp.Unverified {
		return vr, true
	}
	vr = directOnly(vr)
	return vr, vr.a.direct() || vr.b.direct()
}

// The opened first round. A NAT that keeps the local port remaps it when
// the peer's packet reaches it before its own client sent to the peer:
// the inbound packet leaves a connection whose reply tuple is the one the
// outbound mapping needs (on Linux a conntrack tuple clash), so the
// client's packets then leave from a port the peer never aims at. Both
// sides firing together at the normal TTL race for that; easy_r1 and
// pres_r1 lost it in about a third of the rounds between two Linux NATs.
// When both sides can send low TTL the round opens by role instead: the B
// side opens its own mapping with low-TTL packets, which leave its NAT and
// expire before the peer's, and the A side follows openDelayMs later at
// the normal TTL, which the opened mapping lets in. Without low TTL on
// either side the round stays simultaneous: one-sided low TTL would leave
// a normal-TTL packet first to reach the other NAT.
const (
	openDelayMs = 80 // the sender's delay, easy_r2's
	openHop     = 4  // the opener's preferred hop
)

// opened returns vr as a first round opened by role, or vr unchanged for a
// variant that does not fire both sides together at the normal TTL.
func opened(vr variant) variant {
	switch vr.id {
	case vEasy1, vPres1:
	default:
		return vr
	}
	vr.a = openSide(vr.a, protocol.SideSender, openDelayMs, 0)
	vr.b = openSide(vr.b, protocol.SideReceiver, 0, openHop)
	return vr
}

// openSide is s with role, its send delay and its Direct stages at delay
// with ttl.
func openSide(s sideTmpl, role protocol.SideRole, delay uint16, ttl uint8) sideTmpl {
	s.role, s.sendDelayMs = role, delay
	s.stages = slices.Clone(s.stages)
	for i, st := range s.stages {
		if st.kind == protocol.StageDirect {
			s.stages[i].atMs, s.stages[i].ttl = delay, ttl
		}
	}
	return s
}

// directOnly is vr in a family the server could not verify: its
// Direct stages only — the peer's self-reported addresses are no basis for a
// prediction or a spray — on the primary socket, from which the client sends
// to such targets anyway. That is a light round whatever the
// template's class: at most 16 targets of at most 8 packets each fit light's
// 150 packets.
func directOnly(vr variant) variant {
	vr.budget = protocol.BudgetLight
	vr.extendWindow, vr.reqTier, vr.twoSided, vr.sprayer = false, "", false, bsNone
	vr.a, vr.b = vr.a.directOnly(), vr.b.directOnly()
	return vr
}

// directOnly is the side without its predict and random stages, on one
// socket; its nominal packets are its Direct repeats, one target's worth.
func (s sideTmpl) directOnly() sideTmpl {
	stages := make([]stageTmpl, 0, len(s.stages))
	nominal := uint32(0)
	for _, st := range s.stages {
		switch st.kind {
		case protocol.StageDirect:
			nominal += uint32(st.repeats)
			stages = append(stages, st)
		case protocol.StageReplyOnly:
			stages = append(stages, st)
		}
	}
	s.stages, s.sockets, s.nominalPackets = stages, 1, nominal
	return s
}

// direct reports whether the side has a Direct stage.
func (s sideTmpl) direct() bool {
	for _, st := range s.stages {
		if st.kind == protocol.StageDirect {
			return true
		}
	}
	return false
}

// firstSpray returns the side's first predict or random stage.
func (s sideTmpl) firstSpray() (stageTmpl, bool) {
	for _, st := range s.stages {
		if st.kind == protocol.StagePredict || st.kind == protocol.StageRandom {
			return st, true
		}
	}
	return stageTmpl{}, false
}

// freshRepeats is the packets a fresh-socket stage sends from, and aims at,
// each fresh socket.
const freshRepeats = 3

// ladderFor returns the ladder (ids, cheap to expensive) for a pair class.
// v6_direct reuses the first three easy rounds.
func ladderFor(pairClass protocol.PairClass) []api.VariantID {
	switch pairClass {
	case PairEasy:
		return []api.VariantID{vEasy1, vEasy2, vEasy3, vEasy4, vEasy5}
	case PairV6Direct:
		return []api.VariantID{vEasy1, vEasy2, vEasy3}
	case PairOpenEDM:
		return []api.VariantID{vOpenEDM1, vOpenEDM2, vOpenEDM3, vOpenEDM4}
	case PairPDFSeq:
		return []api.VariantID{vPDFSeq1, vPDFSeq2, vPDFSeq3, vPDFSeq4, vPDFSeq5}
	case PairPDFRnd:
		return []api.VariantID{vPDFRnd1, vPDFRnd2, vPDFRnd3, vPDFRnd4}
	case PairSeqSeq:
		return []api.VariantID{vSeqSeq1, vSeqSeq2, vSeqSeq3}
	case PairSeqRnd:
		return []api.VariantID{vSeqRnd1, vSeqRnd2, vSeqRnd3}
	case PairRndRnd:
		return []api.VariantID{vRndRnd1, vRndRnd2, vRndRnd3}
	case PairPDFPres:
		// The fresh rounds first; the birthday rungs stay behind them for a
		// NAT that did not keep the drawn ports after all.
		return []api.VariantID{vPres1, vPres2, vPDFRnd2, vPDFRnd3, vPDFRnd4}
	case PairPresPres:
		return []api.VariantID{vPres1, vPres2, vRndRnd2, vRndRnd3}
	}
	return nil
}

// variants is the variant table, indexed by VariantID. It is built once,
// at package initialisation, and only read afterwards: variantOf hands out
// copies and the planner only reads the templates, so no caller can write
// into them (no package-level mutable state).
var variants = newCatalogue()

// variantOf returns the variant id, and false for an id outside the
// catalogue.
func variantOf(id api.VariantID) (variant, bool) {
	if id == VInvalid || int(id) >= len(variants) {
		return variant{}, false
	}
	return variants[id], true
}

// sideSpec describes a ladder side. A delayed side sends, a low-TTL
// side receives, and otherwise the role is Both. The defaults are one socket
// and ladderPPS. Nominal packet counts are ladder values, even when they
// differ from the sum of the stages.
type sideSpec struct {
	nominal                  uint32
	sockets, pps, delayMs    uint16
	newPerSec, openPerSec    uint16
	direct, ttl              uint8
	predict, predictOffsetMs uint16
	random, randomAtMs       uint16
	fresh                    uint16
	replyOnly                bool
}

func (d sideSpec) expand() sideTmpl {
	s := sideTmpl{
		role: protocol.SideBoth, sendDelayMs: d.delayMs, sockets: cmp.Or(d.sockets, 1),
		nominalPackets: d.nominal, maxPPS: cmp.Or(d.pps, ladderPPS),
		newPerSec: d.newPerSec, openPerSec: d.openPerSec,
		stages: make([]stageTmpl, 0, 2),
	}
	switch {
	case d.delayMs != 0:
		s.role = protocol.SideSender
	case d.ttl != 0:
		s.role = protocol.SideReceiver
	}
	if d.direct != 0 {
		s.stages = append(s.stages, stageTmpl{kind: protocol.StageDirect, repeats: d.direct, atMs: d.delayMs, ttl: d.ttl})
	}
	if d.predict != 0 {
		s.stages = append(s.stages, stageTmpl{kind: protocol.StagePredict, span: d.predict, atMs: d.delayMs + d.predictOffsetMs, ttl: d.ttl})
	}
	if d.random != 0 {
		s.stages = append(s.stages, stageTmpl{kind: protocol.StageRandom, count: d.random, atMs: d.randomAtMs})
	}
	if d.fresh != 0 {
		s.stages = append(s.stages, stageTmpl{kind: protocol.StageFresh, count: d.fresh, repeats: freshRepeats})
	}
	if d.replyOnly {
		s.stages = append(s.stages, stageTmpl{kind: protocol.StageReplyOnly})
	}
	s.stages = slices.Clip(s.stages)
	return s
}

// variantSpec is indexed by VariantID. A/B map to initiator/responder
// through Classification.SideA. An omitted B repeats A's recipe.
type variantSpec struct {
	name                     string
	budget                   protocol.BudgetClass
	reqTier                  protocol.BirthdayTier
	a, b                     sideSpec
	useTierSizes             bool // take socket and target counts from reqTier
	windowMs                 uint16
	sprayer                  birthdaySide
	extendWindow, swapIfOpen bool
}

func (d variantSpec) expand(id api.VariantID) variant {
	v := variant{
		id: id, name: d.name, budget: d.budget, windowMs: d.windowMs,
		reqTier: d.reqTier, sprayer: d.sprayer, extendWindow: d.extendWindow,
		twoSided: d.sprayer == bsBoth, swapIfOpen: d.swapIfOpen,
	}
	a, b := d.a, d.b
	if d.useTierSizes {
		spec, _ := d.reqTier.Spec()
		a.pps = ladderBirthdayPPS
		if v.twoSided {
			v.minHandshakeMs = spec.MinHandshakeMs
			a.sockets = uint16(spec.TwoSidedSockets)
			a.nominal = uint32(spec.TwoSidedTargets)
		} else {
			a.nominal = uint32(spec.OneSidedTargets)
			b = sideSpec{nominal: uint32(2 * spec.OneSidedSockets), sockets: uint16(spec.OneSidedSockets), direct: 2}
		}
		// Predicted ports count towards the tier's target total.
		a.random = uint16(a.nominal) - a.predict
	}
	if b == (sideSpec{}) {
		b = a
	}
	v.a, v.b = a.expand(), b.expand()
	return v
}

func newCatalogue() (m [numVariants]variant) {
	const lgt, bal, hvy, ext, bgd = protocol.BudgetLight, protocol.BudgetBalanced, protocol.BudgetHeavy, protocol.BudgetExtreme, protocol.BudgetBackground
	const conservative, balanced, aggressive = protocol.BirthdayConservative, protocol.BirthdayBalanced, protocol.BirthdayAggressive
	for id, d := range [numVariants]variantSpec{
		// OPEN/PDF × OPEN/PDF. B is the PDF side when mixed and never a sender.
		vEasy1: {name: "easy_r1_direct", budget: lgt, windowMs: 800,
			a: sideSpec{nominal: 40, direct: 5}},
		vEasy2: {name: "easy_r2_ttl", budget: lgt, windowMs: 1000,
			a: sideSpec{nominal: 40, direct: 5, delayMs: 80},
			b: sideSpec{nominal: 40, direct: 5, ttl: 4}},
		vEasy3: {name: "easy_r3_ttl", budget: lgt, windowMs: 1200, swapIfOpen: true,
			a: sideSpec{nominal: 40, direct: 5, delayMs: 200},
			b: sideSpec{nominal: 40, direct: 5, ttl: 7}},
		vEasy4: {name: "easy_r4_slow", budget: lgt, windowMs: 1500,
			a: sideSpec{nominal: 32, direct: 4, delayMs: 500},
			b: sideSpec{nominal: 32, direct: 4}},
		vEasy5: {name: "easy_r5_final", budget: lgt, windowMs: 3000,
			a: sideSpec{nominal: 24, direct: 3, delayMs: 2000},
			b: sideSpec{nominal: 24, direct: 3, ttl: 4}},

		// OPEN × SEQ/RND.
		vOpenEDM1: {name: "open_x_edm_r1", budget: lgt, windowMs: 800,
			a: sideSpec{nominal: 1, direct: 1, replyOnly: true},
			b: sideSpec{nominal: 6, direct: 6}},
		vOpenEDM2: {name: "open_x_edm_r2", budget: lgt, windowMs: 1000,
			a: sideSpec{nominal: 1, direct: 1, ttl: 4, replyOnly: true},
			b: sideSpec{nominal: 6, direct: 6, delayMs: 150}},
		vOpenEDM3: {name: "open_x_edm_r3", budget: bal, windowMs: 1500,
			a: sideSpec{nominal: 17, direct: 1, predict: 16, predictOffsetMs: 20},
			b: sideSpec{nominal: 5, direct: 5, delayMs: 500}},
		vOpenEDM4: {name: "open_x_edm_r4_final", budget: bal, windowMs: 3000,
			a: sideSpec{nominal: 17, direct: 1, predict: 16, predictOffsetMs: 20},
			b: sideSpec{nominal: 4, direct: 4, delayMs: 2000}},

		// PDF × SEQ. R4 clamps the grant to its fixed window, R5 extends it.
		vPDFSeq1: {name: "pdf_x_seq_r1", budget: bal, windowMs: 800,
			a: sideSpec{nominal: 19, direct: 3, predict: 16, predictOffsetMs: 20},
			b: sideSpec{nominal: 6, direct: 6}},
		vPDFSeq2: {name: "pdf_x_seq_r2", budget: bal, windowMs: 1200,
			a: sideSpec{nominal: 48, predict: 48, delayMs: 100},
			b: sideSpec{nominal: 6, direct: 6, ttl: 4}},
		vPDFSeq3: {name: "pdf_x_seq_r3", budget: hvy, windowMs: 1500,
			a: sideSpec{nominal: 128, predict: 128},
			b: sideSpec{nominal: 16, sockets: 8, direct: 2}},
		vPDFSeq4: {name: "pdf_x_seq_r4_birthday", budget: hvy, windowMs: 3000, reqTier: conservative, sprayer: bsA,
			a: sideSpec{nominal: 384, pps: ladderBirthdayPPS, predict: 128, random: 256},
			b: sideSpec{nominal: 64, sockets: 32, direct: 2}},
		vPDFSeq5: {name: "pdf_x_seq_r5_birthday", budget: ext, windowMs: 3000, reqTier: balanced, sprayer: bsA, extendWindow: true,
			a: sideSpec{nominal: 512, pps: ladderBirthdayPPS, random: 512},
			b: sideSpec{nominal: 128, sockets: 64, direct: 2}},

		// PDF × RND. R3 is the fixed-window remainder after R2.
		vPDFRnd1: {name: "pdf_x_rnd_r1", budget: bal, windowMs: 800,
			a: sideSpec{nominal: 10, direct: 5},
			b: sideSpec{nominal: 6, direct: 6}},
		vPDFRnd2: {name: "pdf_x_rnd_r2_birthday", budget: hvy, windowMs: 2500, reqTier: conservative, sprayer: bsA, extendWindow: true, useTierSizes: true,
			a: sideSpec{predict: 16}},
		vPDFRnd3: {name: "pdf_x_rnd_r3", budget: hvy, windowMs: 2500, reqTier: conservative, sprayer: bsA,
			a: sideSpec{nominal: 127, random: 127},
			b: sideSpec{nominal: 64, sockets: 32, direct: 2}},
		vPDFRnd4: {name: "pdf_x_rnd_r4_birthday", budget: ext, windowMs: 3500, reqTier: balanced, sprayer: bsA, extendWindow: true, useTierSizes: true},

		// SEQ × SEQ.
		vSeqSeq1: {name: "seq_x_seq_r1", budget: bal, windowMs: 800,
			a: sideSpec{nominal: 19, direct: 3, predict: 16, predictOffsetMs: 20}},
		vSeqSeq2: {name: "seq_x_seq_r2", budget: bal, windowMs: 1200,
			a: sideSpec{nominal: 48, predict: 48, ttl: 4},
			b: sideSpec{nominal: 48, predict: 48}},
		vSeqSeq3: {name: "seq_x_seq_r3", budget: hvy, windowMs: 1500,
			a: sideSpec{nominal: 144, sockets: 8, direct: 2, predict: 128}},

		// SEQ × RND. R3 extends the window for prediction without a tier gate.
		vSeqRnd1: {name: "seq_x_rnd_r1", budget: bal, windowMs: 800,
			a: sideSpec{nominal: 5, direct: 5},
			b: sideSpec{nominal: 19, direct: 3, predict: 16, predictOffsetMs: 20}},
		vSeqRnd2: {name: "seq_x_rnd_r2", budget: hvy, windowMs: 1200,
			a: sideSpec{nominal: 32, sockets: 16, direct: 2},
			b: sideSpec{nominal: 64, predict: 64, delayMs: 100}},
		vSeqRnd3: {name: "seq_x_rnd_r3", budget: hvy, windowMs: 3000, extendWindow: true,
			a: sideSpec{nominal: 64, sockets: 32, direct: 2},
			b: sideSpec{nominal: 384, pps: ladderBirthdayPPS, predict: 192, random: 192}},

		// RND × RND. R3 is the two-sided birthday, extreme only.
		vRndRnd1: {name: "rnd_x_rnd_r1", budget: lgt, windowMs: 800,
			a: sideSpec{nominal: 5, direct: 5}},
		vRndRnd2: {name: "rnd_x_rnd_r2", budget: bal, windowMs: 1200,
			a: sideSpec{nominal: 48, sockets: 8, direct: 2, predict: 32}},
		vRndRnd3: {name: "rnd_x_rnd_r3_birthday_both", budget: ext, windowMs: 3000, reqTier: aggressive, sprayer: bsBoth, extendWindow: true, useTierSizes: true},

		// PDF × PRES and PRES × PRES. The side keeping fresh ports binds
		// the sockets, its peer aims at them. Both primaries also punch.
		vPres1: {name: "pres_r1", budget: bal, windowMs: 1500,
			a: sideSpec{nominal: 24, direct: 3, fresh: 7}},
		vPres2: {name: "pres_r2", budget: hvy, windowMs: 2500,
			a: sideSpec{nominal: 75, direct: 3, fresh: 24}},

		// Background PDF × RND. The header leaves 121 socket indices for
		// rounds. Start spraying when half of the 120 sockets are open.
		vPDFRndSlow: {name: "pdf_x_rnd_slow", budget: bgd, windowMs: 45000, reqTier: conservative, sprayer: bsA,
			a: sideSpec{nominal: slowSpray, pps: slowPPS, random: slowSpray, randomAtMs: slowStartMs, newPerSec: slowNPS},
			b: sideSpec{nominal: slowSockets * 3, pps: slowPPS, sockets: slowSockets, direct: 3, openPerSec: slowOpen}},

		// The side that saw a packet sends to the real seen_from source.
		vRescue: {name: "rescue", budget: lgt, windowMs: 1500,
			a: sideSpec{nominal: 24, direct: 3, delayMs: 80},
			b: sideSpec{nominal: 24, direct: 3, ttl: 4}},
	} {
		if id != int(VInvalid) {
			m[id] = d.expand(api.VariantID(id))
		}
	}
	return m
}

// VariantClass is the budget class of variant id, and whether the
// catalogue has it.
func VariantClass(id api.VariantID) (protocol.BudgetClass, bool) {
	vr, ok := variantOf(id)
	return vr.budget, ok
}
