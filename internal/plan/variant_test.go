package plan

import (
	"reflect"
	"testing"

	api "github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

func TestCatalogueMatchesOriginal(t *testing.T) {
	want := originalCatalogue()
	for id, got := range variants {
		if !reflect.DeepEqual(got, want[id]) {
			t.Errorf("variant %d:\n got %+v\nwant %+v", id, got, want[id])
		}
	}
}

// Frozen constructors and catalogue from before the table-driven expansion.

func sd(repeats uint8, at uint16, ttl uint8) stageTmpl {
	return stageTmpl{kind: protocol.StageDirect, repeats: repeats, atMs: at, ttl: ttl}
}
func sp(span, at uint16, ttl uint8) stageTmpl {
	return stageTmpl{kind: protocol.StagePredict, span: span, atMs: at, ttl: ttl}
}
func sr(count, at uint16) stageTmpl {
	return stageTmpl{kind: protocol.StageRandom, count: count, atMs: at}
}
func sro(at uint16) stageTmpl { return stageTmpl{kind: protocol.StageReplyOnly, atMs: at} }

// sfr is a fresh-socket stage: a side that keeps a fresh socket's
// port binds count fresh sockets, each sending freshRepeats packets; its peer
// aims freshRepeats packets at each of their ports (freshStage).
func sfr(count uint16) stageTmpl {
	return stageTmpl{kind: protocol.StageFresh, count: count, repeats: freshRepeats}
}

func side(role protocol.SideRole, delay, sockets uint16, nominal uint32, pps uint16, st ...stageTmpl) sideTmpl {
	return sideTmpl{role: role, sendDelayMs: delay, sockets: sockets, nominalPackets: nominal, maxPPS: pps, stages: st}
}

// slow is s with its new destinations capped at newPerSec a second and its
// sockets beyond the primary opened at openPerSec (the slow birthday).
func slow(s sideTmpl, newPerSec, openPerSec uint16) sideTmpl {
	s.newPerSec, s.openPerSec = newPerSec, openPerSec
	return s
}

// originalCatalogue builds the full variant table. The B side of
// a template is the "more open / more predictable" one only by numbering;
// A/B map to initiator/responder through the Classification's SideA. Roles
// in the templates obey "send_delay > 0 => sender" and, in easy, the PDF
// side (B when mixed) is never a sender.
func originalCatalogue() [numVariants]variant {
	const lgt, bal, hvy, ext, bgd = protocol.BudgetLight, protocol.BudgetBalanced, protocol.BudgetHeavy, protocol.BudgetExtreme, protocol.BudgetBackground
	const both, send, recv = protocol.SideBoth, protocol.SideSender, protocol.SideReceiver
	v := func(id api.VariantID, name string, bc protocol.BudgetClass, win uint16, a, b sideTmpl) variant {
		return variant{id: id, name: name, budget: bc, windowMs: win, a: a, b: b}
	}
	conservative, _ := protocol.BirthdayConservative.Spec()
	balanced, _ := protocol.BirthdayBalanced.Spec()
	aggressive, _ := protocol.BirthdayAggressive.Spec()
	mappers := func(spec protocol.BirthdaySpec) sideTmpl {
		return side(both, 0, uint16(spec.OneSidedSockets), uint32(2*spec.OneSidedSockets), ladderPPS, sd(2, 0, 0))
	}
	var m [numVariants]variant
	for _, x := range []variant{
		// ---- easy: OPEN/PDF (A) × OPEN/PDF (B); B is the PDF side when mixed ----
		v(vEasy1, "easy_r1_direct", lgt, 800,
			side(both, 0, 1, 40, ladderPPS, sd(5, 0, 0)),
			side(both, 0, 1, 40, ladderPPS, sd(5, 0, 0))),
		v(vEasy2, "easy_r2_ttl", lgt, 1000,
			side(send, 80, 1, 40, ladderPPS, sd(5, 80, 0)),
			side(recv, 0, 1, 40, ladderPPS, sd(5, 0, 4))),
		v(vEasy3, "easy_r3_ttl", lgt, 1200,
			side(send, 200, 1, 40, ladderPPS, sd(5, 200, 0)),
			side(recv, 0, 1, 40, ladderPPS, sd(5, 0, 7))),
		v(vEasy4, "easy_r4_slow", lgt, 1500,
			side(send, 500, 1, 32, ladderPPS, sd(4, 500, 0)),
			side(both, 0, 1, 32, ladderPPS, sd(4, 0, 0))),
		v(vEasy5, "easy_r5_final", lgt, 3000,
			side(send, 2000, 1, 24, ladderPPS, sd(3, 2000, 0)),
			side(recv, 0, 1, 24, ladderPPS, sd(3, 0, 4))),

		// ---- open_x_edm: OPEN (A) × SEQ/RND (B) ----
		v(vOpenEDM1, "open_x_edm_r1", lgt, 800,
			side(both, 0, 1, 1, ladderPPS, sd(1, 0, 0), sro(0)),
			side(both, 0, 1, 6, ladderPPS, sd(6, 0, 0))),
		v(vOpenEDM2, "open_x_edm_r2", lgt, 1000,
			side(recv, 0, 1, 1, ladderPPS, sd(1, 0, 4), sro(0)),
			side(send, 150, 1, 6, ladderPPS, sd(6, 150, 0))),
		v(vOpenEDM3, "open_x_edm_r3", bal, 1500,
			side(both, 0, 1, 17, ladderPPS, sd(1, 0, 0), sp(16, 20, 0)),
			side(send, 500, 1, 5, ladderPPS, sd(5, 500, 0))),
		v(vOpenEDM4, "open_x_edm_r4_final", bal, 3000,
			side(both, 0, 1, 17, ladderPPS, sd(1, 0, 0), sp(16, 20, 0)),
			side(send, 2000, 1, 4, ladderPPS, sd(4, 2000, 0))),

		// ---- pdf_x_seq: PDF (A) × SEQ (B) ----
		v(vPDFSeq1, "pdf_x_seq_r1", bal, 800,
			side(both, 0, 1, 19, ladderPPS, sd(3, 0, 0), sp(16, 20, 0)),
			side(both, 0, 1, 6, ladderPPS, sd(6, 0, 0))),
		v(vPDFSeq2, "pdf_x_seq_r2", bal, 1200,
			side(send, 100, 1, 48, ladderPPS, sp(48, 100, 0)),
			side(recv, 0, 1, 6, ladderPPS, sd(6, 0, 4))),
		v(vPDFSeq3, "pdf_x_seq_r3", hvy, 1500,
			side(both, 0, 1, 128, ladderPPS, sp(128, 0, 0)),
			side(both, 0, 8, 16, ladderPPS, sd(2, 0, 0))),
		v(vPDFSeq4, "pdf_x_seq_r4_birthday", hvy, 3000,
			side(both, 0, 1, 384, ladderBirthdayPPS, sp(128, 0, 0), sr(256, 0)),
			side(both, 0, 32, 64, ladderPPS, sd(2, 0, 0))),
		v(vPDFSeq5, "pdf_x_seq_r5_birthday", ext, 3000,
			side(both, 0, 1, 512, ladderBirthdayPPS, sr(512, 0)),
			side(both, 0, 64, 128, ladderPPS, sd(2, 0, 0))),

		// ---- pdf_x_rnd: PDF (A) × RND (B); default stops after r3 ----
		v(vPDFRnd1, "pdf_x_rnd_r1", bal, 800,
			side(both, 0, 1, 10, ladderPPS, sd(5, 0, 0)),
			side(both, 0, 1, 6, ladderPPS, sd(6, 0, 0))),
		v(vPDFRnd2, "pdf_x_rnd_r2_birthday", hvy, 2500,
			side(both, 0, 1, uint32(conservative.OneSidedTargets), ladderBirthdayPPS, sp(16, 0, 0), sr(uint16(conservative.OneSidedTargets)-16, 0)),
			mappers(conservative)),
		v(vPDFRnd3, "pdf_x_rnd_r3", hvy, 2500,
			side(both, 0, 1, 127, ladderPPS, sr(127, 0)),
			side(both, 0, 32, 64, ladderPPS, sd(2, 0, 0))),
		v(vPDFRnd4, "pdf_x_rnd_r4_birthday", ext, 3500,
			side(both, 0, 1, uint32(balanced.OneSidedTargets), ladderBirthdayPPS, sr(uint16(balanced.OneSidedTargets), 0)),
			mappers(balanced)),

		// ---- seq_x_seq ----
		v(vSeqSeq1, "seq_x_seq_r1", bal, 800,
			side(both, 0, 1, 19, ladderPPS, sd(3, 0, 0), sp(16, 20, 0)),
			side(both, 0, 1, 19, ladderPPS, sd(3, 0, 0), sp(16, 20, 0))),
		v(vSeqSeq2, "seq_x_seq_r2", bal, 1200,
			side(recv, 0, 1, 48, ladderPPS, sp(48, 0, 4)),
			side(both, 0, 1, 48, ladderPPS, sp(48, 0, 0))),
		v(vSeqSeq3, "seq_x_seq_r3", hvy, 1500,
			side(both, 0, 8, 144, ladderPPS, sd(2, 0, 0), sp(128, 0, 0)),
			side(both, 0, 8, 144, ladderPPS, sd(2, 0, 0), sp(128, 0, 0))),

		// ---- seq_x_rnd: SEQ (A) × RND (B) ----
		v(vSeqRnd1, "seq_x_rnd_r1", bal, 800,
			side(both, 0, 1, 5, ladderPPS, sd(5, 0, 0)),
			side(both, 0, 1, 19, ladderPPS, sd(3, 0, 0), sp(16, 20, 0))),
		v(vSeqRnd2, "seq_x_rnd_r2", hvy, 1200,
			side(both, 0, 16, 32, ladderPPS, sd(2, 0, 0)),
			side(send, 100, 1, 64, ladderPPS, sp(64, 100, 0))),
		v(vSeqRnd3, "seq_x_rnd_r3", hvy, 3000,
			side(both, 0, 32, 64, ladderPPS, sd(2, 0, 0)),
			side(both, 0, 1, 384, ladderBirthdayPPS, sp(192, 0, 0), sr(192, 0))),

		// ---- rnd_x_rnd; r3 is the two-sided birthday, extreme only ----
		v(vRndRnd1, "rnd_x_rnd_r1", lgt, 800,
			side(both, 0, 1, 5, ladderPPS, sd(5, 0, 0)),
			side(both, 0, 1, 5, ladderPPS, sd(5, 0, 0))),
		v(vRndRnd2, "rnd_x_rnd_r2", bal, 1200,
			side(both, 0, 8, 48, ladderPPS, sd(2, 0, 0), sp(32, 0, 0)),
			side(both, 0, 8, 48, ladderPPS, sd(2, 0, 0), sp(32, 0, 0))),
		v(vRndRnd3, "rnd_x_rnd_r3_birthday_both", ext, 3000,
			side(both, 0, uint16(aggressive.TwoSidedSockets), uint32(aggressive.TwoSidedTargets), ladderBirthdayPPS, sr(uint16(aggressive.TwoSidedTargets), 0)),
			side(both, 0, uint16(aggressive.TwoSidedSockets), uint32(aggressive.TwoSidedTargets), ladderBirthdayPPS, sr(uint16(aggressive.TwoSidedTargets), 0))),

		// ---- fresh sockets: pdf_x_pres and pres_x_pres ----
		// Both sides carry the same template: the side keeping fresh ports
		// binds the sockets (on top of its primary), its peer aims at them.
		// pres_r1 fits balanced's 8 sockets, pres_r2 heavy's 32. Both
		// primaries also punch each other as plain hole punching would,
		// D(3).
		v(vPres1, "pres_r1", bal, 1500,
			side(both, 0, 1, 24, ladderPPS, sd(3, 0, 0), sfr(7)),
			side(both, 0, 1, 24, ladderPPS, sd(3, 0, 0), sfr(7))),
		v(vPres2, "pres_r2", hvy, 2500,
			side(both, 0, 1, 75, ladderPPS, sd(3, 0, 0), sfr(24)),
			side(both, 0, 1, 75, ladderPPS, sd(3, 0, 0), sfr(24))),

		// ---- slow birthday: pdf_x_rnd of a Background session ----
		// The RND side opens up to 120 sockets, 16 a second, each keeping
		// its mapping to the PDF side's endpoint alive with three packets
		// spread over the window; the PDF side sprays 1025 random ports at
		// 25 a second — below the scan detectors' 300 ports in 10 s — from
		// 4 s on, when half the sockets are open: P ≈ 1 − e^(−K·M/64512)
		// ≈ 85% in 45 s. 120 sockets, not the class's 128: the header's
		// socket index leaves 121 for round sockets.
		v(vPDFRndSlow, "pdf_x_rnd_slow", bgd, 45000,
			slow(side(both, 0, 1, slowSpray, slowPPS, sr(slowSpray, slowStartMs)), slowNPS, 0),
			slow(side(both, 0, slowSockets, slowSockets*3, slowPPS, sd(3, 0, 0)), 0, slowOpen)),
	} {
		m[x.id] = x
	}

	// Birthday annotations.
	annotate := func(id api.VariantID, tier protocol.BirthdayTier, extend bool, spr birthdaySide) {
		m[id].reqTier = tier
		m[id].extendWindow = extend
		m[id].sprayer = spr
	}
	// pdf_x_seq: r4 is the conservative one-sided birthday (fixed 3 s window,
	// grant clamped); r5 the balanced one with its window extended to fit 512
	// targets.
	annotate(vPDFSeq4, protocol.BirthdayConservative, false, bsA)
	annotate(vPDFSeq5, protocol.BirthdayBalanced, true, bsA)
	// pdf_x_rnd: r2 the conservative one-sided birthday (window extends to 4 s
	// for 384 targets), r3 the sliding-window remainder (fixed window), r4 the
	// balanced one-sided birthday.
	annotate(vPDFRnd2, protocol.BirthdayConservative, true, bsA)
	annotate(vPDFRnd3, protocol.BirthdayConservative, false, bsA)
	annotate(vPDFRnd4, protocol.BirthdayBalanced, true, bsA)
	// The slow birthday sprays from the PDF side: the default tier admits
	// it, its window is fixed.
	annotate(vPDFRndSlow, protocol.BirthdayConservative, false, bsA)
	// seq_x_rnd r3 emits 384 targets: window extends, but it is a heavy
	// prediction round, not tier-gated.
	annotate(vSeqRnd3, "", true, bsNone)
	// rnd_x_rnd r3 is the two-sided birthday: aggressive tier, AllowExtreme and a
	// handshake of at least 30 s.
	annotate(vRndRnd3, protocol.BirthdayAggressive, true, bsBoth)
	m[vRndRnd3].twoSided = true
	m[vRndRnd3].minHandshakeMs = 30000
	// easy r3 exchanges the roles of an OPEN×OPEN pair only.
	m[vEasy3].swapIfOpen = true

	// rescue round: the side that saw a packet becomes sender to the
	// real seen_from source (d=80); the silent side is a low-TTL receiver.
	m[vRescue] = variant{id: vRescue, name: "rescue", budget: lgt, windowMs: 1500,
		a: side(send, 80, 1, 24, ladderPPS, sd(3, 80, 0)),
		b: side(recv, 0, 1, 24, ladderPPS, sd(3, 0, 4))}
	return m
}
