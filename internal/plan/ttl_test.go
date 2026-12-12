package plan

import (
	"net/netip"
	"testing"
	"time"

	api "github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// Every stage of every template — Direct, predict and random alike —
// reaches the wire with the template's ttl; with low TTL disabled none has
// one. The spray stages used to lose it (sprayReq carried no ttl). The
// templates are built as a second round runs them: a first round adds the
// plain-punching baseline (TestRound1Baseline).
func TestTemplateTTLKept(t *testing.T) {
	f := protocol.FamilyUDP4
	off := false
	// A sequential peer gives every stage what it needs: a verified Direct
	// target, a public IP to spray at and an anchor to predict from.
	peer := seqTraits(f)
	fp := familyPlan{Family: f, SideA: protocol.RoleInitiator, MaxTargets: maxDirectTargets}
	lim, _ := protocol.BudgetExtreme.Limits()
	sessB := protocol.TightenBudget(protocol.CeilingBudget())
	for _, lowTTL := range []bool{true, false} {
		in := roundInput(api.Classification{}, peer, peer, 2, nil)
		if !lowTTL {
			in.Policy.LowTTL = &off
		}
		withTTL := 0
		for id := VInvalid + 1; id < numVariants; id++ {
			vr, _ := variantOf(id)
			for role := range 2 {
				tmpl := roleTemplate(vr, fp.SideA, role)
				sb := buildSideTemplate(input{RoundInput: in}, fp, tmpl, vr, true, role, false, false)
				fs := emitFamilySide(sb, f, lim, sessB, int(tmpl.sockets), 0, 1<<20, 1<<20)
				for _, kind := range []protocol.StageKind{protocol.StageDirect, protocol.StagePredict, protocol.StageRandom} {
					var want []uint8
					for _, st := range tmpl.stages {
						if st.kind == kind {
							want = append(want, st.ttl)
						}
					}
					var got []uint8
					for _, st := range fs.Stages {
						if st.Kind == kind {
							got = append(got, st.TTL)
						}
					}
					if len(got) != len(want) {
						t.Fatalf("%s side %d: %d %s stages emitted, template has %d", vr.name, role, len(got), kind, len(want))
					}
					for i := range want {
						w := want[i]
						if !lowTTL {
							w = 0
						}
						if got[i] != w {
							t.Errorf("low TTL %v: %s side %d %s stage %d: ttl %d, template %d", lowTTL, vr.name, role, kind, i, got[i], want[i])
						}
						if got[i] != 0 {
							withTTL++
						}
					}
				}
			}
		}
		if lowTTL && withTTL == 0 {
			t.Fatal("setup: no template stage carries a ttl")
		}
	}
}

// The same through Round: seq_x_seq_r2's receiver predicts at ttl 4,
// and the rescue round's silent receiver keeps its template's ttl.
func TestSprayTTLOnWire(t *testing.T) {
	var p DefaultPlanner
	f := protocol.FamilyUDP4
	a, b := seqTraits(f), seqTraits(f)
	b.Observed = observedFor(f, 5)
	b.PortAnchor = b.Observed.Port()
	cl := p.Classify(classifyInput(a, b))
	if cl.PairClass != PairSeqSeq {
		t.Fatalf("pair class %q", cl.PairClass)
	}
	decs := chain(p, cl, a, b, 2, false, nil)
	if len(decs) != 2 || decs[1].Variant != vSeqSeq2 {
		t.Fatalf("round 2 is not seq_x_seq_r2: %+v", decs)
	}
	vr, _ := variantOf(vSeqSeq2)
	for role := range 2 {
		tmpl := roleTemplate(vr, cl.SideA, role)
		side := decs[1].Sides[role][0]
		if len(side.Stages) != 1 || side.Stages[0].Kind != protocol.StagePredict || side.Stages[0].TTL != tmpl.stages[0].ttl {
			t.Fatalf("side %d stages %+v, template ttl %d", role, side.Stages, tmpl.stages[0].ttl)
		}
	}

	// The rescue round: the silent side is the template's low-TTL receiver.
	in := roundInput(cl, a, b, 2, []api.RoundOutcome{{Round: 1, Variant: cl.Ladder[0], Class: api.RoundOneWay, Budget: protocol.BudgetBalanced}})
	in.Evidence.SeenFrom[0] = []netip.AddrPort{b.Observed}
	dec := p.Round(in)
	rv, _ := variantOf(vRescue)
	if !dec.Rescue || dec.Sides[0][0].Stages[0].TTL != rv.a.stages[0].ttl || dec.Sides[1][0].Stages[0].TTL != rv.b.stages[0].ttl || rv.b.stages[0].ttl == 0 {
		t.Fatalf("rescue ttl: %+v", dec.Sides)
	}
}

// TestOpenedFirstRound: when both sides may send low TTL, easy's and
// pres's first round opens by role — the receiver's Direct packets, and a
// Medium peer's predict neighbourhood, leave at the opener hop with no
// send delay, its normal-TTL baseline only after the
// sender fired, and the sender follows openDelayMs later at the normal
// TTL — so no normal-TTL packet reaches a NAT before its own client sent
// through it. Without low TTL on either side, or with the policy off, the
// round stays simultaneous, as it does behind one public IP, where the
// peer's NAT is the side's own.
func TestOpenedFirstRound(t *testing.T) {
	f := protocol.FamilyUDP4
	off := false
	medium := func(tr protocol.Traits) protocol.Traits {
		tr.MappingConf = protocol.ConfMedium
		return tr
	}
	pairs := []struct {
		name    string
		a, b    protocol.Traits
		variant string
	}{
		{"pdf×pdf", pdfTraits(f), withObserved(pdfTraits(f), observedFor(f, 12)), "easy_r1_direct"},
		{"pres×pres", presTraits(f), withObserved(presTraits(f), observedFor(f, 8)), "pres_r1"},
		{"pdf×pdf medium", medium(pdfTraits(f)), medium(withObserved(pdfTraits(f), observedFor(f, 12))), "easy_r1_direct"},
	}
	var p DefaultPlanner
	predicts := 0
	defer func() {
		if predicts == 0 {
			t.Error("no Medium-confidence predict stage was planned")
		}
	}()
	for _, c := range pairs {
		for _, tc := range []struct {
			name   string
			lowTTL [2]bool
			policy bool
			samePI bool
			opened bool
		}{
			{"both", [2]bool{true, true}, true, false, true},
			{"initiator only", [2]bool{true, false}, true, false, false},
			{"responder only", [2]bool{false, true}, true, false, false},
			{"policy off", [2]bool{true, true}, false, false, false},
			{"one public IP", [2]bool{true, true}, true, true, false},
		} {
			name := c.name + "/" + tc.name
			ci := api.ClassifyInput{Initiator: view(c.a), Responder: view(c.b), Policy: protocol.Policy{Budget: protocol.DefaultBudget()},
				Timeouts: protocol.DefaultTimeouts()}
			if !tc.policy {
				ci.Policy.LowTTL = &off
			}
			if tc.samePI {
				ci.Pair.SamePublicIP = map[protocol.Family]bool{f: true}
			}
			cl := p.Classify(ci)
			in := api.RoundInput{Round: 1, Class: cl, RTT: [2]time.Duration{40 * time.Millisecond, 40 * time.Millisecond},
				Remaining: 58 * time.Second, D: 150 * time.Millisecond, BudgetLeft: [2]int{-1, -1},
				Views: [2]protocol.PeerView{ci.Initiator, ci.Responder}, Policy: ci.Policy, MaxRounds: 6, HandshakeMs: 60000}
			in.LowTTL[0][f.Index()], in.LowTTL[1][f.Index()] = tc.lowTTL[0], tc.lowTTL[1]
			dec := p.Round(classified(in, ci))
			if dec.Stop != "" || dec.VariantName != c.variant {
				t.Fatalf("%s: round 1 is %q (stop %q), want %s", name, dec.VariantName, dec.Stop, c.variant)
			}
			var senders, openers int
			for role := range 2 {
				fs, peer := dec.Sides[role][0], dec.Sides[1-role][0]
				for _, st := range fs.Stages {
					if st.Kind != protocol.StageDirect && st.Kind != protocol.StagePredict && st.Kind != protocol.StageRandom {
						continue
					}
					if st.Kind == protocol.StagePredict {
						predicts++
					}
					switch {
					case !tc.opened && st.Kind == protocol.StageDirect && (st.TTL != 0 || fs.SendDelayMs != 0 || st.AtMs != 0):
						t.Errorf("%s role %d: simultaneous round has %s", name, role, describe(fs))
					case tc.opened && st.TTL == 0 && max(st.AtMs, fs.SendDelayMs) < max(peer.SendDelayMs, fs.SendDelayMs):
						t.Errorf("%s role %d: normal-TTL Direct at %d ms before the peer fires at %d ms: %s",
							name, role, st.AtMs, peer.SendDelayMs, describe(fs))
					}
				}
				switch fs.Role {
				case protocol.SideSender:
					senders++
					if fs.SendDelayMs != openDelayMs {
						t.Errorf("%s: sender delay %d, want %d", name, fs.SendDelayMs, openDelayMs)
					}
				case protocol.SideReceiver:
					openers++
					if fs.SendDelayMs != 0 || fs.Stages[0].TTL == 0 && fs.Stages[0].AtMs < openDelayMs {
						t.Errorf("%s: the opener does not open with low TTL first: %s", name, describe(fs))
					}
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.opened]; senders != want || openers != want {
				t.Errorf("%s: %d senders, %d openers, want %d each", name, senders, openers, want)
			}
		}
	}
}
