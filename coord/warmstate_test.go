package coord

import (
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/coord/internal/simclient"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/plan"
	"github.com/djylb/holepunch/protocol"
)

// early is rep as a warm client sends it before probing ends: the rows,
// no traits and no port mapping.
func early(rep protocol.ProbeReport) *protocol.ProbeReport {
	e := rep
	e.Early = true
	e.Families = nil
	for _, fr := range rep.Families {
		fr.Traits, fr.PortMap = protocol.Traits{Family: fr.Family}, nil
		e.Families = append(e.Families, fr)
	}
	return &e
}

// TestWarmStates: the side the traits memory knows is planned on its early
// report, the other one waits for its final report (cold), and planning
// starts when that comes; the warm side's final report, arriving after the
// summary, still brings its port mapping. A client not offered a warm start
// that sends an early report violates the protocol.
func TestWarmStates(t *testing.T) {
	n, reg, srv := probeNetwork(t)
	hosts := [2]*nattest.Host{n.PublicHost(), n.PublicHost()}
	mem := natprobe.NewTraitsMemory(natprobe.TraitsMemoryConfig{})
	mem.Observe(natprobe.TraitsKey{ClientKey: "vis", Family: protocol.FamilyUDP4, PublicIP: hosts[0].Addrs()[0], LocalIP: hosts[0].Addrs()[0]},
		protocol.Traits{Family: protocol.FamilyUDP4, Mapping: protocol.MapEIM, MappingConf: protocol.ConfHigh, CrossIP: true,
			PortAlloc: protocol.AllocPreserving, PortAllocConf: protocol.ConfHigh}, true)
	r := newRig(t, withRegistry(reg), func(c *engineConfig) {
		c.TraitsMemory = mem
		c.DefaultProbe = protocol.ProbeSpec{Observers: srv.Observers(protocol.FamilyUDP4)}
	})
	p := r.pair(sessionOptions{ClientKeys: [2]string{"vis", "prov"}})
	var reps [2]protocol.ProbeReport
	for i := range 2 {
		if !p.starts[i].Probe.Warm {
			t.Fatalf("side %d not offered a warm start", i)
		}
		reps[i] = newUDPClient(t, hosts[i], p.starts[i]).probeReport(p.starts[i])
		send(t, p.cl[i], early(reps[i]))
	}
	testkit.WaitFor(t, "the responder found cold", func() bool {
		p.s.mu.Lock()
		defer p.s.mu.Unlock()
		return p.s.st.plan.warm[1] == warmCold && !p.s.st.plan.planning
	})
	p.s.mu.Lock()
	planned := p.s.st.plan.planned
	p.s.mu.Unlock()
	if planned {
		t.Fatal("planned before the cold side's final report")
	}
	send(t, p.cl[1], &reps[1])
	for i := range 2 {
		expect[protocol.ProbeSummary](t, p.cl[i])
	}
	final := reps[0]
	final.Families[0].PortMap = &protocol.PortMapReport{Method: protocol.PortMapUPnP,
		External: netip.AddrPortFrom(hosts[0].Addrs()[0], 41000), Internal: final.Families[0].Sockets[0].Local, LeaseSeconds: 60}
	send(t, p.cl[0], &final)
	testkit.WaitFor(t, "the late mapping queued", func() bool {
		p.s.mu.Lock()
		defer p.s.mu.Unlock()
		return len(p.s.st.rounds.portmap[1]) == 1
	})
	// A port mapping alone leaves the round running until both results.
	for i := range p.cl {
		expect[protocol.PunchGo](t, p.cl[i])
	}
	if gos := p.endRound(1, [2]simclient.Outcome{fired(2), fired(2)}); gos[0] == nil || gos[0].Round != 2 {
		t.Fatal("expected a normal second round")
	}
	p.s.Abort(protocol.ReasonCanceled, "")
	res := r.wait(p.s)
	if res.Warm != [2]warmStart{warmHit, warmCold} {
		t.Fatalf("warm %v", res.Warm)
	}
	if res.Rounds[0].Class != plan.RoundNoContact {
		t.Fatalf("a port mapping alone interrupted round 1: %+v", res.Rounds[0])
	}

	cold := newRig(t)
	q := cold.pair(sessionOptions{})
	rep := simclient.Report(*q.starts[0], 5, "quic", fam(0, simclient.OpenTraits))
	rep.Early = true
	send(t, q.cl[0], rep)
	if res := cold.wait(q.s); res.Reason != protocol.ReasonProtocolViolation || res.Warm != [2]warmStart{warmOff, warmOff} {
		t.Fatalf("an early report not asked for: %+v", res)
	}
}

// The second family is measured only after both clients have received go 1.
// A final report alone cannot register a new target: both cookies must match.
func TestWarmFamilyAfterGo(t *testing.T) {
	t.Run("verified", func(t *testing.T) { familyAfterGo(t, true, true, true, false) })
	t.Run("confirm retry", func(t *testing.T) { familyAfterGo(t, true, true, true, true) })
	t.Run("missing cookie", func(t *testing.T) { familyAfterGo(t, true, false, true, false) })
}

func TestLegacyPeerKeepsSummaryFamilies(t *testing.T) { familyAfterGo(t, true, true, false, false) }

func TestMeasuredFamilyAfterGo(t *testing.T) { familyAfterGo(t, false, true, true, false) }

func familyAfterGo(t *testing.T, warm, verified, supportsAddition, retry bool) {
	t.Helper()
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	server := n.PublicHost()
	reg := natprobe.NewRegistry(natprobe.RegistryConfig{})
	srv, err := natprobe.NewServer(natprobe.ServerConfig{Registry: reg, PortCount: 2, Listen: server.Listen,
		Groups: []natprobe.ObserverGroup{{Bind: server.Addrs()[0]}, {Bind: server.Addrs()[1]}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	mem := natprobe.NewTraitsMemory(natprobe.TraitsMemoryConfig{})
	hosts := [2]*nattest.Host{n.PublicHost(), n.PublicHost()}
	keys := [2]string{"initiator", "responder"}
	u4, u6 := protocol.FamilyUDP4, protocol.FamilyUDP6
	for i, h := range hosts {
		ip := h.Addrs()[0]
		mem.Observe(natprobe.TraitsKey{ClientKey: keys[i], Family: u4, PublicIP: ip, LocalIP: ip},
			protocol.Traits{Family: u4, Mapping: protocol.MapEIM, MappingConf: protocol.ConfHigh, CrossIP: true,
				PortAlloc: protocol.AllocPreserving, PortAllocConf: protocol.ConfHigh}, true)
	}
	r := newRig(t, withRegistry(reg), func(c *engineConfig) {
		c.noWarm = !warm
		c.TraitsMemory = mem
		c.DefaultProbe = protocol.ProbeSpec{Observers: append(srv.Observers(u4), srv.Observers(u6)...)}
	})
	p := r.pair(sessionOptions{ClientKeys: keys})
	var clients [2]*udpClient
	var reps [2]protocol.ProbeReport
	for i := range clients {
		clients[i] = newUDPClient(t, hosts[i], p.starts[i])
		reps[i] = clients[i].familyReport(p.starts[i], u4)
		if i == 1 && !supportsAddition {
			reps[i].Control.Features = nil
		}
		rep := early(reps[i])
		if warm && verified {
			// Both peers have a v6 cookie, but are still measuring v6.
			partial := early(clients[i].familyReport(p.starts[i], u6))
			rep.Families = append(rep.Families, partial.Families...)
			rep.Caps.Families = append(rep.Caps.Families, partial.Caps.Families...)
		}
		if !warm {
			if !p.starts[i].Probe.Incremental || p.starts[i].Probe.Warm {
				t.Fatal("cold dual-stack probe did not negotiate incremental reports")
			}
			rep.Families[0].Traits = reps[i].Families[0].Traits
		}
		send(t, p.cl[i], rep)
	}
	for i := range clients {
		sum := expect[protocol.ProbeSummary](t, p.cl[i])
		if len(sum.Pair.SharedFamilies) != 1 || sum.Pair.SharedFamilies[0] != u4 {
			t.Fatal(sum.Pair)
		}
		send(t, p.cl[i], simclient.Ready(sum, roleOf(i), 3))
		expect[protocol.PunchGo](t, p.cl[i])
	}
	if warm && verified {
		p.s.activateLateFamily()
		p.s.mu.Lock()
		added := p.s.st.plan.lateFamily[0].Family.Valid()
		p.s.mu.Unlock()
		if added {
			t.Fatal("promoted a family still in use by the probers")
		}
	}
	if retry {
		hit := protocol.FamilyOutcome{Family: u4, Hit: true, Sent: 1, Recv: 1}
		for _, g := range p.endRound(1, [2]simclient.Outcome{hit, hit}) {
			if g == nil || g.Round != 2 || g.AddFamily != nil {
				t.Fatalf("expected confirmation retry, got %+v", g)
			}
		}
	}
	const elapsed = 100 * time.Millisecond
	r.clk.Advance(elapsed)
	for i := range clients {
		v6 := clients[i].familyReport(p.starts[i], u6)
		if !verified && i == 1 {
			for _, socket := range v6.Families[0].Sockets {
				for j := range socket.Rows {
					socket.Rows[j].Cookie = 0
				}
			}
		}
		reps[i].Families = append(reps[i].Families, v6.Families...)
		reps[i].Caps.Families = append(reps[i].Caps.Families, v6.Caps.Families...)
		send(t, p.cl[i], &reps[i])
	}
	testkit.WaitFor(t, "both late reports merged by cookie", func() bool {
		p.s.mu.Lock()
		defer p.s.mu.Unlock()
		for i := range 2 {
			if _, ok := familyView(p.s.st.plan.rawViews[i], u6); !ok || !p.s.st.plan.finalRaw[i] {
				return false
			}
		}
		return true
	})
	var gos [2]*protocol.PunchGo
	wantRound := uint8(2)
	switch {
	case retry:
		p.s.activateLateFamily()
		p.s.mu.Lock()
		added := p.s.st.plan.lateFamily[0].Family.Valid()
		p.s.mu.Unlock()
		if added {
			t.Fatal("late family interrupted confirmation retry")
		}
		gos = p.endRound(2, [2]simclient.Outcome{fired(2), fired(2)})
		wantRound = 3
	case verified && supportsAddition:
		// Neither side reports a result, and the fake clock stays inside
		// round 1. The last verified report alone must trigger go 2.
		for i := range gos {
			gos[i] = expect[protocol.PunchGo](t, p.cl[i])
		}
		p.s.mu.Lock()
		rec := p.s.st.rounds.records[0]
		from, keyed := p.s.st.plan.familyFrom[u6.Index()], p.s.st.plan.hasKey
		p.s.mu.Unlock()
		if rec.Duration != elapsed || rec.Class != plan.RoundPreempted || from != 1 || keyed {
			t.Fatalf("preempted round %+v, family from %d, keyed %v", rec, from, keyed)
		}
	default:
		gos = p.endRound(1, [2]simclient.Outcome{fired(2), fired(2)})
	}
	for i, g := range gos {
		if g == nil || g.Round != wantRound || g.Plan == nil {
			t.Fatalf("no round %d", wantRound)
		}
		if g.Retry == nil || g.Retry.PairClass == "" || !g.Retry.Advice.Valid() {
			t.Fatalf("later round lost its current retry classification: %+v", g)
		}
		want := reps[1-i].Families[1].Sockets[0].Local
		found := false
		for _, side := range g.Plan.Sides {
			if side.Family != u6 {
				continue
			}
			for _, st := range side.Stages {
				for _, a := range st.Targets {
					if a == want {
						found = true
					}
				}
			}
		}
		if wantAddition := verified && supportsAddition; found != wantAddition || (g.AddFamily != nil) != wantAddition {
			t.Fatalf("round %d, target %v, verified=%v, supportsAddition=%v, add=%+v: %+v", g.Round, want, verified, supportsAddition, g.AddFamily, g.Plan)
		}
	}
	p.s.Abort(protocol.ReasonCanceled, "")
	r.wait(p.s)
}

func TestEarlyReportsProgress(t *testing.T) {
	v4 := protocol.FamilyReport{Family: protocol.FamilyUDP4}
	v6 := protocol.FamilyReport{Family: protocol.FamilyUDP6}
	v4Done := v4
	v4Done.Traits.Samples = 1
	report := func(f ...protocol.FamilyReport) *protocol.ProbeReport {
		return &protocol.ProbeReport{Families: f, Early: true}
	}
	a, measured, both := report(v4), report(v4Done), report(v4Done, v6)
	if !extendsReport(a, measured) || !extendsReport(measured, both) ||
		extendsReport(a, a) || extendsReport(measured, report(v4, v6)) || extendsReport(both, report(v6)) {
		t.Fatal("early reports must strictly extend family and measurement evidence")
	}
}
