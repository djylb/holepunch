package coord

import (
	"testing"
	"time"

	"github.com/djylb/holepunch/coord/internal/simclient"
	engine "github.com/djylb/holepunch/internal/plan"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// Both peers heard packets but hit the round cap before confirmation.
func TestRoundCapKeepsBidirectionalContact(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	reg, spec := startNatprobe(t, n)
	r := newRig(t, withRegistry(reg), func(c *engineConfig) { c.DefaultProbe = spec })
	to := protocol.DefaultTimeouts()
	to.MaxRounds = 2
	p := r.pair(sessionOptions{Timeouts: &to})
	hosts := [2]*nattest.Host{n.NAT(nattest.SymmetricSeq(1)).Host(), n.NAT(nattest.SymmetricRandom()).Host()}
	for i := range 2 {
		rep := newUDPClient(t, hosts[i], p.starts[i]).probeReport(p.starts[i])
		send(t, p.cl[i], &rep)
	}
	for i := range 2 {
		sum := expect[protocol.ProbeSummary](t, p.cl[i])
		if sum.Plan.PairClass != engine.PairSeqRnd || sum.Plan.Advice != protocol.AdviceRelayOnly {
			t.Fatalf("initial classification = %+v", sum.Plan)
		}
		send(t, p.cl[i], simclient.Ready(sum, roleOf(i), 1))
	}
	for i := range 2 {
		expect[protocol.PunchGo](t, p.cl[i])
	}
	if gos := p.endRound(1, [2]simclient.Outcome{fired(5), fired(19)}); gos[0] == nil || gos[1] == nil {
		t.Fatal("no second round")
	}
	for i := range 2 {
		out := fired(1)
		out.Hit = true
		p.windowEnd(i, 2, out)
	}
	for i := range 2 {
		abort := expectAbort(t, p.cl[i])
		if abort.Reason != protocol.ReasonCandidateTimeout || abort.Advice == protocol.AdviceRelayOnly || abort.RetryAfterMs != 1000 {
			t.Errorf("%s: abort = %+v, want candidate_timeout with bounded retry", roleOf(i), abort)
		}
	}
	res := r.wait(p.s)
	if res.Reason != protocol.ReasonCandidateTimeout || !res.Retry.Retryable || res.Retry.Advice == protocol.AdviceRelayOnly || res.Retry.After != time.Second {
		t.Fatalf("result = %s, retry = %+v, want candidate_timeout with bounded retry", res.Reason, res.Retry)
	}
}
