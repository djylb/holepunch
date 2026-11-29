package coord

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord/internal/simclient"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

// Addresses of the scripted clients (documentation ranges, global scope).
var (
	pubI   = netip.MustParseAddrPort("203.0.113.10:40000")
	pubR   = netip.MustParseAddrPort("198.51.100.20:50000")
	localI = netip.MustParseAddrPort("192.168.1.10:40000")
	localR = netip.MustParseAddrPort("10.0.0.20:50000")
)

var mustAP = netip.MustParseAddrPort

// rig is a coordinator under test with a fake clock and a channel of
// results.
type rig struct {
	t       *testing.T
	clk     *timeshim.Fake
	c       *coordinator
	results chan sessionResult

	evMu   sync.Mutex
	events []event
}

type rigOpt func(*engineConfig)

func newRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	r := &rig{t: t, clk: timeshim.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), results: make(chan sessionResult, 64)}
	// Protocol tests advance whole phase deadlines in one step. Give healthy
	// in-memory writers time to drain across that jump. Stall tests set the
	// actual write budget they intend to exercise.
	cfg := engineConfig{
		Limits:     Limits{WriteTimeout: time.Hour},
		NoObserver: true,
		Clock:      r.clk,
		OnResult:   func(res sessionResult) { r.results <- res },
		Observer: func(ev event) {
			r.evMu.Lock()
			r.events = append(r.events, ev)
			r.evMu.Unlock()
		},
	}
	for _, o := range opts {
		o(&cfg)
	}
	c, err := newEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	t.Cleanup(func() { _ = c.Close() })
	return r
}

func (r *rig) session(opts sessionOptions) *session {
	r.t.Helper()
	s, err := r.c.createSession(opts)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// attach attaches a scripted client for role over a pipe.
func (r *rig) attach(s *session, role protocol.Role, o ...simclient.Options) *simclient.Client {
	r.t.Helper()
	srv, cli := net.Pipe()
	if err := s.bindSignal(role, holepunch.StreamSignal(srv)); err != nil {
		r.t.Fatal(err)
	}
	opt := simclient.Options{Clock: r.clk}
	if len(o) > 0 {
		opt = o[0]
		if opt.Clock == nil {
			opt.Clock = r.clk
		}
	}
	c, err := simclient.New(holepunch.StreamSignal(cli), role, opt)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), waitLimit(t))
	t.Cleanup(cancel)
	return c
}

// wait returns the session's Result once Done closes.
func (r *rig) wait(s *session) sessionResult {
	r.t.Helper()
	select {
	case <-s.Done():
	case <-time.After(waitLimit(r.t)):
		r.t.Fatalf("session %s not done: %+v", s.ID(), s.Snapshot())
	}
	res, ok := s.Result()
	if !ok {
		r.t.Fatal("no result after Done")
	}
	return res
}

func expect[T any](t *testing.T, c *simclient.Client) *T {
	t.Helper()
	m, err := simclient.Expect[T](ctx(t), c)
	if err != nil {
		t.Fatalf("%s: %v", c.Role, err)
	}
	return m
}

func send(t *testing.T, c *simclient.Client, m protocol.Message) {
	t.Helper()
	if err := c.Send(ctx(t), m); err != nil {
		t.Fatalf("%s send %T: %v", c.Role, m, err)
	}
}

// expectAbort reads until a punch_abort arrives (other frames are skipped).
func expectAbort(t *testing.T, c *simclient.Client) *protocol.Abort {
	t.Helper()
	for {
		m, _, err := c.Next(ctx(t))
		if err != nil {
			t.Fatalf("%s: no abort: %v", c.Role, err)
		}
		if a, ok := m.(*protocol.Abort); ok {
			return a
		}
	}
}

// expectEOF reads until the link closes, failing on a punch_abort.
func expectEOF(t *testing.T, c *simclient.Client) {
	t.Helper()
	for {
		m, _, err := c.Next(ctx(t))
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: link not closed", c.Role)
			}
			return
		}
		if a, ok := m.(*protocol.Abort); ok {
			t.Fatalf("%s: unexpected abort %+v", c.Role, a)
		}
	}
}

// pair is a session with both clients attached and their starts read.
type pair struct {
	inject net.Conn // initiator wire for malformed-frame tests, with automatic pong disabled
	r      *rig
	s      *session
	cl     [2]*simclient.Client
	starts [2]*protocol.PunchStart
}

func (r *rig) pair(opts sessionOptions) *pair {
	r.t.Helper()
	p := &pair{r: r, s: r.session(opts)}
	for i := range 2 {
		p.cl[i] = r.attach(p.s, roleOf(i))
		p.starts[i] = expect[protocol.PunchStart](r.t, p.cl[i])
	}
	return p
}

// waitTimer waits for the requested state and its timer update together.
// The state is visible under mu before flushTimer applies the reset.
func (p *pair) waitTimer(what string, ready func(*sessionState) bool) {
	p.r.t.Helper()
	testkit.WaitFor(p.r.t, what, func() bool {
		p.s.mu.Lock()
		defer p.s.mu.Unlock()
		return !p.s.timerDirty && !p.s.timerApplying && (ready == nil || ready(&p.s.st))
	})
}

// fam is the default scripted family of side i: open NAT, one observer.
func fam(i int, traits func(netip.AddrPort) protocol.Traits) simclient.Family {
	pub, local := pubI, localI
	if i == 1 {
		pub, local = pubR, localR
	}
	return simclient.Family{Family: protocol.FamilyUDP4, Local: local, Observed: []netip.AddrPort{pub},
		Traits: traits(pub), LocalAddrs: []netip.Addr{local.Addr()}}
}

// report sends side i's probe_report.
func (p *pair) report(i int, fams ...simclient.Family) {
	p.r.t.Helper()
	if len(fams) == 0 {
		fams = []simclient.Family{fam(i, simclient.OpenTraits)}
	}
	send(p.r.t, p.cl[i], simclient.Report(*p.starts[i], 5, "quic", fams...))
}

// summaries reports both sides (default families) and reads both summaries.
func (p *pair) summaries() [2]*protocol.ProbeSummary {
	p.r.t.Helper()
	p.report(0)
	p.report(1)
	return p.readSummaries()
}

func (p *pair) readSummaries() [2]*protocol.ProbeSummary {
	p.r.t.Helper()
	var out [2]*protocol.ProbeSummary
	for i := range 2 {
		out[i] = expect[protocol.ProbeSummary](p.r.t, p.cl[i])
	}
	return out
}

// punching runs the session to round 1 and returns both go frames.
func (p *pair) punching() [2]*protocol.PunchGo {
	p.r.t.Helper()
	return p.readyRoundOne(p.summaries(), 3)
}

func (p *pair) readyRoundOne(sums [2]*protocol.ProbeSummary, elapsedMs uint32) [2]*protocol.PunchGo {
	p.r.t.Helper()
	for i := range 2 {
		send(p.r.t, p.cl[i], simclient.Ready(sums[i], roleOf(i), elapsedMs))
	}
	var out [2]*protocol.PunchGo
	for i := range 2 {
		out[i] = expect[protocol.PunchGo](p.r.t, p.cl[i])
	}
	return out
}

func scriptedPath(i int, round uint8) *protocol.PathInfo {
	if i == 0 {
		return simclient.Path(protocol.FamilyUDP4, localI, pubR, round)
	}
	return simclient.Path(protocol.FamilyUDP4, localR, pubI, round)
}

// confirm sends side i's round_result{confirmed}.
func (p *pair) confirm(i int, round uint8) {
	p.r.t.Helper()
	send(p.r.t, p.cl[i], simclient.Confirmed(p.s.ID(), roleOf(i), round, scriptedPath(i, round)))
}

// succeed sends side i's punch_result{ok}.
func (p *pair) succeed(i int, round uint8) {
	p.r.t.Helper()
	send(p.r.t, p.cl[i], simclient.Success(p.s.ID(), roleOf(i), scriptedPath(i, round)))
}

// windowEnd sends side i's round_result{window_end} with the outcome.
func (p *pair) windowEnd(i int, round uint8, o simclient.Outcome) {
	p.r.t.Helper()
	if o.Family == "" {
		o.Family = protocol.FamilyUDP4
	}
	send(p.r.t, p.cl[i], simclient.RoundEnd(p.s.ID(), roleOf(i), round, protocol.RoundWindowEnd, o))
}

// state waits until the session reaches st.
func (p *pair) state(st sessionStage) {
	p.r.t.Helper()
	testkit.WaitFor(p.r.t, string(st), func() bool { return p.s.Snapshot().State == st })
}

// eventsOf returns the events of kind k delivered so far.
func (r *rig) eventsOf(k eventKind) []event {
	r.evMu.Lock()
	defer r.evMu.Unlock()
	var out []event
	for _, ev := range r.events {
		if ev.Kind == k {
			out = append(out, ev)
		}
	}
	return out
}

// waitEvents waits until n events of kind k were delivered and returns them.
func (r *rig) waitEvents(k eventKind, n int) []event {
	r.t.Helper()
	testkit.WaitFor(r.t, k.String()+" events", func() bool { return len(r.eventsOf(k)) >= n })
	return r.eventsOf(k)
}

// waitCounters waits until the session's counters satisfy cond.
func (p *pair) waitCounters(cond func(sessionCounters) bool) {
	p.r.t.Helper()
	testkit.WaitFor(p.r.t, "counters", func() bool {
		p.s.mu.Lock()
		defer p.s.mu.Unlock()
		return cond(p.s.st.ctr)
	})
}

// netPipe returns both ends of a pipe, closed at the end of the test.
func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return a, b
}

// expectEOFOrAbort reads until the link closes.
func expectEOFOrAbort(t *testing.T, c *simclient.Client) {
	t.Helper()
	for {
		if _, _, err := c.Next(ctx(t)); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("%s: link not closed", c.Role)
			}
			return
		}
	}
}

// expectOneResult returns the one OnResult call of a session and checks
// that no second one follows.
func expectOneResult(t *testing.T, r *rig) sessionResult {
	t.Helper()
	var res sessionResult
	select {
	case res = <-r.results:
	case <-time.After(testkit.WaitBound(t)):
		t.Fatal("no OnResult")
	}
	select {
	case again := <-r.results:
		t.Fatalf("second OnResult: %+v", again)
	case <-time.After(20 * time.Millisecond):
	}
	return res
}

// invalidArgument reports whether err is a *protocol.ValidationError with
// reason invalid_argument.
func invalidArgument(err error) bool {
	return reasonOf(err) == protocol.ReasonInvalidArgument
}

// reasonOf is the reason of the *holepunch.Error in err's chain, or "".
func reasonOf(err error) protocol.Reason {
	if re, ok := errors.AsType[*holepunch.Error](err); ok {
		return re.Reason
	}
	return ""
}

// waitLimit bounds a wait for something that happens within a session's
// own deadlines: 30 s at most, so that a stuck case fails quickly instead
// of using the test binary's whole deadline, and less when that deadline
// is closer.
func waitLimit(tb testing.TB) time.Duration {
	tb.Helper()
	return min(testkit.WaitBound(tb), 30*time.Second)
}

func (s *session) bindSignal(role protocol.Role, signal holepunch.Signal) error {
	r, _ := roleIndex(role)
	_, err := s.attachSignal(r, signal, nil)
	return err
}
