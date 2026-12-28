package holepunch

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
	"github.com/djylb/timeshim"
)

// sendClass is the budget class of a packet.
type sendClass uint8

const (
	// classInitiate: punch packets the session starts; bounded by
	// MaxPackets, the pps and new-target buckets, distinct targets and ports.
	classInitiate sendClass = iota
	// classReply: success replies; at most one per received seq (the replay
	// window guarantees it) and one per (socket, remote) per 20 ms; they use
	// pps tokens without waiting and do not count against MaxPackets.
	classReply
	// classHandshake: nominate, accept, ready, handover_ack; never blocked by
	// MaxPackets, bounded by their own reserve.
	classHandshake
	// classProbe: probes, keepalives, sandwich probes, hairpin; counted apart
	// and bounded by the prober (≤ 31 per family) and natprobe.
	classProbe
)

// Sender limits.
const (
	handshakeReserve = 256
	replyMinGap      = 20 * time.Millisecond
	newTargetBurst   = 16
	portWindow       = 10 * time.Second
	blockedAfter     = time.Second // every write failing this long while punching is udp_blocked
	nonWaitDebt      = 2           // tokens replies and handshakes may borrow from the pps bucket
	replySweepMin    = 64          // reply times kept before the first sweep of the stale ones
)

var (
	errBudget      = errors.New("holepunch: packet budget exhausted")
	errRejected    = errors.New("holepunch: target rejected")
	errStopped     = errors.New("holepunch: initiation stopped")
	errSuppressed  = errors.New("holepunch: reply suppressed")
	errUnreachable = errors.New("holepunch: destination unreachable")
	errNoBudgetYet = errors.New("holepunch: no punching budget before the summary")
)

// Fault-injection point of the send gate's probe class. A probe the prober
// sealed passes it in the prober (internal/probe); a probe the runtime
// sends itself (keepalive, sandwich, refresh, re-observation) here.
const fiProbeSend = "probe.send"

// bucket is a token bucket on the session clock. A zero rate is unlimited.
// Reservations may drive it below zero: the deficit is the wait.
type bucket struct {
	rate, burst float64
	tokens      float64
	at          time.Time
}

func newBucket(rate, burst float64) bucket { return bucket{rate: rate, burst: burst, tokens: burst} }

func (b *bucket) refill(now time.Time) {
	if b.at.IsZero() {
		b.at = now
		return
	}
	if dt := now.Sub(b.at); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt.Seconds()*b.rate)
		b.at = now
	}
}

// reserve takes a token and returns how long until it is actually available.
func (b *bucket) reserve(now time.Time) time.Duration {
	if b.rate <= 0 {
		return 0
	}
	b.refill(now)
	b.tokens--
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / b.rate * float64(time.Second))
}

// take takes a token without waiting, borrowing at most debt tokens.
func (b *bucket) take(now time.Time, debt float64) bool {
	if b.rate <= 0 {
		return true
	}
	b.refill(now)
	if b.tokens-1 < -debt {
		return false
	}
	b.tokens--
	return true
}

// sendQuota says which per-round quota an initiated packet draws on.
type sendQuota uint8

const (
	// quotaPlan: a packet of the round's planned stages. It draws on the
	// family's grant (FamilySide.MaxPackets and MaxDistinctPorts); refused
	// for packets, it means the plan was cut short: budget_hit.
	quotaPlan sendQuota = iota
	// quotaFollowUp: a follow-up punch after a peer_seen. It draws on the
	// grant like a planned packet, but its refusal cuts no plan short.
	quotaFollowUp
	// quotaTargets: a packet of a peer_targets assist. It never draws on the
	// grant: it has its own per-round room under the class ceiling
	// (roundCeiling), so pushed targets cannot cut the plan short.
	quotaTargets
)

// roundMeter is the per-family, per-round part of the gate: the round's
// packet grant, its rate buckets and the ports it sent to each peer IP.
// Guarded by sender.mu, except direct, which is read-only.
type roundMeter struct {
	newDestinations     int
	fam                 protocol.Family
	maxPackets          int // the grant of planned packets and follow-ups; 0 = none
	maxPorts            int // distinct ports per peer IP of grant-drawing packets; 0 = no limit
	granted             int // packets drawn on the grant
	reserved, attempted int
	firstWrite          time.Time
	sent                int // initiated packets of every quota (round_result.sent)
	round               uint8
	budgetHit           bool
	pps                 bucket
	newT                bucket
	ports               map[netip.Addr]*ipRound
	ceil                *roundCeiling

	direct map[netip.AddrPort]bool // the side's Direct targets: known ports to the run guard
}

// roundCeiling is the round's class ceiling as it binds peer_targets,
// shared by the round's families: the class's packets minus the
// families' grants, and the class's distinct ports per peer IP, counting
// the planned ports too. Guarded by sender.mu.
type roundCeiling struct {
	packets int // peer_targets packets still allowed this round
	ports   int // the class's distinct ports per peer IP; 0 = no limit
}

// newRoundCeiling is the room a round with class limits lim and the given
// per-family grants leaves to peer_targets.
func newRoundCeiling(lim protocol.ClassLimits, sides []protocol.FamilySide) *roundCeiling {
	granted := 0
	for _, s := range sides {
		granted += int(s.MaxPackets)
	}
	return &roundCeiling{packets: max(int(lim.MaxPackets)-granted, 0), ports: int(lim.MaxDistinctPorts)}
}

// A port can draw on the plan's grant and can have a completed write.
// A peer_targets reservation alone sets neither flag.
type portState struct{ planned, committed bool }
type ipRound struct {
	used      map[uint16]portState
	plan      int
	committed int
}

func newRoundMeter(fam protocol.Family, round uint8, side protocol.FamilySide, ceil *roundCeiling) *roundMeter {
	maxPorts := int(side.MaxDistinctPorts)
	if ceil.ports > 0 && (maxPorts == 0 || ceil.ports < maxPorts) {
		maxPorts = ceil.ports
	}
	direct := map[netip.AddrPort]bool{}
	for _, st := range side.Stages {
		if st.Kind == protocol.StageDirect {
			for _, t := range st.Targets {
				direct[netaddr.Canon(t)] = true
			}
		}
	}
	return &roundMeter{
		fam: fam, round: round, direct: direct, maxPackets: int(side.MaxPackets), maxPorts: maxPorts, ceil: ceil,
		pps:   newBucket(float64(side.MaxPPS), ppsBurst(int(side.MaxPPS))),
		newT:  newBucket(float64(side.MaxNewPerSec), newTargetBurst),
		ports: map[netip.Addr]*ipRound{},
	}
}

// meterCount is what a round meter counted, for round_result.
type meterCount struct {
	distinctTargets     int
	newDestinations     int
	reserved, attempted int
	firstWrite          time.Time
	sent                int
	distinctPorts       int
	budgetHit           bool
}

// sender is the only UDP write path of the library: every packet — punch,
// reply, handshake, probe — passes its gate,
// is sealed with the session codec and written under the socket's write
// turn with a 100 ms deadline. It holds no goroutine and no timer of its
// own; a send waiting for tokens waits on the caller's goroutine and ctx.
// Each family's packets pass its lane one at a time, so that the run guard
// (runs.go) sees them in the order they leave.
type sender struct {
	codec *udpwire.Codec
	clk   timeshim.Clock
	pace  *pacer
	cnt   [2]*famCounters // by Family.Index
	host  sendHost
	hits  *punchState // the remotes that answered, which the run guard knows
	lanes [2]*lane    // by Family.Index

	mu           sync.Mutex
	budget       protocol.Budget // the session budget; zero until the summary
	initiated    int
	handshakes   int
	pps          bucket
	newT         bucket
	destinations map[replyKey]struct{} // successful initiated public socket/destination pairs, bounded by MaxPackets
	targets      map[netip.AddrPort]struct{}
	perIP        map[netip.Addr]*ipPorts
	marks        []classMark
	replyAt      map[replyKey]time.Time
	replyKept    int         // reply times left by the last sweep
	recent       []time.Time // initiated sends within the last second, for PeakPPS
	peakPPS      int
	failSince    time.Time // first write failure since the last success
	lastOK       time.Time
	stopped      bool // local Confirm: initiation over
	everFailed   bool

	pool sync.Pool
}

// meterStats returns what the round meter m counted so far.
func (s *sender) meterStats(m *roundMeter) meterCount {
	s.mu.Lock()
	defer s.mu.Unlock()
	distinct := 0
	for _, r := range m.ports {
		distinct += r.committed
	}
	return meterCount{distinctTargets: distinct, newDestinations: m.newDestinations, reserved: m.reserved, attempted: m.attempted, firstWrite: m.firstWrite, sent: m.sent, distinctPorts: m.distinctPorts(), budgetHit: m.budgetHit}
}

// ppsBurst is the depth of a pps bucket: max(pps/10, 8).
func ppsBurst(pps int) float64 { return float64(max(pps/10, 8)) }

// distinctPorts is the round's largest count of distinct ports to one IP.
func (m *roundMeter) distinctPorts() int {
	n := 0
	for _, r := range m.ports {
		n = max(n, r.committed)
	}
	return n
}

// packetsLocked checks the packet quotas of one initiated packet; full says
// the session budget is spent. A planned packet refused here is budget_hit.
func (m *roundMeter) packetsLocked(q sendQuota, full bool) error {
	switch {
	case q == quotaTargets:
		if full || m.ceil.packets <= 0 {
			return errBudget
		}
	case full || m.maxPackets > 0 && m.granted >= m.maxPackets:
		if q == quotaPlan {
			m.budgetHit = true
		}
		return errBudget
	}
	return nil
}

// portOKLocked checks the per-IP distinct-port quotas of a packet to
// ip:port: grant-drawing packets count their own ports against the
// family's port grant, peer_targets count every port of the round against
// the class's.
func (m *roundMeter) portOKLocked(ip netip.Addr, port uint16, q sendQuota) bool {
	var r ipRound
	if p := m.ports[ip]; p != nil {
		r = *p
	}
	status, seen := r.used[port]
	if q == quotaTargets {
		return seen || m.ceil.ports == 0 || len(r.used) < m.ceil.ports
	}
	return status.planned || m.maxPorts == 0 || r.plan < m.maxPorts
}

// useLocked records a packet to ip:port.
func (m *roundMeter) useLocked(ip netip.Addr, port uint16, q sendQuota) {
	r := m.ports[ip]
	if r == nil {
		r = &ipRound{used: map[uint16]portState{}}
		m.ports[ip] = r
	}
	status := r.used[port]
	if q != quotaTargets && !status.planned {
		status.planned = true
		r.plan++
	}
	r.used[port] = status
	m.reserved++
	if q == quotaTargets {
		m.ceil.packets--
	} else {
		m.granted++
	}
}

// ipPorts tracks the ports sent to one peer IP: ever (for expansion's
// exclusion) and within the sliding 10 s window.
type ipPorts struct {
	ever map[uint16]struct{}
	last map[uint16]time.Time
	q    []portUse
}

type portUse struct {
	port uint16
	at   time.Time
}

func (p *ipPorts) prune(now time.Time) {
	cut := now.Add(-portWindow)
	i := 0
	for ; i < len(p.q) && p.q[i].at.Before(cut); i++ {
		if t, ok := p.last[p.q[i].port]; ok && !t.After(p.q[i].at) {
			delete(p.last, p.q[i].port)
		}
	}
	p.q = p.q[i:]
}

func (p *ipPorts) use(port uint16, now time.Time) {
	p.last[port] = now
	p.q = append(p.q, portUse{port, now})
}

// classMark records a round's per-IP distinct-port ceiling for the sliding
// window rule: within any 10 s the ports to one IP stay within the highest
// ceiling of the rounds active in that window.
type classMark struct {
	at    time.Time
	ports int
}

type replyKey struct {
	sock uint8
	to   netip.AddrPort
}

// sendHost is what the sender asks the session about: whether a
// destination is one of natprobe's observers, which the run guard lets
// pass, and where the ICMP report of an earlier datagram, delivered on a
// write, goes. The runtime implements it.
type sendHost interface {
	isObserver(ap netip.AddrPort) bool
	noteICMP(s *udpSock)
}

func newSender(codec *udpwire.Codec, clk timeshim.Clock, pace *pacer, cnt [2]*famCounters, host sendHost, hits *punchState) *sender {
	return &sender{
		codec: codec, clk: clk, pace: pace, cnt: cnt, host: host, hits: hits, lanes: [2]*lane{newLane(), newLane()},
		targets:      map[netip.AddrPort]struct{}{},
		perIP:        map[netip.Addr]*ipPorts{},
		destinations: map[replyKey]struct{}{}, replyAt: map[replyKey]time.Time{},
		pool: sync.Pool{New: func() any { b := make([]byte, 0, udpwire.MinProbePacket+udpwire.MaxPlaintext); return &b }},
	}
}

// setBudget installs the session budget from the summary.
func (s *sender) setBudget(b protocol.Budget) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.budget = b
	s.pps = newBucket(float64(b.MaxPPS), ppsBurst(int(b.MaxPPS)))
	s.newT = newBucket(float64(b.MaxNewPerSec), newTargetBurst)
}

// startRound registers a round's distinct-port ceiling for the sliding window.
func (s *sender) startRound(now time.Time, classPorts int) {
	s.mu.Lock()
	s.marks = append(s.marks, classMark{now, classPorts})
	s.mu.Unlock()
}

// stop ends initiation at local Confirm: every later initiate send fails.
func (s *sender) stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
}

// windowMaxLocked is the highest per-IP port ceiling of the rounds within the
// last 10 s (the latest round's when none is that recent).
func (s *sender) windowMaxLocked(now time.Time) int {
	best := 0
	cut := now.Add(-portWindow)
	for _, m := range s.marks {
		if !m.at.Before(cut) {
			best = max(best, m.ports)
		}
	}
	if best == 0 && len(s.marks) > 0 {
		best = s.marks[len(s.marks)-1].ports
	}
	return best
}

// sentPorts returns the ports this session already sent to ip, for the
// expansion of predict and random stages.
func (s *sender) sentPorts(ip netip.Addr) map[uint16]struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[uint16]struct{}{}
	if p := s.perIP[ip]; p != nil {
		for k := range p.ever {
			out[k] = struct{}{}
		}
	}
	return out
}

// everSent reports whether the session initiated a packet to ip.
func (s *sender) everSent(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.perIP[ip] != nil && len(s.perIP[ip].ever) > 0
}

// gateInitiateLocked checks an initiated packet against every limit and
// reserves it; the returned duration is how long to wait for its tokens.
func (s *sender) gateInitiateLocked(now time.Time, to netip.AddrPort, m *roundMeter, q sendQuota) (time.Duration, error) {
	switch {
	case s.stopped:
		return 0, errStopped
	case s.budget.MaxPackets == 0 || m == nil:
		return 0, errNoBudgetYet
	}
	if err := m.packetsLocked(q, s.initiated >= int(s.budget.MaxPackets)); err != nil {
		return 0, err
	}
	_, known := s.targets[to]
	if !known && len(s.targets) >= int(s.budget.MaxDistinctTargets) {
		return 0, errRejected
	}
	ip, port := to.Addr(), to.Port()
	if !m.portOKLocked(ip, port, q) {
		return 0, errRejected
	}
	pi := s.perIP[ip]
	if pi == nil {
		pi = &ipPorts{ever: map[uint16]struct{}{}, last: map[uint16]time.Time{}}
		s.perIP[ip] = pi
	}
	pi.prune(now)
	if _, in := pi.last[port]; !in {
		if w := s.windowMaxLocked(now); w > 0 && len(pi.last) >= w {
			return 0, errRejected
		}
	}
	wait := max(s.pps.reserve(now), m.pps.reserve(now))
	if !known {
		wait = max(wait, s.newT.reserve(now), m.newT.reserve(now))
		s.targets[to] = struct{}{}
	}
	m.useLocked(ip, port, q)
	pi.use(port, now)
	s.initiated++
	return wait, nil
}

// gateLocked applies the class rules; see sendClass.
func (s *sender) gateLocked(now time.Time, sock *udpSock, to netip.AddrPort, o *sendOpt) (time.Duration, error) {
	switch o.class {
	case classInitiate:
		return s.gateInitiateLocked(now, to, o.round, o.quota)
	case classReply:
		k := replyKey{sock.id, to}
		if last, ok := s.replyAt[k]; ok && now.Sub(last) < replyMinGap {
			return 0, errSuppressed
		}
		if !s.pps.take(now, nonWaitDebt) {
			return 0, errBudget
		}
		s.replyAt[k] = now
		s.sweepRepliesLocked(now)
	case classHandshake:
		if s.handshakes >= handshakeReserve {
			return 0, errBudget
		}
		s.pps.take(now, float64(handshakeReserve))
		s.handshakes++
	case classProbe:
		// Bounded by the prober and natprobe, not here.
	}
	return 0, nil
}

// sweepRepliesLocked forgets the reply times that no longer suppress
// anything once the map has doubled since the last sweep, so that it holds
// about the remotes answered within replyMinGap, which the pps bucket
// bounds, rather than every source the peer ever sent from.
func (s *sender) sweepRepliesLocked(now time.Time) {
	if len(s.replyAt) < 2*max(s.replyKept, replySweepMin) {
		return
	}
	for k, at := range s.replyAt {
		if now.Sub(at) >= replyMinGap {
			delete(s.replyAt, k)
		}
	}
	s.replyKept = len(s.replyAt)
}

// sendOpt says how to account and shape one packet.
type sendOpt struct {
	round *roundMeter // initiate only
	hops  int         // initiate only: low TTL for this packet, 0 = normal
	class sendClass
	stage txStage
	quota sendQuota // initiate only
}

// Send gates, seals and writes one packet built from h and t to `to` on
// sock. It fills the header's role, seq, timestamp and socket. A packet
// waiting for rate tokens waits on ctx; a canceled ctx returns at once. A
// packet the run guard holds back returns errRun before the gate has
// counted anything.
func (s *sender) Send(ctx context.Context, sock *udpSock, to netip.AddrPort, h *udpwire.Header, t *udpwire.TLVs, o sendOpt) error {
	wrote, err := s.sendLaned(ctx, sock, to, h, t, &o)
	if !wrote {
		return err
	}
	return s.account(ctx, sock, &o, err)
}

// sendLaned is Send up to the write, in the family's lane. wrote reports
// that the write happened, err then being its outcome; otherwise err says
// why the packet stopped. A write error may come from the caller's conn,
// so it is inspected (account) only after the lane is released.
func (s *sender) sendLaned(ctx context.Context, sock *udpSock, to netip.AddrPort, h *udpwire.Header, t *udpwire.TLVs, o *sendOpt) (wrote bool, err error) {
	l, now, err := s.enterLane(ctx, sock, to, o)
	if err != nil {
		return false, err
	}
	defer l.release()
	fc := s.cnt[sock.fam.Index()]
	s.mu.Lock()
	wait, err := s.gateLocked(now, sock, to, o)
	s.mu.Unlock()
	switch {
	case errors.Is(err, errRejected):
		fc.targetRejected.Add(1)
		fc.drop(dropTargetRejected)
		return false, err
	case errors.Is(err, errBudget):
		fc.drop(dropBudget)
		return false, err
	case err != nil:
		return false, err
	}
	if wait > 0 {
		if err := sleepOn(ctx, s.clk, s.pace.spread(wait, 0.2)); err != nil {
			return false, err
		}
	}
	h.Role = s.codec.Role()
	h.Sock = sock.id
	if h.Seq == 0 {
		h.Seq = s.codec.NextSeq()
	}
	h.TS = s.codec.Now()
	h.LowTTL = o.hops > 0 && !sock.noLowTTL.Load()
	bp := s.pool.Get().(*[]byte)
	defer s.pool.Put(bp)
	pkt, err := s.codec.Seal((*bp)[:0], h, t, 0)
	if err != nil {
		return false, err
	}
	*bp = pkt[:0]
	if o.class == classProbe {
		if err := faultinject.Point(fiProbeSend); err != nil {
			return false, err
		}
	}
	attempted, err := s.write(ctx, l, sock, to, pkt, o.hops)
	if o.class == classInitiate && attempted {
		completed := s.clk.Now()
		s.mu.Lock()
		m := o.round
		m.attempted++
		if err == nil {
			m.sent++
			if m.sent == 1 {
				m.firstWrite = completed
			}
			ip, port := to.Addr(), to.Port()
			r := m.ports[ip]
			status := r.used[port]
			if !status.committed {
				status.committed = true
				r.used[port] = status
				r.committed++
			}
			s.perIP[ip].ever[port] = struct{}{}
			if netaddr.Public(ip) {
				k := replyKey{sock: sock.id, to: to}
				if _, seen := s.destinations[k]; !seen {
					m.newDestinations++
					s.destinations[k] = struct{}{}
				}
			}
		}
		s.mu.Unlock()
	}
	return true, err
}

// SendRaw writes an already sealed probe-class datagram (the prober seals
// its own probes) through the family's lane.
func (s *sender) SendRaw(ctx context.Context, sock *udpSock, to netip.AddrPort, pkt []byte) error {
	o := sendOpt{class: classProbe, stage: txProbe}
	wrote, err := s.rawLaned(ctx, sock, to, pkt, &o)
	if !wrote {
		return err
	}
	return s.account(ctx, sock, &o, err)
}

// rawLaned is SendRaw up to the write, in the family's lane; see sendLaned.
// The prober has passed the probe.send fault point for this datagram
// already, so it is not passed again here.
func (s *sender) rawLaned(ctx context.Context, sock *udpSock, to netip.AddrPort, pkt []byte, o *sendOpt) (wrote bool, err error) {
	l, _, err := s.enterLane(ctx, sock, to, o)
	if err != nil {
		return false, err
	}
	defer l.release()
	_, err = s.write(ctx, l, sock, to, pkt, 0)
	return true, err
}

// enterLane is the prologue of every send: ctx still live, sock's family
// lane acquired and the run guard passed. On success the caller holds the
// lane and releases it; on failure nothing is held. now is the clock
// after the lane was acquired.
func (s *sender) enterLane(ctx context.Context, sock *udpSock, to netip.AddrPort, o *sendOpt) (l *lane, now time.Time, err error) {
	if err := ctx.Err(); err != nil {
		return nil, time.Time{}, context.Cause(ctx)
	}
	l = s.lanes[sock.fam.Index()]
	if err := l.acquire(ctx); err != nil {
		return nil, time.Time{}, err
	}
	now = s.clk.Now()
	if !s.runAllows(l, to, o, now) {
		l.release()
		return nil, time.Time{}, errRun
	}
	return l, now, nil
}

// write writes pkt to `to` on sock inside the held lane l and records a
// successful write in the lane.
func (s *sender) write(ctx context.Context, l *lane, sock *udpSock, to netip.AddrPort, pkt []byte, hops int) (attempted bool, err error) {
	attempted, err = sock.write(ctx, pkt, to, hops)
	if err == nil {
		l.wrote(to, s.clk.Now())
	}
	return attempted, err
}

// account counts the outcome of a write. A write that never started —
// ctx ended while it waited for the socket's write turn — or found the
// socket handed over failed nothing. A write that fails
// with the ICMP report of an earlier datagram (Windows, or a connected conn)
// is a soft signal like the same report on a read: the socket works, the
// report says nothing about this destination, so it neither drops the
// target nor counts towards udp_blocked. Only "no route" names this
// destination.
func (s *sender) account(ctx context.Context, sock *udpSock, o *sendOpt, err error) error {
	fc := s.cnt[sock.fam.Index()]
	now := s.clk.Now()
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, errDetached) {
			return err
		}
		fc.drop(dropSendErr)
		if udpsock.IsNoRoute(err) {
			if o.class == classProbe {
				return err // keep the route error for the family prober
			}
			return errUnreachable
		}
		if udpsock.IsICMPReport(err) {
			s.host.noteICMP(sock)
			return err
		}
		s.mu.Lock()
		if s.failSince.IsZero() || s.lastOK.After(s.failSince) {
			s.failSince = now
		}
		s.everFailed = true
		s.mu.Unlock()
		return err
	}
	stage := o.stage
	if o.class == classInitiate && o.hops > 0 && !sock.noLowTTL.Load() {
		stage = txWarmup
	}
	fc.byStage[stage].Add(1)
	s.mu.Lock()
	s.lastOK = now
	if o.class == classInitiate {
		cut := now.Add(-time.Second)
		i := 0
		for i < len(s.recent) && s.recent[i].Before(cut) {
			i++
		}
		s.recent = append(s.recent[i:], now)
		s.peakPPS = max(s.peakPPS, len(s.recent))
	}
	s.mu.Unlock()
	if o.class == classInitiate {
		fc.tx.Add(1)
	}
	return nil
}

// writeBlocked reports whether every write has been failing for at least
// blockedAfter, which this side reports as round_result{fatal, udp_blocked}.
func (s *sender) writeBlocked(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.everFailed && !s.failSince.IsZero() && !s.lastOK.After(s.failSince) && now.Sub(s.failSince) >= blockedAfter
}

// usage reports the budget figures of Counters.
func (s *sender) usage() (distinct, peak, pct int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.budget.MaxPackets > 0 {
		pct = s.initiated * 100 / int(s.budget.MaxPackets)
	}
	for _, p := range s.perIP {
		distinct += len(p.ever)
	}
	return distinct, s.peakPPS, pct
}
