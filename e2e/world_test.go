package e2e

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// e2eTimeouts are the shortened protocol timeouts of the e2e suite: probe
// 1.5 s, handshake 6 s, transport 2 s, handover 1 s, max_rounds 2, go_wait at
// its default 5 s.
func e2eTimeouts() protocol.Timeouts {
	return protocol.Timeouts{ProbeTimeoutMs: 1500, GoWaitMs: 5000, HandshakeTimeoutMs: 6000,
		HandoverTimeoutMs: 1000, TransportTimeoutMs: 2000, MaxRounds: 2}
}

// e2eBindTimeout is the coordinator's BindTimeout in the suite (3 s).
// A world with the library's default timeouts leaves it to the
// coordinator's default instead (worldConfig.defaultTimeouts).
const e2eBindTimeout = 3 * time.Second

// NAT profiles.
func profPUB() nattest.NATConfig    { return nattest.PublicOpen() }
func profPUBFW() nattest.NATConfig  { return nattest.PublicFW() }
func profFC() nattest.NATConfig     { return nattest.FullCone() }
func profRC() nattest.NATConfig     { return nattest.RestrictedCone() }
func profPRC() nattest.NATConfig    { return nattest.PortRestricted() }
func profSYMSEQ() nattest.NATConfig { return nattest.SymmetricSeq(1) }
func profSYMRND() nattest.NATConfig { return nattest.SymmetricRandom() }

// profSYMSEQNoise is SYMSEQ with other subscribers taking lambda ports a
// second (SYMSEQ~λ).
func profSYMSEQNoise(lambda float64) nattest.NATConfig {
	c := nattest.SymmetricSeq(1)
	c.PortNoisePPS = lambda
	return c
}

// profSYMSEQDown is SYMSEQ allocating downwards, in steps of −1
// (SYMSEQ-1).
func profSYMSEQDown() nattest.NATConfig { return nattest.SymmetricSeq(-1) }

// profPRESRND is APDM whose fresh socket keeps its local port for its first
// mapping, random ports otherwise (PRESRND).
func profPRESRND() nattest.NATConfig { return nattest.SymmetricPreserveRandom() }

// profADMRND is address-dependent mapping with random ports.
func profADMRND() nattest.NATConfig {
	return nattest.NATConfig{Mapping: nattest.ADM, Filtering: nattest.ADF, PortAlloc: nattest.Random}
}

// withV6 adds IPv6 behind a profile: NoNAT behind a firewall that filters
// like fw.
func withV6(c nattest.NATConfig, fw nattest.Filtering) nattest.NATConfig {
	c.IPv6 = &nattest.IPv6Config{Mode: nattest.NoNAT, Firewall: fw}
	return c
}

// worldConfig configures the server side of a cell.
type worldConfig struct {
	seed int64
	// timeouts are the coordinator's protocol timeouts; zero takes the
	// suite's shortened ones (e2eTimeouts).
	timeouts       protocol.Timeouts
	secondObserver bool // second public IPv4 observer group
	serverV6       bool // the server also observes IPv6
	// defaultTimeouts replaces the timeouts with the library's defaults,
	// and the suite's BindTimeout with the coordinator's, for the
	// default-timeout comparison: round 3 and beyond, and the
	// full round windows, only exist with them.
	defaultTimeouts bool

	extreme   bool             // coord Budget.AllowExtreme (p2p_allow_extreme)
	policy    *protocol.Policy // coord default policy (the birthday tier)
	coreLink  nattest.LinkConfig
	admission holepunch.Policy
	limits    coord.Limits
	eventLog  int // nattest event log; 0 = the default, < 0 = off
	// measure records the classifications published in probe_summary.
	measure bool
	// noSecondSocket probes without the second socket, which leaves
	// natprobe three port samples per side instead of six.
	noSecondSocket bool
	// stun runs a STUN server on a public host of its own and lists it in
	// the probe spec.
	stun bool
}

// world is one simulated Internet with the server side of holepunch: a
// natprobe Server and a coordinator on a public host. The host sits behind
// an identity device (PublicOpen) so that a test can blackhole the server's
// UDP while its control links, which are pipes, keep working.
type world struct {
	cfg           worldConfig
	rng           *rand.Rand
	n             *nattest.Network
	srvNAT        *nattest.NAT
	server        *nattest.Host
	stun          netip.AddrPort // the STUN server of worldConfig.stun
	co            *coord.Host
	nextPeer      atomic.Uint64
	observerHosts []*nattest.Host
	// helpers are the goroutines a construct runs next to a session (the
	// neighbours of a burst); close ends them through quit and waits for
	// them.
	helpers sync.WaitGroup
	quit    chan struct{}

	mu     sync.Mutex
	closed bool
	nextIP int // explicit addresses handed out
}

// newWorld builds a world; the caller must close it.
func newWorld(t testing.TB, cfg worldConfig) *world {
	t.Helper()
	bind := e2eBindTimeout
	switch {
	case cfg.defaultTimeouts:
		// Zero leaves BindTimeout to the coordinator's default (15 s).
		cfg.timeouts, bind = protocol.DefaultTimeouts(), 0
	case cfg.timeouts == (protocol.Timeouts{}):
		cfg.timeouts = e2eTimeouts()
	}
	w := &world{cfg: cfg, rng: rand.New(rand.NewPCG(uint64(cfg.seed), 0x6532655f776f726c)),
		quit: make(chan struct{})}
	opts := []nattest.Option{nattest.WithSeed(cfg.seed), nattest.WithCoreLink(cfg.coreLink)}
	switch {
	case cfg.eventLog > 0:
		opts = append(opts, nattest.WithEventLog(cfg.eventLog))
	case cfg.eventLog < 0:
		opts = append(opts, nattest.WithEventLog(0))
	}
	w.n = nattest.NewNetwork(opts...)
	// A failed construction (t.Fatalf) closes what it built, so that its
	// goroutines do not outlive the test.
	built := false
	defer func() {
		if !built {
			close(w.quit)
			w.helpers.Wait()
			if w.co != nil {
				_ = closeStep(w.co.Close)
			}
			_ = closeStep(w.n.Close)
		}
	}()
	srv := nattest.PublicOpen()
	srv.Name = "server"
	if cfg.serverV6 {
		srv = withV6(srv, nattest.Open)
	}
	w.srvNAT = w.n.NAT(srv)
	w.server = w.srvNAT.Host()
	var groups []natprobe.ObserverGroup
	for _, a := range w.server.Addrs() {
		groups = append(groups, natprobe.ObserverGroup{Bind: a})
	}
	w.observerHosts = append(w.observerHosts, w.server)
	var network holepunch.Network = w.server
	if cfg.secondObserver {
		extra := w.n.PublicHost(netip.IPv4Unspecified())
		ip := extra.Addrs()[0]
		groups = append(groups, natprobe.ObserverGroup{Bind: ip})
		network = &observerNetwork{Host: w.server, second: extra, secondAddr: ip}
		w.observerHosts = append(w.observerHosts, extra)
	}
	ccfg := coord.HostConfig{
		Env: holepunch.Env{Net: network}, Groups: groups, Timeouts: cfg.timeouts,
		Policy: cfg.admission, TTL: coord.TTLConfig{BindTimeout: bind},
		Budget: coord.BudgetConfig{AllowExtreme: cfg.extreme}, Limits: cfg.limits,
	}
	if ccfg.Policy == nil {
		ccfg.Policy = holepunchtest.AllowAll()
	}
	if cfg.stun {
		w.stun = w.stunServer(t)
		ccfg.STUN = []string{w.stun.String()}
	}
	var err error
	w.co, err = coord.NewHost(t.Context(), ccfg)
	if err != nil {
		t.Fatalf("coord.NewHost: %v", err)
	}
	built = true
	return w
}

// observerNetwork binds the second public address on its simulated host.
type observerNetwork struct {
	*nattest.Host
	second     *nattest.Host
	secondAddr netip.Addr
}

func (n *observerNetwork) ListenPacket(ctx context.Context, family string, ap netip.AddrPort, purpose string) (net.PacketConn, error) {
	if ap.Addr() == n.secondAddr {
		return n.second.ListenPacket(ctx, family, ap, purpose)
	}
	return n.Host.ListenPacket(ctx, family, ap, purpose)
}

// close joins the host before checking all observation sockets are released.
func (w *world) close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.mu.Unlock()
	var errs []error
	close(w.quit)
	w.helpers.Wait()
	if err := closeStep(w.co.Close); err != nil {
		errs = append(errs, fmt.Errorf("host close: %w", err))
	}
	for _, h := range w.observerHosts {
		st := h.Stats()
		if st.SocketsOpened != st.SocketsClosed {
			errs = append(errs, fmt.Errorf("observer opened %d sockets and closed %d", st.SocketsOpened, st.SocketsClosed))
		}
	}
	if err := closeStep(w.n.Close); err != nil {
		errs = append(errs, fmt.Errorf("network close: %w", err))
	}
	return errors.Join(errs...)
}

// randomHigh reports whether natprobe measured every family it observed of
// a side as Random port allocation with High confidence — the side half of
// the summary-time verdict.
func randomHigh(v protocol.PeerView) bool {
	n := 0
	for _, f := range v.Families {
		if f.Traits.Samples == 0 {
			continue
		}
		if f.Traits.PortAlloc != protocol.AllocRandom || f.Traits.PortAllocConf != protocol.ConfHigh {
			return false
		}
		n++
	}
	return n > 0
}

// describeView renders what natprobe measured of a side: per family the
// mapping, the port allocation (with step and velocity when sequential) and
// their confidences.
func describeView(v protocol.PeerView) string {
	var parts []string
	for _, f := range v.Families {
		t := f.Traits
		s := fmt.Sprintf("%s %s/%s %s/%s", f.Family, t.Mapping, t.MappingConf, t.PortAlloc, t.PortAllocConf)
		if t.PortAlloc == protocol.AllocSequential {
			s += fmt.Sprintf(" step %d v %.0f/s", t.PortStep, t.PortVelocity)
		}
		parts = append(parts, s)
	}
	if len(parts) == 0 {
		return "unmeasured"
	}
	return strings.Join(parts, "; ")
}

// closeStep runs one Close and turns a panic that escapes it into an error,
// so that the other parts of the world are still closed.
func closeStep(fn func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic escaped Close: %v", p)
		}
	}()
	return fn()
}

// delay draws a link delay in [lo, hi] from the world's seed.
func (w *world) delay(lo, hi time.Duration) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return lo + time.Duration(w.rng.Int64N(int64(hi-lo)+1))
}

// side is one client: its host, the NAT devices in front of it (nearest
// first), its Network wrapper and an optional port mapper.
type side struct {
	id     holepunch.PeerID
	host   *nattest.Host
	nats   []*nattest.NAT
	net    *clientNet
	mapper *fakeMapper
	// pm replaces mapper as the client's PortMapper (user-code faults).
	pm holepunch.PortMapper
}

// Uplink delays of the client NATs (10–40 ms on the control
// links, a few to 20 ms on the NAT uplinks).
const (
	uplinkLow  = 5 * time.Millisecond
	uplinkHigh = 20 * time.Millisecond
)

// behind builds a client behind nested NAT devices, outermost first (at
// least one), with host addresses lan (none: automatic).
func (w *world) behind(cfgs []nattest.NATConfig, lan ...netip.Addr) *side {
	outer := cfgs[0]
	if outer.Uplink == (nattest.LinkConfig{}) {
		outer.Uplink = nattest.LinkConfig{Delay: w.delay(uplinkLow, uplinkHigh)}
	}
	nat := w.n.NAT(outer)
	chain := []*nattest.NAT{nat}
	for _, c := range cfgs[1:] {
		nat = nat.NAT(c)
		chain = append([]*nattest.NAT{nat}, chain...)
	}
	h := nat.Host(lan...)
	return w.client(h, chain)
}

// on builds a second client on an existing NAT (same LAN as an earlier side).
func (w *world) on(nats []*nattest.NAT, lan ...netip.Addr) *side {
	h := nats[0].Host(lan...)
	return w.client(h, nats)
}

// client creates a synthetic, authenticated identity for one simulated process.
func (w *world) client(h *nattest.Host, chain []*nattest.NAT) *side {
	network := newClientNet(h)
	network.singleProbe = w.cfg.noSecondSocket
	return &side{id: binary.BigEndian.AppendUint64(nil, w.nextPeer.Add(1)), host: h, nats: chain, net: network}
}

// natStats sums the counters of a side's NAT devices.
func (s *side) natStats() (filtered, scanBans uint64) {
	for _, n := range s.nats {
		st := n.Stats()
		filtered += st.FilteredInbound
		scanBans += st.ScanBans
	}
	return filtered, scanBans
}

// publicIPs returns the addresses a peer sees the side at: the outermost
// device's external addresses, or the host's own for a device that
// translates nothing.
func (s *side) publicIPs() []netip.Addr {
	outer := s.nats[len(s.nats)-1]
	if ips := outer.ExternalIPs(); len(ips) > 0 {
		out := ips
		for _, a := range s.host.Addrs() {
			if a.Is6() {
				out = append(out, a)
			}
		}
		return out
	}
	return s.host.Addrs()
}

// fakeMapper is the port mapper of a home router behind an upstream NAT: it
// reports the router's own mapping of the socket, whose external endpoint lies
// in the upstream network. nattest does not speak UPnP/PCP/NAT-PMP. It counts
// the mappings it handed out and their releases, so that a test can check
// that every mapping was released; a Map that fails hands out none.
type fakeMapper struct {
	home     *nattest.NAT
	maps     atomic.Int32
	releases atomic.Int32
}

// mapperPoll is how often the fake mapper looks for the router's mapping,
// which appears with the socket's first packet.
const mapperPoll = 5 * time.Millisecond

// Map waits for the home router's mapping of conn's port and reports it.
func (m *fakeMapper) Map(ctx context.Context, conn net.PacketConn, _ protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	la, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return protocol.PortMappingInfo{}, nil, fmt.Errorf("e2e: local address %v is not UDP", conn.LocalAddr())
	}
	port := la.AddrPort().Port()
	tm := time.NewTimer(0)
	defer tm.Stop()
	for {
		for _, mp := range m.home.Mappings() {
			if mp.Internal.Port() == port {
				m.maps.Add(1)
				var once sync.Once
				return protocol.PortMappingInfo{Method: protocol.PortMapUPnP, External: mp.External, Internal: mp.Internal, Lease: time.Hour},
					func() error { once.Do(func() { m.releases.Add(1) }); return nil }, nil
			}
		}
		tm.Reset(mapperPoll)
		select {
		case <-ctx.Done():
			return protocol.PortMappingInfo{}, nil, ctx.Err()
		case <-tm.C:
		}
	}
}

var _ holepunch.PortMapper = (*fakeMapper)(nil)
