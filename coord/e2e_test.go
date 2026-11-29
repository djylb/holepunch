package coord

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// These tests run the coordinator with the default planner and a real
// natprobe against two real clients (the root package) on a simulated
// Internet: every target the planner chooses must pass the clients'
// admission, so the clients refuse none, and a shared upstream NAT or an
// unverified IPv6 family connects over the path meant for it.

// e2eTimeouts keep a session within a few seconds.
func e2eTimeouts() protocol.Timeouts {
	return protocol.Timeouts{ProbeTimeoutMs: 600, SummaryWaitMs: 3000, GoWaitMs: 1500, HandshakeTimeoutMs: 4000,
		HandoverTimeoutMs: 1500, TransportTimeoutMs: 5000, MaxRounds: 3}
}

// e2eWorld is a simulated Internet with natprobe and the coordinator on an
// IPv4-only public host.
type e2eWorld struct {
	t       *testing.T
	n       *nattest.Network
	server  *nattest.Host
	c       *Host
	onFrame func(protocol.Message)
}

func newE2E(t *testing.T, opts ...func(*HostConfig)) *e2eWorld {
	t.Helper()
	return newE2EWorld(t, false, opts...)
}

// newE2EWorld is newE2E, with natprobe's change-IP replies from a second
// server address when alt is set: the cross-address evidence that teaches
// the traits memory an endpoint-independent mapping.
func newE2EWorld(t *testing.T, alt bool, opts ...func(*HostConfig)) *e2eWorld {
	t.Helper()
	return familyWorld(t, alt, false, opts...)
}

func familyWorld(t *testing.T, alt, dual bool, opts ...func(*HostConfig)) *e2eWorld {
	t.Helper()
	n := nattest.NewNetwork()
	addrs := []netip.Addr{netip.IPv4Unspecified()}
	if alt {
		addrs = append(addrs, netip.IPv4Unspecified())
	}
	if dual {
		addrs = append(addrs, netip.IPv6Unspecified())
	}
	server := n.PublicHost(addrs...)
	groups := []natprobe.ObserverGroup{{Bind: server.Addrs()[0]}}
	if alt {
		groups = append(groups, natprobe.ObserverGroup{Bind: server.Addrs()[1], Alt: true})
	}
	if dual {
		groups = append(groups, natprobe.ObserverGroup{Bind: server.Addrs()[len(addrs)-1]})
	}
	t.Cleanup(func() { _ = n.Close() })
	cfg := HostConfig{Policy: holepunchtest.AllowAll(), Env: holepunch.Env{Net: server}, Groups: groups, Timeouts: e2eTimeouts()}
	for _, o := range opts {
		o(&cfg)
	}
	return &e2eWorld{t: t, n: n, server: server, c: testHost(t, cfg)}
}

// tracedSignal observes protocol frames as the coordinator writes them.
// Topology changes are synchronized with delivery to the endpoint.
type tracedSignal struct {
	holepunch.Signal
	trace func(protocol.Message)
}

func (s *tracedSignal) Send(ctx context.Context, b []byte) error {
	frame, err := controlwire.ParseMessage(b, nil)
	if err != nil {
		return err
	}
	msg, err := msgframe.Decode(frame)
	if err != nil {
		return err
	}
	s.trace(msg)
	return s.Signal.Send(ctx, b)
}

// punch runs one publicly admitted pair in initiator/responder order.
func (w *e2eWorld) punch(hosts [2]*nattest.Host, mappers [2]holepunch.PortMapper) (sessionResult, [2]*holepunch.Session) {
	w.t.Helper()
	return w.punchWith([2]string{"initiator", "responder"}, hosts, mappers)
}

func (w *e2eWorld) punchWith(ids [2]string, hosts [2]*nattest.Host, mappers [2]holepunch.PortMapper) (sessionResult, [2]*holepunch.Session) {
	t := w.t
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var (
		wg       sync.WaitGroup
		sessions [2]*holepunch.Session
		errs     [2]error
		peers    [2]Peer
		record   atomic.Pointer[session]
	)
	for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		cli, srv := w.n.Pipe(nattest.PipeConfig{A: hosts[i], B: w.server, DelayAB: 5 * time.Millisecond, DelayBA: 5 * time.Millisecond})
		peers[i] = Peer{ID: holepunch.PeerID(ids[i]), Signal: &tracedSignal{Signal: holepunch.StreamSignal(srv), trace: func(m protocol.Message) {
			if start, ok := m.(*protocol.PunchStart); ok { // retain the engine's result for comparison after Pair
				if s, ok := w.c.engine.Lookup(start.SessionID); ok {
					record.Store(s)
				}
			}
			if w.onFrame != nil {
				w.onFrame(m)
			}
		}}}
		wg.Go(func() {
			sessions[i], errs[i] = holepunch.Punch(ctx, holepunch.StreamSignal(cli), holepunch.Options{ExpectRole: role, Env: holepunch.Env{Net: hosts[i]}, TransportMode: "quic", Sockets: holepunch.SocketOptions{PortMapper: mappers[i]}})
		})
	}
	pair, err := pairPeers(ctx, w.c, peers[0], peers[1], PairOptions{})
	wg.Wait()
	t.Cleanup(func() {
		for _, s := range sessions {
			if s != nil {
				_ = s.Close()
			}
		}
	})
	if err != nil || errs[0] != nil || errs[1] != nil {
		t.Fatalf("Pair: %v, clients: %v", err, errs)
	}
	for i, s := range sessions {
		if d := s.Diagnostics(); d.Counters.TargetRejected != 0 {
			t.Errorf("client %d refused %d targets (warn %v)", i, d.Counters.TargetRejected, d.Warn)
		}
	}
	s := record.Load()
	if s == nil {
		t.Fatal("pair succeeded without a start frame")
	}
	r, ok := s.Result()
	if !ok || pair.Rounds != len(r.Rounds) || pair.PairClass != r.PairClass || pair.Duration != r.Timing.Closed.Sub(r.Timing.Created) {
		t.Fatalf("metrics disagree: %+v, engine %+v", pair, r)
	}
	for i, c := range r.Clients {
		if pair.Reported[i] != (c != nil) || c != nil && (!reflect.DeepEqual(pair.Path[i], c.Path) || !reflect.DeepEqual(pair.Stats[i], c.Stats)) {
			t.Fatalf("role %d report: %+v, engine %+v", i, pair, c)
		}
	}
	for i := range pair.Path {
		if p := pair.Path[i]; p != nil {
			p.Round = 0
		}
		if d := pair.Stats[i].Drops; d != nil {
			d["caller"] = 1
		}
	}
	again, _ := s.Result()
	if !reflect.DeepEqual(r.Clients, again.Clients) {
		t.Fatal("caller mutated the session through PairResult")
	}
	return r, sessions
}

// TestE2EUnverifiedFamily: the server observes IPv4 only; both
// hosts sit behind symmetric IPv4 NATs and have global IPv6 addresses
// behind stateful firewalls. IPv6 runs unverified, Direct to the addresses
// the clients reported, and connects.
func TestE2EUnverifiedFamily(t *testing.T) {
	t.Parallel()
	w := newE2E(t)
	cfg := nattest.SymmetricRandom()
	cfg.IPv6 = &nattest.IPv6Config{Mode: nattest.NoNAT, Firewall: nattest.APDF}
	hosts := [2]*nattest.Host{w.n.NAT(cfg).Host(), w.n.NAT(cfg).Host()}
	res, sess := w.punch(hosts, [2]holepunch.PortMapper{})
	for i, s := range sess {
		if got := s.Result(); got.Path.Family != protocol.FamilyUDP6 || !slices.Contains(hosts[1-i].Addrs(), got.Path.RemoteAddr.Addr()) {
			t.Fatalf("client %d connected %s to %v", i, got.Path.Family, got.Path.RemoteAddr)
		}
	}
	if !slices.Contains(res.Warn, protocol.WarnUnverifiedTargets) {
		t.Fatalf("warn %v", res.Warn)
	}
}

// TestE2ESameLAN: two hosts on one LAN behind a NAT without
// hairpin. Only the LAN stage can connect them.
func TestE2ESameLAN(t *testing.T) {
	t.Parallel()
	w := newE2E(t)
	lan := w.n.NAT(nattest.PortRestricted())
	hosts := [2]*nattest.Host{lan.Host(), lan.Host()}
	_, sess := w.punch(hosts, [2]holepunch.PortMapper{})
	for i, s := range sess {
		if got := s.Result().Path.RemoteAddr.Addr(); !slices.Contains(hosts[1-i].Addrs(), got) {
			t.Fatalf("client %d connected to %v, want the peer's LAN address %v", i, got, hosts[1-i].Addrs())
		}
	}
}

// upstreamMapper is the port mapper of a home router behind a carrier NAT:
// it reports the router's mapping of the socket, an address in the carrier's
// shared address space.
type upstreamMapper struct{ home *nattest.NAT }

func (m upstreamMapper) Map(ctx context.Context, conn net.PacketConn, _ protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	for {
		for _, mp := range m.home.Mappings() {
			if mp.Internal.Port() == port {
				return protocol.PortMappingInfo{Method: protocol.PortMapUPnP, External: mp.External, Internal: mp.Internal, Lease: time.Hour},
					func() error { return nil }, nil
			}
		}
		select {
		case <-ctx.Done():
			return protocol.PortMappingInfo{}, nil, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// TestE2EUpstreamLAN: two homes on different LANs behind one
// carrier NAT without hairpin. The coordinator pushes each home router's
// mapping in the carrier network as peer_targets{source: portmap}, with
// room in the round's grant; the clients send to them and connect there.
// The coordinator and client integration suites run this topology in different harnesses.
//
//goland:noinspection DuplicatedCode
func TestE2EUpstreamLAN(t *testing.T) {
	t.Parallel()
	w := newE2E(t)
	cg := nattest.CGNAT(nattest.PortRestricted(), nattest.FullCone())
	carrier := w.n.NAT(cg[0])
	homes := [2]*nattest.NAT{carrier.NAT(cg[1]), carrier.NAT(cg[1])}
	hosts := [2]*nattest.Host{homes[0].Host(), homes[1].Host()}
	res, sess := w.punch(hosts, [2]holepunch.PortMapper{upstreamMapper{homes[0]}, upstreamMapper{homes[1]}})
	for i, s := range sess {
		got := s.Result().Path.RemoteAddr
		if !slices.ContainsFunc(homes[1-i].Mappings(), func(m nattest.MappingInfo) bool { return m.External == got }) {
			t.Fatalf("client %d connected to %v, not to the peer's upstream-LAN candidate", i, got)
		}
	}
	if res.Counters.PeerTargets < 2 {
		t.Fatalf("counters %+v", res.Counters)
	}
}

// rebindPair runs a session between a host behind a port-restricted NAT
// (initiator) and one behind a full-cone NAT (responder) whose NAT changes
// its external IP when on sees the event it waits for. It checks that the
// port-restricted side connected to the new IP,
// after the coordinator pushed the new mapping as peer_targets{source:
// drift}, and returns the round that confirmed.
func rebindPair(t *testing.T, maxRounds uint8, on func(m protocol.Message, fc *nattest.NAT)) int {
	t.Helper()
	var (
		fc     atomic.Pointer[nattest.NAT]
		mu     sync.Mutex
		pushed []*protocol.Assist
	)
	w := newE2E(t, func(c *HostConfig) { c.Timeouts.MaxRounds = maxRounds })
	w.onFrame = func(m protocol.Message) {
		if n := fc.Load(); n != nil {
			on(m, n)
		}
		if d, ok := m.(*protocol.Assist); ok && d.Kind == protocol.AssistPeerTargets {
			mu.Lock()
			pushed = append(pushed, d)
			mu.Unlock()
		}
	}
	n := w.n.NAT(nattest.FullCone())
	before := n.ExternalIPs()
	fc.Store(n)
	hosts := [2]*nattest.Host{w.n.NAT(nattest.PortRestricted()).Host(), n.Host()}
	res, sess := w.punch(hosts, [2]holepunch.PortMapper{})
	after := n.ExternalIPs()
	if slices.Equal(before, after) {
		t.Fatalf("the NAT kept its external IPs %v", after)
	}
	if got := sess[0].Result().Path.RemoteAddr.Addr(); !slices.Contains(after, got) {
		t.Fatalf("initiator connected to %v, want the full-cone NAT's new IP %v", got, after)
	}
	mu.Lock()
	defer mu.Unlock()
	drift := slices.ContainsFunc(pushed, func(d *protocol.Assist) bool {
		return d.Source == protocol.TargetsDrift && len(d.Targets) == 1 && slices.Contains(after, d.Targets[0].Addr())
	})
	if !drift {
		t.Fatalf("no peer_targets{drift} to the new IP: %+v", pushed)
	}
	return res.Winner.Round
}

// TestE2ERebindBeforeGo (the e2e cell rebind/PRC-FC): the full-cone
// side's NAT changes its external IP once the summaries are out, before the
// first go, with two rounds as in the e2e suite. In round 1 each side aims
// at a dead or filtered address; halfway through it the full-cone side
// re-observes its primary mapping and reports the new one with the ack's
// cookie, the coordinator verifies it and pushes it with round 2's go, and
// round 2 connects on the new IP.
func TestE2ERebindBeforeGo(t *testing.T) {
	t.Parallel()
	var once sync.Once
	round := rebindPair(t, 2, func(m protocol.Message, fc *nattest.NAT) {
		if _, ok := m.(*protocol.ProbeSummary); ok {
			once.Do(func() { fc.Rebind(nil) })
		}
	})
	if round != 2 {
		t.Fatalf("confirmed in round %d, want 2", round)
	}
}

// TestE2ERebindWhilePunching: the full-cone side's uplink fails as
// round 1 starts and comes back with a new external IP once round 1 ended,
// as after a WAN reconnect. Round 2 runs on the new mapping, which the
// port-restricted side filters; its re-observation reveals the mapping and
// round 3 connects.
func TestE2ERebindWhilePunching(t *testing.T) {
	t.Parallel()
	var down, up sync.Once
	round := rebindPair(t, 3, func(m protocol.Message, fc *nattest.NAT) {
		g, ok := m.(*protocol.PunchGo)
		if !ok {
			return
		}
		switch g.Round {
		case 1:
			down.Do(func() { fc.Blackhole(time.Hour) })
		case 2:
			up.Do(func() {
				fc.Blackhole(0)
				fc.Rebind(nil)
			})
		}
	})
	if round != 3 {
		t.Fatalf("confirmed in round %d, want 3", round)
	}
}

// An observer family can reach both clients after go 1. The first round's
// IPv4 peer traffic is blackholed. Neither client can use the IPv6 path
// until the coordinator accepts both final reports and sends a later go.
func TestE2EWarmFamilyAfterGo(t *testing.T) {
	t.Run("IPv6 joins round two", func(t *testing.T) { warmFamilyPath(t, true) })
	t.Run("IPv4 handoff with pending IPv6", func(t *testing.T) { warmFamilyPath(t, false) })
}

func warmFamilyPath(t *testing.T, releaseV6 bool) {
	t.Helper()
	var fired atomic.Bool
	w := familyWorld(t, false, true, func(c *HostConfig) { c.Timeouts.ProbeTimeoutMs = 2500 })
	w.onFrame = func(m protocol.Message) {
		if g, ok := m.(*protocol.PunchGo); ok && g.Round == 1 {
			fired.Store(true)
		}
	}
	mem := w.c.engine.set.traits
	cfg := nattest.PublicOpen()
	cfg.IPv6 = &nattest.IPv6Config{Mode: nattest.NoNAT, Firewall: nattest.Open}
	ids := [2]string{"initiator", "responder"}
	var hosts [2]*nattest.Host
	for i := range hosts {
		dev := w.n.NAT(cfg)
		hosts[i] = dev.Host()
		ip := hosts[i].Addrs()[0]
		mem.Observe(natprobe.TraitsKey{ClientKey: ids[i], Family: protocol.FamilyUDP4, PublicIP: ip, LocalIP: ip},
			protocol.Traits{Family: protocol.FamilyUDP4, Mapping: protocol.MapEIM, MappingConf: protocol.ConfHigh, CrossIP: true, PortAlloc: protocol.AllocPreserving, PortAllocConf: protocol.ConfHigh}, true)
		dev.DropUpstream(func(a netip.AddrPort) bool {
			if a.Addr().Is4() {
				return releaseV6 && !slices.Contains(w.server.Addrs(), a.Addr())
			}
			return !releaseV6 || !fired.Load()
		})
	}
	res, sess := w.punchWith(ids, hosts, [2]holepunch.PortMapper{})
	if res.Warm != [2]warmStart{warmHit, warmHit} {
		t.Fatal(res.Warm)
	}
	want := protocol.FamilyUDP4
	if releaseV6 {
		want = protocol.FamilyUDP6
	}
	for _, s := range sess {
		p := s.Result().Path
		if p.Family != want || res.Winner == nil || releaseV6 && res.Winner.Round < 2 || !releaseV6 && res.Winner.Round != 1 {
			t.Fatalf("late-family path %+v", p)
		}
	}
}
