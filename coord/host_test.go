package coord

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord/internal/simclient"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// Wire operations are observable even if the caller has already closed the
// other end. A rejected admission must disclose neither a frame nor a key.
type recordedSignal struct {
	holepunch.Signal
	writes atomic.Int32
	reads  atomic.Int32
	closes atomic.Int32
}

func (s *recordedSignal) Send(ctx context.Context, b []byte) error {
	s.writes.Add(1)
	return s.Signal.Send(ctx, b)
}

func (s *recordedSignal) Recv(ctx context.Context) ([]byte, error) {
	s.reads.Add(1)
	return s.Signal.Recv(ctx)
}

func (s *recordedSignal) Close() error {
	s.closes.Add(1)
	return s.Signal.Close()
}

func peerSignals(t *testing.T, ids [2]holepunch.PeerID) (p [2]Peer, local [2]holepunch.Signal) {
	t.Helper()
	for i := range p {
		a, b := holepunchtest.SignalPair()
		local[i], p[i] = a, Peer{ID: ids[i], Signal: &recordedSignal{Signal: b}}
		t.Cleanup(func() { _ = a.Close() })
	}
	return p, local
}

func checkNoDisclosure(t *testing.T, p ...Peer) {
	t.Helper()
	for _, peer := range p {
		s := peer.Signal.(*recordedSignal)
		if s.reads.Load() != 0 || s.writes.Load() != 0 || s.closes.Load() != 1 {
			t.Errorf("signal reads=%d writes=%d closes=%d", s.reads.Load(), s.writes.Load(), s.closes.Load())
		}
	}
}

func testHost(t *testing.T, cfg HostConfig) *Host {
	t.Helper()
	h, err := NewHost(ctx(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	})
	return h
}

func TestPairAuthorization(t *testing.T) {
	denied := errors.New("policy denied")
	for _, mode := range []string{"deny", "panic", "empty", "oversize", "closed", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ids := [2]holepunch.PeerID{{0, 0xff, 1}, {0, 0xff, 2}}
			var calls int
			policy := holepunch.PolicyFuncs{Pair: func(_ context.Context, left, right holepunch.PeerID) error {
				calls++
				if !bytes.Equal(left, ids[0]) || !bytes.Equal(right, ids[1]) {
					t.Error("policy IDs differ from carrier IDs")
				}
				left[0], right[0] = 4, 5
				if mode == "panic" {
					panic("policy")
				}
				return denied
			}}
			host := testHost(t, HostConfig{NoObserver: true, Policy: policy, MaxPeerIDBytes: 3})
			switch mode {
			case "empty":
				ids[1] = nil
			case "oversize":
				ids[1] = append(ids[1], 0xff)
			case "closed":
				if err := host.Close(); err != nil {
					t.Fatal(err)
				}
			}
			run, cancel := context.WithCancelCause(ctx(t))
			defer cancel(nil)
			if mode == "canceled" {
				cancel(denied)
			}
			peers, _ := peerSignals(t, ids)
			res, err := pairPeers(run, host, peers[0], peers[1], PairOptions{})
			if !reflect.DeepEqual(res, PairResult{}) {
				t.Errorf("premature result: %+v", res)
			}
			switch mode {
			case "deny", "panic":
				if calls != 1 || !errors.Is(err, holepunch.ErrDenied) {
					t.Fatalf("calls %d, err %v", calls, err)
				}
				if ids[0][0] != 0 || ids[1][0] != 0 {
					t.Fatal("policy mutated caller's identities")
				}
				if mode == "deny" && !errors.Is(err, denied) {
					t.Fatal(err)
				}
				if mode == "panic" {
					if _, ok := errors.AsType[*holepunch.PanicError](err); !ok {
						t.Fatal(err)
					}
				}
			case "closed":
				if calls != 0 || !errors.Is(err, holepunch.ErrClosed) {
					t.Fatalf("calls %d, err %v", calls, err)
				}
			case "canceled":
				if calls != 0 || !errors.Is(err, denied) {
					t.Fatalf("calls %d, err %v", calls, err)
				}
			default:
				if calls != 0 || reasonOf(err) != protocol.ReasonInvalidArgument {
					t.Fatalf("calls %d, err %v", calls, err)
				}
			}
			checkNoDisclosure(t, peers[:]...)
		})
	}
}

func TestPairPendingAdmission(t *testing.T) {
	run, cancel := context.WithCancelCause(ctx(t))
	defer cancel(nil)
	entered := make(chan struct{})
	var calls atomic.Int32
	host := testHost(t, HostConfig{NoObserver: true, Limits: Limits{MaxPending: 1}, Policy: holepunch.PolicyFuncs{
		Pair: func(ctx context.Context, _, _ holepunch.PeerID) error {
			if calls.Add(1) == 1 {
				close(entered)
			}
			<-ctx.Done()
			return context.Cause(ctx)
		},
	}})
	ids := [2]holepunch.PeerID{{1}, {2}}
	first, _ := peerSignals(t, ids)
	done := make(chan error, 1)
	go func() { _, err := pairPeers(run, host, first[0], first[1], PairOptions{}); done <- err }()
	select {
	case <-entered:
	case <-run.Done():
		t.Fatal("policy did not start")
	}
	next, _ := peerSignals(t, ids)
	if _, err := pairPeers(ctx(t), host, next[0], next[1], PairOptions{}); reasonOf(err) != protocol.ReasonServerBusy || calls.Load() != 1 {
		t.Fatalf("limit: calls %d, err %v", calls.Load(), err)
	}
	checkNoDisclosure(t, next[:]...)
	stop := errors.New("revoke admission")
	cancel(stop)
	select {
	case err := <-done:
		if !errors.Is(err, stop) {
			t.Fatal(err)
		}
	case <-ctx(t).Done():
		t.Fatal("admission did not finish")
	}
	checkNoDisclosure(t, first[:]...)
}

func TestPairResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reports int
		modes   [2]protocol.SessionMode
		want    protocol.SessionMode
	}{
		{"both", 2, [2]protocol.SessionMode{protocol.ModeBackground, protocol.ModeBackground}, protocol.ModeBackground},
		{"one", 1, [2]protocol.SessionMode{protocol.ModeBackground, protocol.ModeInteractive}, protocol.ModeInteractive},
		{"canceled", 0, [2]protocol.SessionMode{}, protocol.ModeInteractive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := timeshim.NewFake(time.Unix(1000, 0))
			cfg := HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll(), Env: holepunch.Env{Clock: clock}}
			if tc.reports == 1 {
				cfg.TTL.ConfirmLinger = -1
			}
			h := testHost(t, cfg)
			run, cancel := context.WithCancelCause(ctx(t))
			defer cancel(nil)
			peers, locals := peerSignals(t, [2]holepunch.PeerID{{0, 0xff, 1}, {0, 0xff, 2}})
			type outcome struct {
				res PairResult
				err error
			}
			done := make(chan outcome, 1)
			go func() {
				res, err := pairPeers(run, h, peers[0], peers[1], PairOptions{Mode: protocol.ModeBackground})
				done <- outcome{res, err}
			}()
			var clients [2]*simclient.Client
			var starts [2]*protocol.PunchStart
			for i, sig := range locals {
				c, err := simclient.New(sig, roleOf(i), simclient.Options{Clock: clock})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				clients[i] = c
				starts[i] = expect[protocol.PunchStart](t, c)
			}
			if starts[0].SessionID != starts[1].SessionID {
				t.Fatal("roles got different sessions")
			}
			clock.Advance(23 * time.Millisecond)
			stop := errors.New("admission canceled")
			if tc.reports == 0 {
				cancel(stop)
			} else {
				for i, c := range clients {
					rep := simclient.Report(*starts[i], 1, "", fam(i, simclient.OpenTraits))
					rep.Mode = tc.modes[i]
					send(t, c, rep)
				}
				for i, c := range clients {
					sum := expect[protocol.ProbeSummary](t, c)
					send(t, c, simclient.Ready(sum, roleOf(i), 1))
				}
				for _, c := range clients {
					expect[protocol.PunchGo](t, c)
				}
				for i := range tc.reports {
					msg := simclient.Success(starts[i].SessionID, roleOf(i), scriptedPath(i, 1))
					msg.Stats = protocol.Stats{Sent: uint32(i + 1), Drops: map[string]uint32{protocol.DropReplay: uint32(i + 4)}}
					send(t, clients[i], msg)
				}
			}
			var out outcome
			select {
			case out = <-done:
			case <-ctx(t).Done():
				t.Fatal("pair did not finish")
			}
			res := out.res
			if res.Duration != 23*time.Millisecond {
				t.Fatalf("duration %s", res.Duration)
			}
			if tc.reports == 0 {
				if !errors.Is(out.err, stop) || res.Rounds != 0 || res.Mode != "" || res.PairClass != "" || res.Reported != [2]bool{} {
					t.Fatalf("early cancel: %+v, %v", res, out.err)
				}
				return
			}
			if out.err != nil || res.Rounds != 1 || res.PairClass == "" || res.Mode != tc.want {
				t.Fatalf("%+v, %v", res, out.err)
			}
			for i := range res.Reported {
				if i < tc.reports {
					want := scriptedPath(i, 1)
					if !res.Reported[i] || res.Path[i] == nil || res.Path[i].Remote != want.Remote || res.Stats[i].Sent != uint32(i+1) || res.Stats[i].Drops[protocol.DropReplay] != uint32(i+4) {
						t.Fatalf("role %d: %+v", i, res)
					}
				} else if res.Reported[i] || res.Path[i] != nil || !reflect.DeepEqual(res.Stats[i], protocol.Stats{}) {
					t.Fatalf("missing report %d: %+v", i, res)
				}
			}
		})
	}
}

// TestHostBorrowedBase exercises the owner at the actual Host boundary,
// including rollback after the first extra listener was already opened.
func TestHostBorrowedBase(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "pair", true: "partial bind"}[fail], func(t *testing.T) {
			run := ctx(t)
			n := nattest.NewNetwork()
			t.Cleanup(func() { _ = n.Close() })
			pub := n.PublicHost(netip.IPv4Unspecified())
			base, err := pub.ListenUDP(run, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), 43000), "base")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = base.Close() })
			if fail {
				held, err := pub.ListenUDP(run, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), 43002), "reserved")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = held.Close() })
			}
			before := pub.Stats()
			cfg := HostConfig{Base: base, Env: holepunch.Env{Net: pub}, Policy: holepunchtest.AllowAll(), PortCount: 3, PublicAddrs: pub.Addrs()}
			h, err := NewHost(run, cfg)
			if fail {
				if err == nil || h != nil {
					t.Fatalf("partly bound host %v, %v", h, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = h.Close() })
				diag := h.Diagnose()
				if len(diag.Bound) < 3 || len(diag.Announced) < 3 {
					t.Fatalf("observers: %+v", diag)
				}
				for _, a := range diag.Announced {
					if a.Addr() != pub.Addrs()[0] {
						t.Fatalf("unreachable announcement: %v", a)
					}
				}
				diag.Bound[0], diag.Announced[0] = netip.AddrPort{}, netip.AddrPort{}
				if next := h.Diagnose(); !next.Bound[0].IsValid() || !next.Announced[0].IsValid() {
					t.Fatal("Diagnose exposed mutable address slices")
				}
				p, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
				done := make(chan error, 1)
				go func() { _, err := pairPeers(run, h, p[0], p[1], PairOptions{}); done <- err }()
				if _, err := signals[0].Recv(run); err != nil {
					t.Fatal(err)
				}
				if err := h.Close(); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					if !errors.Is(err, holepunch.ErrClosed) {
						t.Fatal(err)
					}
				case <-run.Done():
					t.Fatal("Pair did not join")
				}
			}
			after := pub.Stats()
			if after.SocketsOpened-after.SocketsClosed != before.SocketsOpened-before.SocketsClosed {
				t.Fatalf("live sockets before=%d after=%d", before.SocketsOpened-before.SocketsClosed, after.SocketsOpened-after.SocketsClosed)
			}
			sender := n.PublicHost(netip.IPv4Unspecified())
			pc, err := sender.ListenUDP(run, "udp4", netip.AddrPort{}, "sender")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = pc.Close() }()
			if _, err := pc.WriteToUDPAddrPort([]byte{7}, netip.AddrPortFrom(pub.Addrs()[0], 43000)); err != nil {
				t.Fatal(err)
			}
			// An expired deadline left by Host.Close would reject this queued
			// packet. Close the socket only at the test's outer hard deadline.
			stop := context.AfterFunc(run, func() { _ = base.Close() })
			defer stop()
			var b [1]byte
			if got, _, err := base.ReadFrom(b[:]); err != nil || got != 1 || b[0] != 7 {
				t.Fatalf("borrowed socket after Host: n=%d data=%v err=%v", got, b, err)
			}
		})
	}
}

func TestPairPeerQuotaUsesAllIdentityBytes(t *testing.T) {
	// Disturb the policy's copy, including the distinguishing last byte.
	// Calls performing admission must continue to use the authenticated ID.
	policy := holepunch.PolicyFuncs{Pair: func(_ context.Context, a, b holepunch.PeerID) error { clear(a); clear(b); return nil }}
	h := testHost(t, HostConfig{Policy: policy, NoObserver: true, Limits: Limits{MaxPerInitiatorKey: 1, MaxPerResponderKey: 1}})
	run := ctx(t)
	begin := func(tail byte) chan error {
		t.Helper()
		p, signals := peerSignals(t, [2]holepunch.PeerID{{0xff, 0, tail}, {0xef, 0, tail}})
		done := make(chan error, 1)
		go func() { _, err := pairPeers(run, h, p[0], p[1], PairOptions{}); done <- err }()
		if _, err := signals[0].Recv(run); err != nil {
			t.Fatalf("identity %d refused: %v", tail, err)
		}
		return done
	}
	first, other := begin(1), begin(2)
	p, _ := peerSignals(t, [2]holepunch.PeerID{{0xff, 0, 1}, {3}})
	if _, err := pairPeers(run, h, p[0], p[1], PairOptions{}); reasonOf(err) != protocol.ReasonServerBusy {
		t.Fatalf("live peer's quota: %v", err)
	}
	checkNoDisclosure(t, p[:]...)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	for _, done := range []chan error{first, other} {
		select {
		case err := <-done:
			if !errors.Is(err, holepunch.ErrClosed) {
				t.Fatal(err)
			}
		case <-run.Done():
			t.Fatal("Pair did not exit")
		}
	}
}

func TestHostInvalidArguments(t *testing.T) {
	var typedNil *holepunch.PolicyFuncs
	for _, cfg := range []HostConfig{
		{NoObserver: true},
		{NoObserver: true, Policy: typedNil},
		{NoObserver: true, Policy: holepunchtest.AllowAll(), Env: holepunch.Env{Net: (*nattest.Host)(nil)}},
		{NoObserver: true, Policy: holepunchtest.AllowAll(), Env: holepunch.Env{Clock: (*timeshim.Fake)(nil)}},
		{NoObserver: true, Policy: holepunchtest.AllowAll(), Targets: TargetsVerifiedOnly},
		{NoObserver: true, Policy: holepunchtest.AllowAll(), PortCount: 3},
		{NoObserver: true, Policy: holepunchtest.AllowAll(), MaxPeerIDBytes: -1},
	} {
		if h, err := NewHost(ctx(t), cfg); h != nil || reasonOf(err) != protocol.ReasonInvalidArgument {
			t.Fatalf("invalid host: handle=%v, err=%v", h != nil, err)
		}
	}
	h := testHost(t, HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll()})
	for _, name := range []string{"nil", "typed nil", "mode", "family", "zero host"} {
		t.Run(name, func(t *testing.T) {
			peers, _ := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
			a := peers[0]
			var options PairOptions
			host := h
			switch name {
			case "nil":
				a.Signal = nil
			case "typed nil":
				a.Signal = (*recordedSignal)(nil)
			case "mode":
				options.Mode = "bad"
			case "family":
				options.PreferredFamily = "bad"
			case "zero host":
				host = &Host{}
			}
			if _, err := host.Open(ctx(t), a, peers[1].ID, options); reasonOf(err) != protocol.ReasonInvalidArgument {
				t.Fatal(err)
			}
			if a.Signal == peers[0].Signal {
				checkNoDisclosure(t, peers[0])
			} else {
				_ = peers[0].Signal.Close()
			}
			_ = peers[1].Signal.Close()
		})
	}
}

func TestPairRejectsUnusableSignalKeys(t *testing.T) {
	h := testHost(t, HostConfig{NoObserver: true, Policy: holepunch.PolicyFuncs{
		Pair: func(context.Context, holepunch.PeerID, holepunch.PeerID) error {
			t.Error("invalid signal reached policy")
			return holepunch.ErrDenied
		},
	}})
	for _, name := range []string{"slice", "interface containing slice", "NaN"} {
		t.Run(name, func(t *testing.T) {
			peers, _ := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
			p := peers
			sig := p[0].Signal
			switch name {
			case "slice":
				p[0].Signal = struct {
					holepunch.Signal
					data []byte
				}{sig, []byte{1}}
			case "interface containing slice":
				p[0].Signal = struct {
					holepunch.Signal
					data any
				}{sig, []byte{1}}
			case "NaN":
				p[0].Signal = struct {
					holepunch.Signal
					data float64
				}{sig, math.NaN()}
			}
			if _, err := h.Open(ctx(t), p[0], p[1].ID, PairOptions{}); reasonOf(err) != protocol.ReasonInvalidArgument {
				t.Fatalf("got %v, want invalid argument", err)
			}
			checkNoDisclosure(t, peers[0])
			_ = peers[1].Signal.Close()
		})
	}
}

func TestPairAdmissionDeadline(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1000, 0))
	entered := make(chan struct{})
	h := testHost(t, HostConfig{Policy: holepunch.PolicyFuncs{Pair: func(ctx context.Context, _, _ holepunch.PeerID) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}}, Env: holepunch.Env{Clock: clock}, TTL: TTLConfig{BindTimeout: 3 * time.Second}, NoObserver: true})
	run := ctx(t)
	peers, _ := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	done := make(chan error, 1)
	go func() { _, err := pairPeers(run, h, peers[0], peers[1], PairOptions{}); done <- err }()
	select {
	case <-entered:
	case <-run.Done():
		t.Fatal("policy did not start")
	}
	clock.Advance(3 * time.Second)
	select {
	case err := <-done:
		if reasonOf(err) != protocol.ReasonControlTimeout || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-run.Done():
		t.Fatal("policy budget did not interrupt Pair")
	}
	checkNoDisclosure(t, peers[:]...)
}

type observerNetwork struct {
	holepunch.Network
	ip netip.Addr
}

func (n *observerNetwork) InterfaceAddrs() ([]net.Interface, [][]netip.Prefix, error) {
	return []net.Interface{{Name: "uplink", Flags: net.FlagUp}}, [][]netip.Prefix{{netip.PrefixFrom(n.ip, n.ip.BitLen())}}, nil
}

func TestHostRefreshesWildcardAnnouncement(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	pub := n.PublicHost(netip.IPv4Unspecified(), netip.IPv4Unspecified())
	ips := pub.Addrs()
	env := &observerNetwork{Network: pub, ip: ips[0]}
	host := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), Env: holepunch.Env{Net: env}, Groups: []natprobe.ObserverGroup{{Bind: netip.IPv4Unspecified()}}})
	check := func(diag HostDiag, ip netip.Addr) {
		t.Helper()
		if len(diag.Announced) != 3 {
			t.Fatalf("announced %v", diag.Announced)
		}
		for _, a := range diag.Announced {
			if a.Addr() != ip {
				t.Fatalf("announced %v, want %v", a, ip)
			}
		}
	}
	before := host.Diagnose()
	check(before, ips[0])
	env.ip = ips[1]
	peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	run, cancel := context.WithCancel(ctx(t))
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := pairPeers(run, host, peers[0], peers[1], PairOptions{}); done <- err }()
	client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	start := expect[protocol.PunchStart](t, client)
	if len(start.Probe.Observers) != 3 {
		t.Fatal(start.Probe.Observers)
	}
	for _, obs := range start.Probe.Observers {
		if obs.Addr.Addr() != ips[1] {
			t.Fatalf("advertised stale route %v", obs.Addr)
		}
	}
	check(before, ips[0])
	check(host.Diagnose(), ips[1])
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx(t).Done():
		t.Fatal("Pair did not cancel")
	}
}

func TestHostPeerAnnouncementsAndMapping(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	server := n.PublicHost(netip.IPv4Unspecified())
	public := server.Addrs()[0]
	local := netip.AddrFrom4([4]byte{10, 0, 0, 1})
	otherPublic := netip.AddrFrom4([4]byte{198, 51, 100, 2})
	linkLocal := netip.AddrFrom4([4]byte{169, 254, 1, 1})
	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	off := false
	var responderAnnouncements atomic.Int32
	h := testHost(t, HostConfig{
		Env: holepunch.Env{Net: server}, PublicAddrs: []netip.Addr{public}, Policy: holepunchtest.AllowAll(),
		PortMapping: protocol.PortMappingPolicy{EnablePCP: &off, LeaseSeconds: 120},
		Announce: func(_ context.Context, info AnnounceInfo) []netip.Addr {
			if info.Role == protocol.RoleResponder {
				responderAnnouncements.Add(1)
			}
			if !slices.Equal(info.Shared, []netip.Addr{public}) || info.ClientPublic != (info.Role == protocol.RoleResponder) {
				t.Errorf("announce input: %+v", info)
			}
			return []netip.Addr{info.ReportedServer, info.ControlLocal, public, linkLocal, loopback, info.ReportedServer}
		},
	})
	for index, mapping := range []*protocol.PortMappingPolicy{nil, {EnableUPnP: &off, LeaseSeconds: 60}} {
		func() {
			peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
			peers[0].Addresses = PeerAddresses{Client: local, ReportedServer: local}
			run, cancel := context.WithCancel(ctx(t))
			defer cancel()
			pair, err := h.Open(run, peers[0], peers[1].ID, PairOptions{PortMapping: mapping})
			if err != nil {
				t.Fatal(err)
			}
			if got := responderAnnouncements.Load(); got != int32(index) {
				t.Fatalf("responder announced before Join: %d", got)
			}
			addresses := PeerAddresses{Client: otherPublic, ReportedServer: local, ControlLocal: otherPublic}
			done := make(chan error, 1)
			go func() {
				_, err := pair.Join(peers[1].Signal, JoinOptions{Addresses: addresses})
				done <- err
			}()
			var shared []protocol.ObserverSpec
			for i, sig := range signals {
				c, err := simclient.New(sig, roleOf(i), simclient.Options{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				start := expect[protocol.PunchStart](t, c)
				obs := start.Probe.Observers
				want := []netip.Addr{public, local, linkLocal, loopback}
				if i == 1 {
					want = []netip.Addr{public, local, otherPublic, linkLocal, loopback}
				}
				if len(obs) != len(want)*3 {
					t.Fatalf("role %d observers = %v, want %v groups", i, obs, want)
				}
				for j, o := range obs {
					if o.Addr.Addr() != want[j/3] || o.Group != obs[j/3*3].Group {
						t.Fatalf("role %d observer %d = %v, want %v", i, j, o, want[j/3])
					}
				}
				if i == 0 {
					shared = obs[:3]
				} else if !slices.Equal(shared, obs[:3]) {
					t.Fatalf("shared observer IDs changed: %v vs %v", shared, obs[:3])
				}
				p := start.Policy.PortMapping
				if mapping == nil {
					if p.Enabled(protocol.PortMapPCP) || !p.Enabled(protocol.PortMapUPnP) || p.LeaseSeconds != 120 {
						t.Fatalf("default mapping policy: %+v", p)
					}
				} else if p.Enabled(protocol.PortMapUPnP) || !p.Enabled(protocol.PortMapPCP) || p.LeaseSeconds != 60 {
					t.Fatalf("pair mapping policy: %+v", p)
				}
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("pair finish: %v", err)
			}
		}()
	}
}

func pairPeers(ctx context.Context, host *Host, initiator, responder Peer, opt PairOptions) (PairResult, error) {
	p, err := host.Open(ctx, initiator, responder.ID, opt)
	if err != nil {
		if responder.Signal != nil && responder.Signal != initiator.Signal {
			_ = responder.Signal.Close()
		}
		return PairResult{}, err
	}
	return p.Join(responder.Signal, JoinOptions{Addresses: responder.Addresses})
}

func TestOpenProbeAndAbort(t *testing.T) {
	h := testHost(t, HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll()})
	peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	p, err := h.Open(ctx(t), peers[0], peers[1].ID, PairOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Abort(protocol.ReasonCanceled, "") })
	client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	start := expect[protocol.PunchStart](t, client)
	send(t, client, simclient.Report(*start, 1, "quic", fam(0, simclient.OpenTraits)))
	testkit.WaitFor(t, "initiator probe with responder absent", func() bool {
		state := p.s.Snapshot()
		return state.Attached == [2]bool{true, false} && state.Reported[0]
	})
	if _, err := p.Join(peers[0].Signal, JoinOptions{}); reasonOf(err) != protocol.ReasonInvalidArgument {
		t.Fatalf("accepted duplicate signal: %v", err)
	}
	if n := peers[0].Signal.(*recordedSignal).closes.Load(); n != 0 {
		t.Fatalf("duplicate Join closed initiator %d times", n)
	}
	const detail = "responder_unavailable"
	p.Abort(protocol.ReasonPeerOffline, detail)
	abort := expect[protocol.Abort](t, client)
	if abort.Reason != protocol.ReasonPeerOffline || abort.Detail != detail || abort.SessionID != start.SessionID {
		t.Fatalf("abort = %+v", abort)
	}
	result, err := p.Join(peers[1].Signal, JoinOptions{})
	if err == nil {
		t.Fatal("Join after Abort succeeded")
	}
	// Join reports the ended pair's result together with its error.
	//goland:noinspection GoDfaErrorMayBeNotNil
	if result.SessionID != start.SessionID || reasonOf(err) != abort.Reason {
		t.Fatalf("Join after Abort: %+v, %v", result, err)
	}
	checkNoDisclosure(t, peers[1])
}

type pendingSTUNNetwork struct {
	holepunch.Network
	lookupStarted chan struct{}
}

func (n pendingSTUNNetwork) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	close(n.lookupStarted)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHostStartsBeforeSTUNLookup(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	server := n.PublicHost(netip.IPv4Unspecified())
	env := pendingSTUNNetwork{Network: server, lookupStarted: make(chan struct{})}
	h := testHost(t, HostConfig{
		Env: holepunch.Env{Net: env}, Policy: holepunchtest.AllowAll(),
		PublicAddrs: server.Addrs(), STUN: []string{net.JoinHostPort("pending", "3478")},
	})
	select {
	case <-env.lookupStarted:
	case <-ctx(t).Done():
		t.Fatal("background STUN lookup did not start")
	}
	peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	p, err := h.Open(ctx(t), peers[0], peers[1].ID, PairOptions{})
	_ = peers[1].Signal.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Abort(protocol.ReasonCanceled, "") })
	client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	if start := expect[protocol.PunchStart](t, client); len(start.Probe.STUN) != 0 {
		t.Fatalf("unresolved STUN advertised: %v", start.Probe.STUN)
	}
}

func TestHostAnnounceBeforeDynamic(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	server := n.PublicHost(netip.IPv4Unspecified(), netip.IPv4Unspecified())
	dynamic, explicit := server.Addrs()[0], server.Addrs()[1]
	env := &observerNetwork{Network: server, ip: dynamic}
	h := testHost(t, HostConfig{
		Env: holepunch.Env{Net: env}, Policy: holepunchtest.AllowAll(),
		Groups: []natprobe.ObserverGroup{{Bind: netip.IPv4Unspecified(), Slots: 2}},
		Announce: func(_ context.Context, info AnnounceInfo) []netip.Addr {
			if !slices.Equal(info.Shared, []netip.Addr{dynamic}) {
				t.Errorf("shared addresses = %v", info.Shared)
			}
			return []netip.Addr{explicit}
		},
	})
	peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	p, err := h.Open(ctx(t), peers[0], peers[1].ID, PairOptions{})
	_ = peers[1].Signal.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Abort(protocol.ReasonCanceled, "") })
	client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	observers := expect[protocol.PunchStart](t, client).Probe.Observers
	var got []netip.Addr
	for _, o := range observers {
		if a := o.Addr.Addr(); !slices.Contains(got, a) {
			got = append(got, a)
		}
	}
	if !slices.Equal(got, []netip.Addr{explicit, dynamic}) {
		t.Fatalf("announcement order = %v", got)
	}
}

func TestPendingPairDone(t *testing.T) {
	var zero PendingPair
	if zero.Done() != nil {
		t.Fatal("zero pair has a completion channel")
	}
	if _, err := zero.Result(); reasonOf(err) != protocol.ReasonInvalidArgument {
		t.Fatalf("zero pair Result: %v", err)
	}
	for _, tc := range []struct {
		name   string
		end    func(*testing.T, *PendingPair, holepunch.Signal)
		reason protocol.Reason
	}{
		{"disconnect", func(t *testing.T, _ *PendingPair, sig holepunch.Signal) {
			t.Helper()
			if err := sig.Close(); err != nil {
				t.Fatal(err)
			}
		}, protocol.ReasonPeerOffline},
		{"abort", func(_ *testing.T, p *PendingPair, _ holepunch.Signal) {
			p.Abort(protocol.ReasonCanceled, "")
		}, protocol.ReasonCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHost(t, HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll(), TTL: TTLConfig{BindTimeout: time.Minute}})
			peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
			p, err := h.Open(t.Context(), peers[0], peers[1].ID, PairOptions{})
			if err != nil {
				t.Fatal(err)
			}
			client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })
			start := expect[protocol.PunchStart](t, client)
			done := p.Done()
			select {
			case <-done:
				t.Fatal("pair ended before termination")
			default:
			}
			tc.end(t, p, signals[0])
			select {
			case <-done:
			case <-ctx(t).Done():
				t.Fatal("pair did not signal termination")
			}
			ended, err := p.Result()
			if ended.SessionID != start.SessionID || reasonOf(err) != tc.reason {
				t.Fatalf("Result = %q, %v, want %q", ended.SessionID, err, tc.reason)
			}
			result, err := p.Join(peers[1].Signal, JoinOptions{})
			if result.SessionID != start.SessionID || reasonOf(err) != tc.reason {
				t.Fatalf("late join = %q, %v, want %q", result.SessionID, err, tc.reason)
			}
			checkNoDisclosure(t, peers[1])
		})
	}
}

func TestHostFamilyRestriction(t *testing.T) {
	v4 := []protocol.Family{protocol.FamilyUDP4}
	h := testHost(t, HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll(), Families: v4})
	peers, _ := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	unused := peers[1].Signal
	t.Cleanup(func() { _ = unused.Close() })
	if _, err := h.Open(ctx(t), peers[0], peers[1].ID, PairOptions{Families: []protocol.Family{protocol.FamilyUDP6}}); reasonOf(err) != protocol.ReasonInvalidArgument {
		t.Fatalf("disjoint host and pair restrictions: %v", err)
	}
	checkNoDisclosure(t, peers[0])

	peers, signals := peerSignals(t, [2]holepunch.PeerID{{1}, {2}})
	p, err := h.Open(ctx(t), peers[0], peers[1].ID, PairOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Abort(protocol.ReasonCanceled, "")
	client, err := simclient.New(signals[0], protocol.RoleInitiator, simclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	start := expect[protocol.PunchStart](t, client)
	if !slices.Equal(start.Probe.Families, v4) {
		t.Fatalf("punch_start offered families %v, want %v", start.Probe.Families, v4)
	}
	send(t, client, simclient.Report(*start, 1, "quic", v6Host(0)))
	if abort := expect[protocol.Abort](t, client); abort.Reason != protocol.ReasonNoProbeEndpoint {
		t.Fatalf("unsupported address family: %v", abort.Reason)
	}
	_, err = p.Join(peers[1].Signal, JoinOptions{})
	if reasonOf(err) != protocol.ReasonNoProbeEndpoint {
		t.Fatalf("late join: %v", err)
	}
	checkNoDisclosure(t, peers[1])
}

func TestObserverRetryPerPeer(t *testing.T) {
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	server := n.PublicHost(netip.IPv4Unspecified())
	h := testHost(t, HostConfig{Env: holepunch.Env{Net: server}, Policy: holepunchtest.AllowAll(), PublicAddrs: server.Addrs(), SharedPort: true, ObserverRetry: time.Minute})
	pc, err := server.Listen("udp4", netip.AddrPortFrom(server.Addrs()[0], 443))
	if err != nil {
		t.Fatal(err)
	}
	if !h.AttachShared(protocol.FamilyUDP4, pc) {
		t.Fatal("shared socket rejected")
	}
	o := h.observer
	spec := o.server.ProbeSpec()
	list := spec.Observers
	if len(list) != 4 || list[0].Addr.Port() != 443 {
		t.Fatalf("expected shared, then dedicated ports: %v", list)
	}
	now := time.Unix(1, 0)
	var rows []protocol.RowReport
	for _, obs := range list {
		rows = append(rows, protocol.RowReport{Observer: obs.ID})
	}
	rows[0].Observed = list[0].Addr
	report := &protocol.ProbeReport{Families: []protocol.FamilyReport{{Family: protocol.FamilyUDP4, Sockets: []protocol.SocketReport{{Rows: rows}}}}}
	o.learn("a", spec, report, now)
	selected := func(peer string, at time.Time) int { return len(o.available(peer, slices.Clone(list), at)) }
	if selected("a", now) != 1 || selected("b", now) != 4 || selected("a", now.Add(time.Minute)) != 4 {
		t.Fatal("observer cooldown did not isolate peer and expire")
	}
	rows[0].Observed = netip.AddrPort{}
	report.Families[0].STUN = []protocol.RowReport{{Observed: list[0].Addr}}
	o.learn("a", spec, report, now)
	if selected("a", now) != 0 {
		t.Fatal("failed observers should give way to STUN")
	}
}
