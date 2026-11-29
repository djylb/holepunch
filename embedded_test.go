package holepunch_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// The coordinator runs in process with the clients: each control stream is
// a net.Pipe consumed by StreamSignal.
func TestEmbeddedCoordinatorPipe(t *testing.T) {
	for _, tc := range []struct {
		name       string
		noObserver bool
	}{
		{"two NATs", false},
		{"public peers without observers", true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkEmbeddedPair(t, tc.noObserver) })
	}
}

func checkEmbeddedPair(t *testing.T, noObserver bool) {
	t.Helper()
	n := nattest.NewNetwork(nattest.WithSeed(1))
	defer func() { _ = n.Close() }()
	server := n.PublicHost(netip.IPv4Unspecified())
	var hosts [2]*nattest.Host
	for i := range hosts {
		if noObserver {
			hosts[i] = n.PublicHost(netip.IPv4Unspecified())
		} else {
			hosts[i] = n.NAT(nattest.PortRestricted()).Host()
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	host, err := coord.NewHost(ctx, coord.HostConfig{Env: holepunch.Env{Net: server}, Policy: holepunchtest.AllowAll(), NoObserver: noObserver, Targets: coord.TargetsBounded})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := host.Close(); err != nil {
			t.Errorf("host close: %v", err)
		}
		for i, h := range []*nattest.Host{server, hosts[0], hosts[1]} {
			if open := h.OpenSockets(); open != 0 {
				t.Errorf("host %d kept %d sockets after shutdown", i, open)
			}
		}
	}()
	var wg sync.WaitGroup
	var sessions [2]*holepunch.Session
	var errs [2]error
	var peers [2]coord.Peer
	for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		clientEnd, coordEnd := net.Pipe()
		peers[i] = coord.Peer{ID: holepunch.PeerID{byte(i + 1)}, Signal: holepunch.StreamSignal(coordEnd)}
		wg.Go(func() {
			sessions[i], errs[i] = holepunch.Punch(ctx, holepunch.StreamSignal(clientEnd), holepunch.Options{
				Env: holepunch.Env{Net: hosts[i]}, ExpectRole: role,
			})
		})
	}
	_, pairErr := pairPeers(ctx, host, peers[0], peers[1], coord.PairOptions{})
	wg.Wait()
	for _, s := range sessions {
		if s != nil {
			if noObserver && !slices.Contains(s.Diagnostics().Warn, protocol.WarnUnverifiedTargets) {
				t.Error("missing warning for unverified targets")
			}
			if err := s.Close(); err != nil {
				t.Errorf("session close: %v", err)
			}
		}
	}
	if err := errors.Join(pairErr, errs[0], errs[1]); err != nil {
		t.Fatal(err)
	}
}

func TestEmbeddedAddressFamilies(t *testing.T) {
	v4 := []protocol.Family{protocol.FamilyUDP4}
	both := []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6}
	for _, tc := range []struct {
		name               string
		host, pair, client []protocol.Family
		inferred           bool
	}{
		{name: "client inferred", inferred: true},
		{name: "client explicit", client: v4},
		{name: "host restricts both clients", host: v4, client: both},
		{name: "pair narrows host", host: both, pair: v4, client: both},
		{name: "pair inherits host intersection", host: v4, pair: both, client: both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkEmbeddedFamilies(t, tc.host, tc.pair, tc.client, tc.inferred)
		})
	}
}

func checkEmbeddedFamilies(t *testing.T, hostFamilies, pairFamilies, clientFamilies []protocol.Family, inferred bool) {
	t.Helper()
	run, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	host, err := coord.NewHost(run, coord.HostConfig{
		Policy: holepunchtest.AllowAll(), NoObserver: true, Targets: coord.TargetsBounded, Families: hostFamilies,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	var peers [2]coord.Peer
	var sessions [2]*holepunch.Session
	var errs [2]error
	var wg sync.WaitGroup
	for i := range peers {
		machine := n.PublicHost(netip.IPv4Unspecified(), netip.IPv6Unspecified())
		opts := holepunch.Options{Env: holepunch.Env{Net: machine}}
		if i == 0 || len(hostFamilies) != 0 {
			opts.Env.Net = ipv4OnlyNetwork{Network: machine, t: t}
			opts.Sockets.Families = clientFamilies
			if inferred {
				opts.Sockets.LocalAddrs = machine.Addrs()[:1]
			}
		}
		client, server := holepunchtest.SignalPair()
		peers[i] = coord.Peer{ID: holepunch.PeerID{byte(i + 1)}, Signal: server}
		wg.Go(func() { sessions[i], errs[i] = holepunch.Punch(run, client, opts) })
	}
	result, pairErr := pairPeers(run, host, peers[0], peers[1], coord.PairOptions{PreferredFamily: protocol.FamilyUDP6, Families: pairFamilies})
	wg.Wait()
	for i, s := range sessions {
		if s == nil {
			continue
		}
		if !slices.Contains(s.Diagnostics().Warn, protocol.WarnUnverifiedTargets) {
			t.Errorf("peer %d missing bounded-target warning", i)
		}
		if path := s.Result().Path; path.Family != protocol.FamilyUDP4 {
			t.Errorf("peer %d used %v", i, path.Family)
		}
		for _, round := range s.Diagnostics().Rounds {
			for _, side := range round.Sides {
				if side.Family != protocol.FamilyUDP4 {
					t.Errorf("peer %d received target plan for %v", i, side.Family)
				}
			}
		}
		_ = s.Close()
	}
	if err := errors.Join(pairErr, errs[0], errs[1]); err != nil || result.SessionID == "" {
		t.Fatalf("pair result: %v, %v", result.SessionID, err)
	}
}

type ipv4OnlyNetwork struct {
	holepunch.Network
	t *testing.T
}

func (n ipv4OnlyNetwork) ListenPacket(ctx context.Context, network string, addr netip.AddrPort, purpose string) (net.PacketConn, error) {
	if network != "udp4" {
		n.t.Errorf("restricted endpoint opened %v", network)
	}
	return n.Network.ListenPacket(ctx, network, addr, purpose)
}
