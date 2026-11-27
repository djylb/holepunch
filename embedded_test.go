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
	_, pairErr := host.Pair(ctx, peers[0], peers[1], coord.PairOptions{})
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
