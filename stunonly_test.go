package holepunch_test

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
)

// A coordinator without observers hands out STUN servers: the peers learn
// their addresses there and the coordinator shows none of its own.
func TestCoordinatorWithSTUNOnly(t *testing.T) {
	t.Parallel()
	nat := func(n *nattest.Network, cfg nattest.NATConfig) *nattest.Host { return n.NAT(cfg).Host() }
	for _, tc := range []struct {
		name    string
		hosts   func(*nattest.Network) [2]*nattest.Host
		servers int // that answer, of two
		refuse  bool
		ok      bool
	}{
		{name: "two NATs", servers: 2, ok: true, hosts: func(n *nattest.Network) [2]*nattest.Host {
			return [2]*nattest.Host{nat(n, nattest.PortRestricted()), nat(n, nattest.PortRestricted())}
		}},
		{name: "one server silent", servers: 1, ok: true, hosts: func(n *nattest.Network) [2]*nattest.Host {
			return [2]*nattest.Host{nat(n, nattest.PortRestricted()), nat(n, nattest.RestrictedCone())}
		}},
		{name: "one NAT", servers: 2, ok: true, hosts: func(n *nattest.Network) [2]*nattest.Host {
			home := n.NAT(nattest.PortRestricted())
			return [2]*nattest.Host{home.Host(), home.Host()}
		}},
		{name: "no server answers a public host", ok: true, hosts: func(n *nattest.Network) [2]*nattest.Host {
			return [2]*nattest.Host{n.PublicHost(netip.IPv4Unspecified()), n.PublicHost(netip.IPv4Unspecified())}
		}},
		{name: "no server answers", hosts: func(n *nattest.Network) [2]*nattest.Host {
			return [2]*nattest.Host{nat(n, nattest.PortRestricted()), nat(n, nattest.PortRestricted())}
		}},
		{name: "not permitted", servers: 2, refuse: true, hosts: func(n *nattest.Network) [2]*nattest.Host {
			return [2]*nattest.Host{nat(n, nattest.PortRestricted()), nat(n, nattest.PortRestricted())}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			n := nattest.NewNetwork(nattest.WithSeed(1))
			t.Cleanup(func() { _ = n.Close() })
			var servers []string
			var serving sync.WaitGroup
			t.Cleanup(serving.Wait)
			for i := range 2 {
				h := n.PublicHost(netip.IPv4Unspecified())
				at := netip.AddrPortFrom(h.Addrs()[0], 3478)
				servers = append(servers, at.String())
				if i >= tc.servers {
					continue
				}
				pc, err := h.Listen("udp4", at)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pc.Close() })
				serving.Go(func() { _ = stun.Serve(pc) })
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			server := n.PublicHost(netip.IPv4Unspecified())
			host, err := coord.NewHost(ctx, coord.HostConfig{Env: holepunch.Env{Net: server}, Policy: holepunchtest.AllowAll(), NoObserver: true, STUN: servers})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = host.Close() }()

			hosts := tc.hosts(n)
			var peers [2]coord.Peer
			var sessions [2]*holepunch.Session
			var errs [2]error
			var wg sync.WaitGroup
			for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
				client, end := holepunchtest.SignalPair()
				peers[i] = coord.Peer{ID: holepunch.PeerID{byte(i + 1)}, Signal: end}
				wg.Go(func() {
					sessions[i], errs[i] = holepunch.Punch(ctx, client, holepunch.Options{Env: holepunch.Env{Net: hosts[i]}, ExpectRole: role,
						Sockets: holepunch.SocketOptions{ThirdPartySTUN: !tc.refuse}})
				})
			}
			_, pairErr := pairPeers(ctx, host, peers[0], peers[1], coord.PairOptions{})
			wg.Wait()
			for _, s := range sessions {
				if s != nil {
					t.Cleanup(func() { _ = s.Close() })
				}
			}
			if err := errors.Join(pairErr, errs[0], errs[1]); (err == nil) != tc.ok {
				t.Fatalf("got %v, want success %v", err, tc.ok)
			}
			if server.OpenSockets() != 0 {
				t.Error("the coordinator opened a socket")
			}
		})
	}
}
