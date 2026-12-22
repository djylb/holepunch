package tcppath_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/holepunch/tcpsock"
)

// Windows simultaneous mode is outbound only. Exercise the shared source
// port with a listening peer, then verify refusal without a listener.
func TestSimultaneous(t *testing.T) {
	testPair(t, [2]tcppath.Mode{tcppath.Passive, tcppath.Simultaneous})
	ctx, cancel := context.WithTimeout(t.Context(), 3*guard)
	defer cancel()
	peer, err := tcpsock.NewDialer(ctx, loopback())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	released := 0
	c, err := tcppath.Connect(ctx, tcppath.Options{
		Local: loopback(), Mode: tcppath.Simultaneous, Policy: tcppath.Policy{Redials: -1},
		Exchange: func(_ context.Context, local netip.AddrPort, _ tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			// Probe our own port before dialing. A listener would accept this.
			probe, err := peer.DialContext(ctx, local)
			if probe != nil {
				_ = probe.Close()
			}
			if !errors.Is(err, syscall.Errno(10061)) {
				t.Errorf("inbound probe: %v", err)
			}
			return peer.LocalAddr(), func() error { released++; return nil }, nil
		},
		Authenticate: func(context.Context, net.Conn) (net.Conn, error) { panic("unexpected authentication") },
	})
	var te *tcppath.Error
	if c != nil || released != 1 || !errors.As(err, &te) || te.Reason != tcppath.ReasonReset || !errors.Is(err, syscall.Errno(10061)) {
		t.Fatalf("conn %v releases %d refusal %v", c, released, err)
	}
}
