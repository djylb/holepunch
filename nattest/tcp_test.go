package nattest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

func tcpEndpoint(t *testing.T, h *Host, port uint16) *TCPEndpoint {
	t.Helper()
	e, err := h.ListenTCP(t.Context(), netip.AddrPortFrom(h.Addrs()[0], port))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func tcpDial(t *testing.T, e *TCPEndpoint, to netip.AddrPort) (net.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return e.DialContext(ctx, to)
}

func tcpAddrOf(a net.Addr) netip.AddrPort { return a.(*net.TCPAddr).AddrPort() }

func TestTCPThroughNAT(t *testing.T) {
	for _, tc := range []struct {
		name            string
		cfg             NATConfig
		stranger, other bool // a third address, another port of the contacted one
	}{
		{"full cone", FullCone(), true, true},
		{"restricted", RestrictedCone(), false, true},
		{"port restricted", PortRestricted(), false, false},
		{"symmetric", SymmetricSeq(1), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n := NewNetwork(WithSeed(3), WithCoreLink(LinkConfig{Delay: 10 * time.Millisecond}))
				server, third := n.PublicHost(), n.PublicHost()
				inside := n.NAT(tc.cfg).Host()
				srv, in := tcpEndpoint(t, server, 80), tcpEndpoint(t, inside, 5000)
				out, err := tcpDial(t, in, srv.LocalAddr())
				if err != nil {
					t.Fatal(err)
				}
				peer, err := srv.Accept()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := out.Write([]byte("hello")); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 5)
				if _, err := io.ReadFull(peer, b); err != nil || string(b) != "hello" {
					t.Fatalf("read %q, %v", b, err)
				}
				outside := tcpAddrOf(peer.RemoteAddr())
				for _, from := range []struct {
					h  *Host
					ok bool
				}{{third, tc.stranger}, {server, tc.other}} {
					c, err := tcpDial(t, tcpEndpoint(t, from.h, 0), outside)
					if (err == nil) != from.ok {
						t.Fatalf("dial %v: %v, want success %v", outside, err, from.ok)
					}
					if err == nil {
						got, err := in.Accept()
						if err != nil || tcpAddrOf(got.RemoteAddr()) != tcpAddrOf(c.LocalAddr()) {
							t.Fatalf("accepted %v, %v", got, err)
						}
					}
				}
				if err := n.Close(); err != nil {
					t.Fatal(err)
				}
				if open := inside.OpenSockets() + server.OpenSockets() + third.OpenSockets(); open != 0 {
					t.Fatalf("%d sockets left after Close", open)
				}
			})
		})
	}
}

func TestTCPEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := NewNetwork(WithSeed(4))
		server := n.PublicHost()
		nat := n.NAT(FullCone())
		srv, in := tcpEndpoint(t, server, 80), tcpEndpoint(t, nat.Host(), 0)
		pair := func() (a, b net.Conn) {
			a, err := tcpDial(t, in, srv.LocalAddr())
			if err != nil {
				t.Fatal(err)
			}
			b, err = srv.Accept()
			if err != nil {
				t.Fatal(err)
			}
			return a, b
		}
		a, b := pair()
		_, _ = b.Write([]byte("x"))
		_ = b.Close()
		if got, err := io.ReadAll(a); err != nil || string(got) != "x" {
			t.Fatalf("read %q, %v before the end", got, err)
		}
		_ = a.Close()

		// A device that forgot the mapping makes a new one: the server does
		// not know the connection and resets it.
		a, b = pair()
		nat.Rebind(nil)
		_, _ = a.Write([]byte("x"))
		if _, err := a.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
			t.Fatalf("read after the address change: %v", err)
		}
		_, _ = a.Close(), b.Close()

		// A silent path leaves the end to the deadline.
		a, _ = pair()
		nat.Blackhole(time.Hour)
		_, _ = a.Write([]byte("x"))
		_ = a.SetReadDeadline(time.Now().Add(time.Second))
		var ne net.Error
		if _, err := a.Read(make([]byte, 1)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("read in a blackhole: %v", err)
		}
		nat.Blackhole(0)

		if _, err := tcpDial(t, in, netip.AddrPortFrom(server.Addrs()[0], 81)); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("closed port: %v", err)
		}
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := in.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept after Close: %v", err)
		}
	})
}

// TestForward: a forwarded port admits strangers, serves as the internal
// endpoint's own mapping and follows the device to another address.
func TestForward(t *testing.T) {
	n := NewNetwork(WithSeed(1), WithClock(timeshim.NewFake(time.Unix(0, 0))))
	defer func() { _ = n.Close() }()
	nat := n.NAT(PortRestricted())
	host, stranger := nat.Host(), n.PublicHost()
	in, err := host.Listen("udp4", netip.AddrPortFrom(host.Addrs()[0], 1000))
	if err != nil {
		t.Fatal(err)
	}
	out, err := stranger.Listen("udp4", netip.AddrPortFrom(stranger.Addrs()[0], 2000))
	if err != nil {
		t.Fatal(err)
	}
	nat.Forward("udp", 4000, addrOf(in))
	b := make([]byte, 10)
	for range 2 {
		ext := netip.AddrPortFrom(nat.ExternalIPs()[0], 4000)
		_, _ = out.WriteTo([]byte("in"), net.UDPAddrFromAddrPort(ext))
		if k, from, err := in.ReadFrom(b); err != nil || string(b[:k]) != "in" || from.String() != addrOf(out).String() {
			t.Fatalf("read %q from %v, %v", b[:k], from, err)
		}
		_, _ = in.WriteTo([]byte("out"), out.LocalAddr())
		if _, from, err := out.ReadFrom(b); err != nil || from.String() != ext.String() {
			t.Fatalf("read from %v, %v; want %v", from, err, ext)
		}
		nat.ExpireAll()
		nat.Rebind(nil)
	}
	nat.Forward("udp", 4000, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	_, _ = out.WriteTo([]byte("in"), net.UDPAddrFromAddrPort(netip.AddrPortFrom(nat.ExternalIPs()[0], 4000)))
	if f := nat.Stats().FilteredInbound; f != 1 {
		t.Fatalf("%d datagrams filtered after the removal, want 1", f)
	}
}
