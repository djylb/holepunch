//go:build linux || darwin || windows

package tcpsock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/netaddr"
)

const guard = 5 * time.Second

func listen(t *testing.T, local netip.AddrPort) *Endpoint {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	e, err := Listen(ctx, local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if e.LocalAddr().Addr() != local.Addr() || e.LocalAddr().Port() == 0 ||
		e.LocalAddr() != netaddr.Unmap(netaddr.AddrPortOf(e.Addr())) ||
		(local.Port() != 0 && local != e.LocalAddr()) {
		t.Fatalf("Listen(%v) returned %v, %v", local, e.LocalAddr(), e.Addr())
	}
	return e
}

func server(t *testing.T, local netip.AddrPort) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP(networkFor(local), net.TCPAddrFromAddrPort(local))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
	return ln
}

func keep(t *testing.T, c net.Conn, err error) net.Conn {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
	return c
}

func exchange(t *testing.T, a, b net.Conn) {
	t.Helper()
	for i, pair := range [][2]net.Conn{{a, b}, {b, a}} {
		if _, err := pair[0].Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var buf [1]byte
		if _, err := io.ReadFull(pair[1], buf[:]); err != nil || buf[0] != byte(i) {
			t.Fatalf("read %v, %v, want %d", buf, err, i)
		}
	}
}

func TestEndpoint(t *testing.T) {
	testLoopbacks(t, testEndpoint)
}

func TestEndpointListenerMPTCPDefault(t *testing.T) {
	// Model a process that enables MPTCP for listeners only.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG")+",multipathtcp=2")
	testLoopbacks(t, testEndpoint)
}

func testLoopbacks(t *testing.T, test func(*testing.T, netip.AddrPort)) {
	t.Helper()
	t.Run("IPv4", func(t *testing.T) { test(t, loopback()) })
	t.Run("IPv6", func(t *testing.T) {
		local := netip.AddrPortFrom(netip.IPv6Loopback(), 0)
		probe, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(local))
		if err != nil {
			t.Skip("IPv6 loopback unavailable:", err)
		}
		_ = probe.Close()
		test(t, local)
	})
}

func testEndpoint(t *testing.T, local netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	e := listen(t, local)
	var pairs [3][2]net.Conn
	for i := range 2 {
		s := server(t, local)
		c, err := e.DialContext(ctx, netaddr.Unmap(netaddr.AddrPortOf(s.Addr())))
		pairs[i][0] = keep(t, c, err)
		peer, err := s.Accept()
		pairs[i][1] = keep(t, peer, err)
	}
	peer, err := DialContext(ctx, local, e.LocalAddr())
	pairs[2][1] = keep(t, peer, err)
	c, err := e.Accept()
	pairs[2][0] = keep(t, c, err)
	for _, pair := range pairs {
		if netaddr.Unmap(netaddr.AddrPortOf(pair[0].LocalAddr())) != e.LocalAddr() ||
			netaddr.Unmap(netaddr.AddrPortOf(pair[1].RemoteAddr())) != e.LocalAddr() {
			t.Fatalf("expected %v, got %v and %v", e.LocalAddr(), pair[0].LocalAddr(), pair[1].RemoteAddr())
		}
		exchange(t, pair[0], pair[1])
	}
	cancel()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	for _, pair := range pairs {
		exchange(t, pair[0], pair[1])
	}
}

func TestDialer(t *testing.T) {
	testLoopbacks(t, testDialer)
}

func testDialer(t *testing.T, ip netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	targets := []*net.TCPListener{server(t, ip), server(t, ip)}
	probe := server(t, ip)
	local := netaddr.Unmap(netaddr.AddrPortOf(probe.Addr()))
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	setup, stop := context.WithCancel(ctx)
	d, err := NewDialer(setup, local)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if d.endpoint.listener != nil || d.LocalAddr() != local {
		t.Fatalf("expected outbound-only dialer at %v, got %v", local, d.LocalAddr())
	}
	var pairs [2][2]net.Conn
	for i, s := range targets {
		remote := netaddr.Unmap(netaddr.AddrPortOf(s.Addr()))
		c, err := d.DialContext(ctx, remote)
		pairs[i][0] = keep(t, c, err)
		peer, err := s.Accept()
		pairs[i][1] = keep(t, peer, err)
		if got := netaddr.Unmap(netaddr.AddrPortOf(peer.RemoteAddr())); got != local {
			t.Fatalf("peer saw %v, want %v", got, local)
		}
		exchange(t, c, peer)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(ctx, local); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after close: %v", err)
	}
	for _, pair := range pairs {
		exchange(t, pair[0], pair[1])
	}
}

func TestPinnedPort(t *testing.T) {
	s := server(t, loopback())
	dest := netaddr.Unmap(netaddr.AddrPortOf(s.Addr()))
	if e, err := Listen(t.Context(), dest); err == nil {
		_ = e.Close()
		t.Fatal("shared a plain listener's port")
	}
	e := listen(t, loopback())
	local := e.LocalAddr()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	e = listen(t, local)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	c, err := DialContext(ctx, local, dest)
	keep(t, c, err)
	a, err := s.Accept()
	keep(t, a, err)
	if got := netaddr.Unmap(netaddr.AddrPortOf(a.RemoteAddr())); got != local {
		t.Fatalf("peer saw %v, want %v", got, local)
	}
	exchange(t, c, a)
}

func TestClose(t *testing.T) {
	e := listen(t, loopback())
	dst := server(t, loopback())
	remote := netaddr.Unmap(netaddr.AddrPortOf(dst.Addr()))
	// Pause at the dial boundary so cancellation needs no packet loss.
	started := make(chan struct{})
	canceled := make(chan error, 1)
	e.dial = func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		canceled <- ctx.Err()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	done := make(chan error, 2)
	go func() {
		_, err := e.Accept()
		done <- err
	}()
	go func() {
		_, err := e.DialContext(ctx, remote)
		done <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("dial did not start")
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("pending dial ended with %v", err)
	}
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("got %v, want net.ErrClosed", err)
			}
		case <-ctx.Done():
			t.Fatal("Close did not unblock Accept and DialContext")
		}
	}
	if _, err := e.DialContext(ctx, remote); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("dial after close: %v", err)
	}
}

func TestCanceled(t *testing.T) {
	e := listen(t, loopback())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := NewDialer(ctx, e.LocalAddr()); !errors.Is(err, context.Canceled) {
		t.Fatalf("NewDialer: %v", err)
	}
	if _, err := Listen(ctx, loopback()); !errors.Is(err, context.Canceled) {
		t.Fatalf("Listen: %v", err)
	}
	if _, err := DialContext(ctx, loopback(), e.LocalAddr()); !errors.Is(err, context.Canceled) {
		t.Fatalf("DialContext: %v", err)
	}
	s := server(t, loopback())
	if _, err := e.DialContext(ctx, netaddr.Unmap(netaddr.AddrPortOf(s.Addr()))); !errors.Is(err, context.Canceled) {
		t.Fatalf("Endpoint.DialContext: %v", err)
	}
}

func TestInvalidAddresses(t *testing.T) {
	e := listen(t, loopback())
	d, err := NewDialer(t.Context(), loopback())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if d.LocalAddr().Port() == 0 {
		t.Fatal("missing assigned port")
	}
	if ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(d.LocalAddr())); err == nil {
		_ = ln.Close()
		t.Fatal("port not held")
	}
	for _, addr := range []netip.AddrPort{
		{}, netip.AddrPortFrom(netip.IPv4Unspecified(), 1), netip.AddrPortFrom(netip.IPv6Unspecified(), 1),
		netip.AddrPortFrom(netip.IPv6LinkLocalAllNodes(), 1),
	} {
		if _, err := NewDialer(t.Context(), addr); err == nil {
			t.Fatalf("NewDialer accepted %v", addr)
		}
		if _, err := Listen(t.Context(), addr); err == nil {
			t.Fatalf("listened on %v", addr)
		}
		if _, err := DialContext(t.Context(), addr, e.LocalAddr()); err == nil {
			t.Fatalf("dialed from %v", addr)
		}
	}
	for _, remote := range []netip.AddrPort{
		{}, loopback(), netip.AddrPortFrom(netip.IPv6Loopback(), 1), e.LocalAddr(),
	} {
		if _, err := e.DialContext(t.Context(), remote); err == nil {
			t.Fatalf("dialed %v", remote)
		}
	}
}
