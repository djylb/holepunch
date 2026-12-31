//go:build linux || darwin || windows

package tcpsock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
)

const guard = 5 * time.Second

func listen(t *testing.T, local netip.AddrPort) *Endpoint {
	t.Helper()
	return listenConfig(t, Config{}, local)
}

func listenConfig(t *testing.T, cfg Config, local netip.AddrPort) *Endpoint {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	e, err := cfg.Listen(ctx, local)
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

// Keep Windows IPv4 dial targets separate from ordinary loopback traffic,
// including the TIME_WAIT connections intentionally left by TestWildcardRestart.
func dialTarget(local netip.AddrPort) netip.AddrPort {
	if runtime.GOOS == "windows" && local == loopback() {
		return netip.AddrPortFrom(local.Addr().Next(), 0)
	}
	return local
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
	t.Cleanup(func() {
		// Winsock can recycle both ports while the old tuple is in TIME_WAIT.
		// Reset only at cleanup so explicit closes still exercise normal FINs.
		if runtime.GOOS == "windows" {
			if err := c.(*net.TCPConn).SetLinger(0); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}
		_ = c.Close()
	})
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

func TestWildcard(t *testing.T) {
	v4 := loopback()
	v6 := netip.AddrPortFrom(netip.IPv6Loopback(), 0)
	any4 := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	any6 := netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
	for _, tc := range []struct {
		name  string
		local netip.AddrPort
		peers []netip.AddrPort
	}{
		{"IPv4", any4, []netip.AddrPort{v4}},
		{"IPv6", any6, []netip.AddrPort{v6}},
		{"Dual", any6, []netip.AddrPort{v4, v6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := listen(t, tc.local)
			assertBusy(t, e.LocalAddr())
			exerciseEndpoint(t, e, tc.peers...)
		})
		t.Run(tc.name+"/Close", func(t *testing.T) {
			testCloseWildcard(t, tc.local, tc.peers)
		})
	}
}

func assertBusy(t *testing.T, local netip.AddrPort) {
	t.Helper()
	e, err := Listen(t.Context(), local)
	if e != nil {
		_ = e.Close()
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("Listen(%v) = %v, want address in use", local, err)
	}
}

func TestWildcardPortInUse(t *testing.T) {
	// A listener that opts into reuse must also keep its traffic.
	e := listen(t, loopback())
	for _, ip := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		assertBusy(t, netip.AddrPortFrom(ip, e.LocalAddr().Port()))
	}
	for _, ip := range []netip.Addr{loopback().Addr(), netip.IPv4Unspecified(), netip.IPv6Loopback(), netip.IPv6Unspecified()} {
		network := "tcp6"
		if ip.Is4() {
			network = "tcp4"
		}
		s, err := net.ListenTCP(network, &net.TCPAddr{IP: ip.AsSlice()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		port := netaddr.AddrPortOf(s.Addr()).Port()
		if ip.Is4() {
			assertBusy(t, netip.AddrPortFrom(netip.IPv4Unspecified(), port))
		}
		assertBusy(t, netip.AddrPortFrom(netip.IPv6Unspecified(), port))
	}
}

// The side that closes first keeps the port in TIME_WAIT.
func TestWildcardRestart(t *testing.T) {
	for _, ip := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		e := listen(t, netip.AddrPortFrom(ip, 0))
		at := e.LocalAddr()
		pair := visit(t, t.Context(), e, loopback())
		if netaddr.AddrPortOf(pair[0].LocalAddr()).Port() != at.Port() {
			pair[0], pair[1] = pair[1], pair[0]
		}
		for _, c := range pair {
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		assertBusy(t, listen(t, at).LocalAddr())
	}
}

func TestSource(t *testing.T) {
	var source netip.Addr
	var sourceErr error
	var panicSource bool
	var calls, controls int
	cfg := Config{
		Source: func(_ context.Context, remote netip.Addr) (netip.Addr, error) {
			calls++
			if remote != dialTarget(loopback()).Addr() {
				t.Errorf("unexpected destination %v", remote)
			}
			if panicSource {
				panic("source")
			}
			return source, sourceErr
		},
		Control: func(_, _ string, _ syscall.RawConn) error {
			controls++
			return nil
		},
	}
	e := listenConfig(t, cfg, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if _, err := e.DialContext(t.Context(), netip.AddrPortFrom(netip.IPv6Loopback(), 1)); err == nil || calls != 0 {
		t.Fatalf("IPv4 wildcard accepted IPv6 destination: %v, %d calls", err, calls)
	}
	remote := netaddr.Unmap(netaddr.AddrPortOf(server(t, dialTarget(loopback())).Addr()))
	for _, ip := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.IPv6Loopback(), netip.IPv6LinkLocalAllNodes()} {
		source = ip
		if _, err := e.DialContext(t.Context(), remote); !errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Fatalf("source %v: %v", source, err)
		}
	}
	panicSource = true
	_, err := e.DialContext(t.Context(), remote)
	if _, ok := errors.AsType[*life.PanicError](err); !ok {
		t.Fatalf("source panic: %v", err)
	}
	panicSource = false
	sourceErr = errors.New("source failed")
	if _, err := e.DialContext(t.Context(), remote); !errors.Is(err, sourceErr) {
		t.Fatalf("source error: %v", err)
	}
	sourceErr = nil
	source = loopback().Addr()
	calls = 0
	exerciseEndpoint(t, e, loopback())
	if calls != 2 || controls != 3 {
		t.Fatalf("Source called %d times, Control called %d times", calls, controls)
	}
	exerciseEndpoint(t, listenConfig(t, cfg, loopback()), loopback())
	if calls != 2 {
		t.Fatal("concrete listener called Source")
	}
}

func testCloseWildcard(t *testing.T, local netip.AddrPort, peers []netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	started := make(chan struct{}, len(peers))
	returned := make(chan struct{}, len(peers))
	done := make(chan error, len(peers))
	cfg := Config{Source: func(ctx context.Context, _ netip.Addr) (netip.Addr, error) {
		started <- struct{}{}
		<-ctx.Done()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Errorf("source: %v", ctx.Err())
		}
		returned <- struct{}{}
		return netip.Addr{}, ctx.Err()
	}}
	e := listenConfig(t, cfg, local)
	if err := e.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
	release := e.release
	e.release = func() error {
		if len(returned) != len(peers) {
			t.Error("released the port during source selection")
		}
		return release()
	}
	for _, ip := range peers {
		dst := netaddr.Unmap(netaddr.AddrPortOf(server(t, ip).Addr()))
		go func() {
			_, err := e.DialContext(ctx, dst)
			done <- err
		}()
	}
	for range peers {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("source selection did not start")
		}
	}
	// Accept on each family while all dials are still selecting sources.
	for _, ip := range peers {
		pair := visit(t, ctx, e, ip)
		exchange(t, pair[0], pair[1])
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	for range peers {
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("pending dial: %v", err)
		}
	}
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
	exerciseEndpoint(t, listen(t, local), local)
}

func exerciseEndpoint(t *testing.T, e *Endpoint, locals ...netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	if err := e.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
	bound := e.LocalAddr()
	var pairs [][2]net.Conn
	for _, local := range locals {
		pairs = append(pairs, openPairs(t, ctx, e, local)...)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if e.LocalAddr() != bound {
		t.Fatalf("local address changed from %v to %v", bound, e.LocalAddr())
	}
	for _, pair := range pairs {
		exchange(t, pair[0], pair[1])
	}
}

func openPairs(t *testing.T, ctx context.Context, e *Endpoint, local netip.AddrPort) [][2]net.Conn {
	t.Helper()
	want := netip.AddrPortFrom(local.Addr(), e.LocalAddr().Port())
	var pairs [3][2]net.Conn
	for i := range 2 {
		s := server(t, dialTarget(local))
		c, err := e.DialContext(ctx, netaddr.Unmap(netaddr.AddrPortOf(s.Addr())))
		pairs[i][0] = keep(t, c, err)
		peer, err := s.Accept()
		pairs[i][1] = keep(t, peer, err)
	}
	pairs[2] = visit(t, ctx, e, local)
	for _, pair := range pairs {
		if netaddr.Unmap(netaddr.AddrPortOf(pair[0].LocalAddr())) != want ||
			netaddr.Unmap(netaddr.AddrPortOf(pair[1].RemoteAddr())) != want {
			t.Fatalf("expected %v, got %v and %v", want, pair[0].LocalAddr(), pair[1].RemoteAddr())
		}
		exchange(t, pair[0], pair[1])
	}
	return pairs[:]
}

func visit(t *testing.T, ctx context.Context, e *Endpoint, local netip.AddrPort) [2]net.Conn {
	t.Helper()
	dst := netip.AddrPortFrom(local.Addr(), e.LocalAddr().Port())
	peer, err := DialContext(ctx, local, dst)
	out := keep(t, peer, err)
	c, err := e.Accept()
	return [2]net.Conn{keep(t, c, err), out}
}

func TestDialer(t *testing.T) {
	testLoopbacks(t, testDialer)
}

func testDialer(t *testing.T, ip netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	target := dialTarget(ip)
	targets := []*net.TCPListener{server(t, target), server(t, target)}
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
	s := server(t, dialTarget(loopback()))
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
		if !addr.Addr().IsUnspecified() {
			if _, err := Listen(t.Context(), addr); err == nil {
				t.Fatalf("listened on %v", addr)
			}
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
