package tcpsock

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Model a later test getting the same ports in reverse order. Keep both
// listeners open so the result does not depend on ephemeral port allocation.
func TestReverseAfterCleanup(t *testing.T) {
	a, b := listen(t, loopback()), listen(t, dialTarget(loopback()))
	connect := func(t *testing.T, from, to *Endpoint) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), guard)
		defer cancel()
		if err := to.SetDeadline(time.Now().Add(guard)); err != nil {
			t.Fatal(err)
		}
		c, err := from.DialContext(ctx, to.LocalAddr())
		out := keep(t, c, err)
		c, err = to.Accept()
		exchange(t, out, keep(t, c, err))
	}
	t.Run("incoming", func(t *testing.T) { connect(t, a, b) })
	connect(t, b, a)
}

// A socket without the reservation token must not be able to share
// the listener, even when it explicitly requests Winsock address reuse.
func TestReservation(t *testing.T) {
	if len(os.Args) >= 3 {
		addr := os.Args[len(os.Args)-1]
		switch os.Args[len(os.Args)-2] {
		case "--tcpsock-probe":
			checkReservedPort(t, addr)
			return
		case "--tcpsock-busy":
			assertBusy(t, netip.MustParseAddrPort(addr))
			return
		}
	}
	e := listen(t, loopback())
	probeReservation(t, "--tcpsock-probe", e.LocalAddr())
	assertBusy(t, e.LocalAddr())

	dual := listen(t, netip.AddrPortFrom(netip.IPv6Unspecified(), 0))
	probeReservation(t, "--tcpsock-probe", netip.AddrPortFrom(loopback().Addr(), dual.LocalAddr().Port()))
	plain := server(t, netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	port := plain.Addr().(*net.TCPAddr).AddrPort().Port()
	probeReservation(t, "--tcpsock-busy", netip.AddrPortFrom(netip.IPv6Unspecified(), port))
}

func probeReservation(t *testing.T, mode string, addr netip.AddrPort) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReservation$", "-test.timeout=5s", "--", mode, addr.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("reservation probe: %v, %s", err, out)
	}
}

func TestDialerReservation(t *testing.T) {
	e := listen(t, loopback())
	local := e.LocalAddr()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDialer(t.Context(), local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// The reservation must protect the port even before the first dial.
	checkReservedPort(t, local.String())
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	listen(t, local)
}

func checkReservedPort(t *testing.T, addr string) {
	t.Helper()
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		})
		return errors.Join(err, sockErr)
	}}
	other, err := lc.Listen(t.Context(), "tcp4", addr)
	if err == nil {
		_ = other.Close()
		t.Fatal("second listener bound the reserved port")
	}
	const wsaEACCES syscall.Errno = 10013
	if !errors.Is(err, wsaEACCES) {
		t.Fatalf("expected Winsock access denial, got %v", err)
	}
}
