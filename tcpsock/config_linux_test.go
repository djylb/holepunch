package tcpsock

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/djylb/holepunch/internal/netaddr"
)

func TestSocketConfig(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	if _, err := (Config{Interface: "invalid/interface"}).NewDialer(ctx, loopback()); err == nil {
		t.Fatal("silently dropped egress policy")
	}
	for want := range 2 {
		cfg := Config{Interface: "lo", KeepAlive: net.KeepAliveConfig{Enable: want != 0}}
		ln, err := cfg.Listen(ctx, loopback())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		d, err := cfg.NewDialer(ctx, loopback())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		c, err := d.DialContext(ctx, netaddr.AddrPortOf(ln.Addr()))
		out := keep(t, c, err)
		c, err = ln.Accept()
		in := keep(t, c, err)
		for _, conn := range []net.Conn{in, out} {
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			err = raw.Control(func(fd uintptr) {
				got, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
				if e != nil || got != want {
					t.Errorf("keepalive=%d want %d: %v", got, want, e)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
}
