package stun_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/stun"
)

func TestServeTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := nattest.NewNetwork()
		listen := func(h *nattest.Host, port uint16) *nattest.TCPEndpoint {
			e, err := h.ListenTCP(t.Context(), netip.AddrPortFrom(h.Addrs()[0], port))
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
		ln := listen(n.PublicHost(), 3478)
		done := make(chan error, 1)
		go func() {
			done <- stun.ServerConfig{Source: stun.Rate{PerSec: 1, Burst: 3}, IdleTimeout: time.Minute}.ServeTCP(ln)
		}()
		nat := n.NAT(nattest.PortRestricted())
		local := listen(nat.Host(), 0)
		conn, err := local.DialContext(t.Context(), ln.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		query := func() (netip.AddrPort, error) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			return stun.QueryTCP(ctx, conn)
		}
		for range 3 {
			got, err := query()
			if want := netip.AddrPortFrom(nat.ExternalIPs()[0], local.LocalAddr().Port()); err != nil || got != want {
				t.Fatalf("mapped %v, %v; want %v", got, err, want)
			}
			time.Sleep(20 * time.Second) // shorter than the idle limit
		}
		time.Sleep(time.Minute)
		if _, err := query(); err == nil {
			t.Fatal("the server kept an idle connection")
		}
		_ = conn.Close()
		if conn, err = local.DialContext(t.Context(), ln.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		served := 0
		for ; served < 10; served++ {
			if _, err := query(); err != nil {
				break
			}
		}
		if served != 3 {
			t.Fatalf("%d replies with a burst of 3", served)
		}
		_ = ln.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("ServeTCP = %v", err)
		}
		if err := (stun.ServerConfig{MaxConns: -1}).ServeTCP(ln); errors.Is(err, net.ErrClosed) {
			t.Fatal("a negative limit was accepted")
		}
		if err := n.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
