package portkeep

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
)

// ownPort is a port the program opened itself, with an Asker's filters where
// it accepts and reads. got receives what is left for the program.
type ownPort struct {
	at    netip.AddrPort
	got   chan string // the sender's address
	close func()
}

func (w *world) ownPort(h *nattest.Host, network string, a *Asker) *ownPort {
	w.t.Helper()
	at := netip.AddrPortFrom(h.Addrs()[0], 8080)
	p := &ownPort{at: at, got: make(chan string, 10)}
	done := make(chan struct{})
	if network == "udp" {
		pc, err := h.Listen("udp4", at)
		if err != nil {
			w.t.Fatal(err)
		}
		go func() {
			defer close(done)
			b := make([]byte, 1500)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				reply, probe := a.FilterPacket(b[:n], from.(*net.UDPAddr).AddrPort())
				if reply != nil {
					_, _ = pc.WriteTo(reply, from)
				}
				if !probe {
					p.got <- from.String()
				}
			}
		}()
		p.close = func() { _ = pc.Close(); <-done }
		return p
	}
	ln, err := h.ListenTCP(w.t.Context(), at)
	if err != nil {
		w.t.Fatal(err)
	}
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if c = a.FilterConn(w.t.Context(), c); c != nil {
				p.got <- c.RemoteAddr().String()
				_ = c.Close()
			}
		}
	}()
	p.close = func() { _ = ln.Close(); <-done }
	return p
}

// TestAsker: a program with a mapping of its own learns whether strangers get
// in, sees nothing of the probes, and all of its visitors.
func TestAsker(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		router := w.n.NAT(patient(nattest.PortRestricted()))
		h := router.Host()
		a := &Asker{Network: h, ListenTCP: listenOn(h), Checkers: []string{service(w.checker)}}
		p := w.ownPort(h, network, a)
		defer p.close()
		outside := netip.AddrPortFrom(router.ExternalIPs()[0], 8123)
		if got, err := a.Check(t.Context(), network, outside, netip.Addr{}); got != protocol.TriFalse || err != nil {
			t.Fatalf("without a mapping: %v, %v", got, err)
		}
		gateway, _ := w.serveNATPMP(router, func(uint16) uint16 { return 8123 })
		lease, err := w.mapper(h, func() netip.Addr { return gateway }).Open(t.Context(), portmapper.Request{Network: network, Internal: p.at})
		if err != nil {
			t.Fatal(err)
		}
		if info, _ := lease.Info(); info.External != outside {
			t.Fatalf("External = %v", info.External)
		}
		if got, err := a.Check(t.Context(), network, outside, h.Addrs()[0]); got != protocol.TriTrue || err != nil {
			t.Fatalf("with a mapping: %v, %v", got, err)
		}
		if got, err := a.Check(t.Context(), network, outside, h.Addrs()[0]); got != protocol.TriUnknown || err == nil {
			t.Fatalf("again, too soon: %v, %v", got, err)
		}
		if len(p.got) != 0 {
			t.Fatalf("the program saw %v", <-p.got)
		}

		// The checker's host is a visitor like any other, before and after.
		from := netip.AddrPortFrom(w.checker.Addrs()[0], 7000)
		if network == "udp" {
			pc, err := w.checker.Listen("udp4", from)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = pc.WriteTo(appendProbe(nil, probeMagic, newToken()), net.UDPAddrFromAddrPort(outside))
		} else {
			e, err := w.checker.ListenTCP(t.Context(), from)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.DialContext(t.Context(), outside); err != nil {
				t.Fatal(err)
			}
		}
		if got := <-p.got; got != from.String() {
			t.Fatalf("visitor %v, want %v", got, from)
		}

		// Once the port has sent there, nothing is proven by that address.
		time.Sleep(probeMemory)
		a.Contacted(w.checker.Addrs()[0])
		if got, err := a.Check(t.Context(), network, outside, h.Addrs()[0]); got != protocol.TriUnknown || err == nil {
			t.Fatalf("a checker the port contacted: %v, %v", got, err)
		}
	})
}

// fromConn is a connection with a remote address of the test's choice.
type fromConn struct {
	net.Conn
	from netip.AddrPort
}

func (c fromConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.from) }

// TestFilterConnReturns: a connection from the very address the probe is
// expected from, which is none, is returned with every byte.
func TestFilterConnReturns(t *testing.T) {
	from := netip.MustParseAddrPort("192.0.2.7:700")
	theirs := newToken()
	whole := appendProbe(nil, probeMagic, theirs)
	for _, tc := range []struct {
		name string
		says []string // written one after the other
		wait time.Duration
	}{
		{"another protocol", []string{"GET / HTTP/1.1\r\n\r\n"}, 0},
		{"the start of a probe", []string{string(whole[:5]), "x and more"}, 0},
		{"a wrong token", []string{string(appendProbe(nil, probeMagic, newToken())), "more"}, 0},
		{"a pause in a probe", []string{string(whole[:20])}, probeTimeout},
		{"silence", nil, probeTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := &Asker{}
				a.expect(&probe{proto: protoTCP, from: from, theirs: theirs, arrived: make(chan netip.AddrPort, 1)})
				ours, peer := net.Pipe()
				var want []byte
				for _, s := range tc.says {
					want = append(want, s...)
				}
				go func() {
					for _, s := range tc.says {
						_, _ = io.WriteString(peer, s)
					}
					time.Sleep(probeTimeout + time.Second) // past the filter's patience
					_, _ = io.WriteString(peer, "late")
					_ = peer.Close()
				}()
				began := time.Now()
				c := a.FilterConn(t.Context(), fromConn{ours, from})
				if c == nil || time.Since(began) != tc.wait {
					t.Fatalf("%v after %v, want a connection after %v", c, time.Since(began), tc.wait)
				}
				got, err := io.ReadAll(c)
				if want = append(want, "late"...); err != nil || !slices.Equal(got, want) {
					t.Fatalf("read %q, %v; want %q", got, err, want)
				}
				if _, touched := c.(*replayConn); touched != (len(tc.says) > 0) {
					t.Errorf("returned a %T", c)
				}
			})
		})
	}
}

// TestFilterConnAlone: a connection that is not suspicious is neither read
// nor wrapped, and one that is does not outlive ctx.
func TestFilterConnAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		from := netip.MustParseAddrPort("192.0.2.7:700")
		a := &Asker{}
		ours, peer := net.Pipe()
		defer func() { _ = peer.Close() }()
		c := fromConn{ours, from}
		if got := a.FilterConn(t.Context(), c); got != c {
			t.Fatalf("no check: %v", got)
		}
		p := &probe{proto: protoTCP, from: netip.AddrPortFrom(from.Addr(), 701)}
		a.expect(p)
		if got := a.FilterConn(t.Context(), c); got != c {
			t.Fatalf("another port: %v", got)
		}
		p = &probe{proto: protoTCP, from: from}
		a.expect(p)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if got := a.FilterConn(ctx, c); got != nil {
			t.Fatalf("after the end of ctx: %v", got)
		}
		if _, err := ours.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("left open: %v", err)
		}
	})
}

func TestAskerRefuses(t *testing.T) {
	outside := netip.MustParseAddrPort("192.0.2.1:80")
	synctest.Test(t, func(t *testing.T) {
		var a *Asker
		a = &Asker{Checkers: []string{"192.0.2.2:80"}, DialChecker: func(ctx context.Context, _ string) (net.Conn, error) {
			_, err := a.Check(ctx, "tcp", outside, netip.Addr{})
			return nil, err
		}}
		for name, check := range map[string]func() (protocol.Tri, error){
			"network":    func() (protocol.Tri, error) { return a.Check(t.Context(), "sctp", outside, netip.Addr{}) },
			"no address": func() (protocol.Tri, error) { return a.Check(t.Context(), "tcp", netip.AddrPort{}, netip.Addr{}) },
			"no checker": func() (protocol.Tri, error) { return (&Asker{}).Check(t.Context(), "tcp", outside, netip.Addr{}) },
			"no Network": func() (protocol.Tri, error) {
				return (&Asker{Checkers: a.Checkers}).Check(t.Context(), "tcp", outside, netip.Addr{})
			},
			"two at once": func() (protocol.Tri, error) { return a.Check(t.Context(), "tcp", outside, netip.Addr{}) },
		} {
			if got, err := check(); got != protocol.TriUnknown || err == nil {
				t.Errorf("%s: %v, %v", name, got, err)
			}
		}
	})
}
