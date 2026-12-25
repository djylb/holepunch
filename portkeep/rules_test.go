package portkeep

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
)

// TestCheckRetryBounded: checks that establish nothing are repeated, ever
// more slowly, but never faster than once per Recheck after days.
func TestCheckRetryBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		var dials atomic.Int64
		cfg := w.config(w.n.PublicHost())
		cfg.Interval = time.Hour
		cfg.DialChecker = func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("down")
		}
		w.keep("udp", cfg)
		time.Sleep(24 * time.Hour)
		day := dials.Load()
		if day < 24 || day > 36 {
			t.Fatalf("%d checks on the first day", day)
		}
		time.Sleep(6 * 24 * time.Hour)
		if n := dials.Load() - day; n < 6*24-2 || n > 6*24+2 {
			t.Fatalf("%d checks on six more days", n)
		}
	})
}

// TestCheckerLocal: a probe from the checker's other address is recognised
// and is no visitor.
func TestCheckerLocal(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		h := w.n.PublicHost(netip.IPv4Unspecified(), netip.IPv4Unspecified())
		ln, err := h.ListenTCP(t.Context(), netip.AddrPortFrom(h.Addrs()[0], servicePort))
		if err != nil {
			t.Fatal(err)
		}
		c := &Checker{Network: h, ListenTCP: listenOn(h), Local: h.Addrs()[1]}
		served := make(chan struct{})
		go func() { _ = c.Serve(ln); close(served) }()
		defer func() { _ = ln.Close(); <-served }()

		cfg := w.config(w.n.NAT(patient(nattest.FullCone())).Host())
		cfg.Checkers = []string{service(h)}
		k := w.keep(network, cfg)
		if s := w.await(k, "verdict", func(s State) bool { return checked(s) || s.CheckErr != nil }); s.Reachable != protocol.TriTrue {
			t.Fatalf("state %+v", s)
		}
		time.Sleep(3 * time.Hour) // more checks
		switch k := k.(type) {
		case *TCP:
			if n := len(k.accepted); n != 0 {
				t.Fatalf("%d probes were taken for visitors", n)
			}
		case *UDP:
			if n := len(k.inbox); n != 0 {
				t.Fatalf("%d probes were taken for visitors", n)
			}
		}
	})
}

func TestCheckerInvalid(t *testing.T) {
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	h := n.PublicHost()
	private := netip.MustParseAddr("192.168.1.2")
	for name, c := range map[string]*Checker{
		"no network":        {},
		"negative":          {Network: h, MaxConns: -1},
		"unspecified local": {Network: h, Local: netip.IPv4Unspecified()},
		"private local":     {Network: h, Local: private},
	} {
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (&Checker{Network: h, Local: private, Public: h.Addrs()[0]}).validate(); err != nil {
		t.Error(err)
	}
}

// TestCheckerLoopbackTarget: nobody has the checker try its own loopback.
func TestCheckerLoopbackTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		server, client := w.n.PublicHost(), w.n.PublicHost()
		ln, err := server.ListenTCP(t.Context(), netip.AddrPortFrom(server.Addrs()[0], servicePort))
		if err != nil {
			t.Fatal(err)
		}
		c := &Checker{Network: server, ListenTCP: listenOn(server), AllowTarget: func(netip.Addr, netip.AddrPort) bool { return true }}
		served := make(chan struct{})
		go func() { _ = c.Serve(ln); close(served) }()
		defer func() { _ = ln.Close(); <-served }()
		e, err := client.ListenTCP(t.Context(), netip.AddrPortFrom(client.Addrs()[0], 0))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = e.Close() }()
		conn, err := e.DialContext(t.Context(), ln.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		own := token{}
		req := appendAddr(append([]byte(requestMagic), protoTCP), netip.MustParseAddrPort("127.0.0.1:22"))
		if _, err := conn.Write(append(req, own[:]...)); err != nil {
			t.Fatal(err)
		}
		offer := make([]byte, offerLen)
		if _, err := io.ReadFull(conn, offer); err != nil || offer[0] != offerRefused {
			t.Fatalf("offer %v, %v", offer, err)
		}
	})
}

func TestDialResult(t *testing.T) {
	op := func(e error) error { return &net.OpError{Op: "dial", Err: e} }
	for err, want := range map[error]byte{
		op(syscall.ECONNREFUSED):    resultUnreachable,
		op(syscall.EHOSTUNREACH):    resultUnreachable,
		context.DeadlineExceeded:    resultUnreachable,
		op(syscall.ENETUNREACH):     resultFailed,
		op(syscall.Errno(10051)):    resultFailed,
		op(syscall.EADDRNOTAVAIL):   resultFailed,
		errors.New("anything else"): resultFailed,
	} {
		if got := dialResult(err); got != want {
			t.Errorf("%v: %d, want %d", err, got, want)
		}
	}
}

// TestOneObserverTwice: two entries that lead to one server compare nothing.
func TestOneObserverTwice(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		again := netip.AddrPortFrom(w.observers[0].Addrs()[0], servicePort+1)
		defer w.serveAt(w.observers[0], again).stop()
		cfg := w.config(w.n.NAT(patient(nattest.FullCone())).Host())
		cfg.Observers = []string{service(w.observers[0]), again.String()}
		k := w.keep(network, cfg)
		w.await(k, "verdict", checked)
		time.Sleep(time.Hour)
		if s, _ := k.State(); s.Fixed != protocol.TriUnknown || !s.Outside.IsValid() {
			t.Fatalf("state %+v", s)
		}
	})
}

// pokedLink is a link that only counts how often it is asked again.
type pokedLink struct {
	link
	pokes int
}

func (l *pokedLink) poke() { l.pokes++ }

// TestAnswerDoubtsTheOther: an answer that differs has the other observer
// asked again, once, and nothing is concluded meanwhile.
func TestAnswerDoubtsTheOther(t *testing.T) {
	before, after, third := netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:2"), netip.MustParseAddrPort("192.0.2.2:3")
	start := func() (*keeper, [2]*pokedLink) {
		k := newKeeper(Config{}, "tcp")
		links := [2]*pokedLink{{}, {}}
		for i, l := range links {
			k.links[i] = answer{link: l, observer: strconv.Itoa(i), server: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})}
		}
		k.seen(0, before)
		k.seen(1, before)
		return k, links
	}
	expect := func(t *testing.T, k *keeper, outside netip.AddrPort, fixed protocol.Tri) {
		t.Helper()
		if s, _ := k.State(); s.Outside != outside || s.Fixed != fixed || s.Other.IsValid() != (fixed == protocol.TriFalse) {
			t.Fatalf("state %+v, want %v, fixed %v", s, outside, fixed)
		}
	}
	replaced := func(k *keeper, l link) { // link 0 is lost and connects anew
		k.lost(0, errors.New("gone"))
		k.links[0] = answer{link: l, observer: "2", server: netip.MustParseAddr("198.51.100.9")}
	}
	for name, body := range map[string]func(t *testing.T, k *keeper, links [2]*pokedLink){
		"moved": func(t *testing.T, k *keeper, links [2]*pokedLink) {
			t.Helper()
			k.seen(1, after)
			expect(t, k, after, protocol.TriTrue)
			if links[0].pokes != 0 {
				t.Fatal("asked again although both agree")
			}
		},
		"silent": func(t *testing.T, k *keeper, _ [2]*pokedLink) {
			t.Helper()
			k.lost(1, errors.New("no answer"))
			expect(t, k, after, protocol.TriUnknown)
		},
		"depends on the destination": func(t *testing.T, k *keeper, links [2]*pokedLink) {
			t.Helper()
			k.seen(1, before)
			expect(t, k, before, protocol.TriFalse)
			if links[0].pokes != 0 {
				t.Fatal("the answers doubt each other in turn")
			}
		},
		"another address each": func(t *testing.T, k *keeper, links [2]*pokedLink) {
			t.Helper()
			k.seen(1, third)
			expect(t, k, after, protocol.TriFalse)
			if links[0].pokes != 0 {
				t.Fatal("the answers doubt each other in turn")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			k, links := start()
			expect(t, k, before, protocol.TriTrue)
			replaced(k, links[0])
			k.seen(0, after)
			expect(t, k, before, protocol.TriUnknown)
			if links[1].pokes != 1 {
				t.Fatalf("the other observer was asked again %d times", links[1].pokes)
			}
			body(t, k, links)
		})
	}
}

// TestFixedNeverWrong: while the address of a NAT that does not depend on
// the destination changes, no state says that it does.
func TestFixedNeverWrong(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		nat := w.n.NAT(patient(nattest.FullCone()))
		k := w.keep(network, w.config(nat.Host()))
		first := w.await(k, "first address", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		nat.Rebind(nil)
		w.await(k, "new address", func(s State) bool {
			if s.Fixed == protocol.TriFalse {
				t.Fatalf("state %+v", s)
			}
			return checked(s) && s.Fixed == protocol.TriTrue && s.Outside.Addr() != first.Outside.Addr()
		})
	})
}

// TestRouterPortChange: the router forwards another port from some moment
// on. Outside stays, and yet the verdict is about something else.
func TestRouterPortChange(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		above := w.n.NAT(patient(nattest.FullCone()))
		router := above.NAT(patient(nattest.PortRestricted()))
		var change atomic.Uint32
		gateway, _ := w.serveNATPMP(router, func(p uint16) uint16 { return p ^ uint16(change.Load()) })
		h := router.Host()
		cfg := w.config(h)
		cfg.Mapper = w.mapper(h, func() netip.Addr { return gateway })
		cfg.Recheck = 1000 * time.Hour
		k := w.keep(network, cfg)
		first := w.await(k, "verdict", checked)
		change.Store(1)
		s := w.await(k, "router change", func(s State) bool { return s.Router.External != first.Router.External })
		if s.Outside != first.Outside || s.Generation != first.Generation || s.Reachable != protocol.TriUnknown || checked(s) {
			t.Fatalf("after the change %+v, before %+v", s, first)
		}
		w.await(k, "new verdict", checked)
	})
}

// TestRouterClaim: the port's description, external port and leftover go into
// the request, and the State has the claim to store, until Close.
func TestRouterClaim(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		router := w.n.NAT(patient(nattest.PortRestricted()))
		gateway, _ := w.serveNATPMP(router, func(uint16) uint16 { return 8123 })
		h := router.Host()
		cfg := w.config(h)
		cfg.Mapper = w.mapper(h, func() netip.Addr { return gateway })
		cfg.Request = portmapper.Request{Description: "test", ExternalPort: 8123, Exact: true}
		k := w.keep(network, cfg)
		s := w.await(k, "opening", func(s State) bool { return s.Router.External.IsValid() })
		if s.Claim.External != s.Router.External || s.Claim.Network != network || s.Claim.Internal != s.Local || s.Router.External.Port() != 8123 {
			t.Fatalf("claim %+v, state %+v", s.Claim, s)
		}
		if err := k.Close(); err != nil {
			t.Fatal(err)
		}
		if s, _ = k.State(); s.Claim != (portmapper.Claim{}) {
			t.Fatalf("after Close: %+v", s.Claim)
		}
	})
}

// TestRouterLeftover: the claim on what may be left in the router stays in the
// State while the router does not answer, before the opening and after Close.
func TestRouterLeftover(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		router := w.n.NAT(patient(nattest.PortRestricted()))
		gateway, stop := w.serveNATPMP(router, func(p uint16) uint16 { return p })
		h := router.Host()
		cfg := w.config(h)
		cfg.Mapper = w.mapper(h, func() netip.Addr { return gateway })
		k := w.keep(network, cfg)
		s := w.await(k, "opening", func(s State) bool { return s.Router.External.IsValid() })
		stop()
		if err := k.Close(); err != nil {
			t.Fatal(err)
		}
		left := s.Claim
		if s, _ = k.State(); s.Claim != left {
			t.Fatalf("after Close: %+v, want %+v", s.Claim, left)
		}
		cfg.Request.Claim = left
		k = w.keep(network, cfg)
		s, _ = k.State()
		if s.Claim != left {
			t.Fatalf("at the start: %+v", s.Claim)
		}
		if s = w.await(k, "failure", func(s State) bool { return s.RouterErr != nil }); s.Claim != left {
			t.Fatalf("without an answer: %+v", s.Claim)
		}
	})
}

// TestRouterReplaced: the opening ran out because there is another gateway.
func TestRouterReplaced(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		router := w.n.NAT(patient(nattest.PortRestricted()))
		same := func(p uint16) uint16 { return p }
		old, stop := w.serveNATPMP(router, same)
		var gateway atomic.Pointer[netip.Addr]
		gateway.Store(&old)
		h := router.Host()
		cfg := w.config(h)
		cfg.Mapper = w.mapper(h, func() netip.Addr { return *gateway.Load() })
		k := w.keep(network, cfg)
		w.await(k, "opening", func(s State) bool { return s.Router.External.IsValid() })
		stop()
		w.await(k, "loss", func(s State) bool { return !s.Router.External.IsValid() && s.RouterErr != nil })
		next, _ := w.serveNATPMP(router, same)
		gateway.Store(&next)
		w.await(k, "new opening", func(s State) bool { return s.Router.External.IsValid() && s.RouterErr == nil })
	})
}

// TestLateAnswers: an observer that answers twice, or late, does not show.
func TestLateAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWorld(t)
		server := w.n.PublicHost()
		at := netip.AddrPortFrom(server.Addrs()[0], servicePort)
		pc, err := server.Listen("udp4", at)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			b := make([]byte, 1500)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				id, ok := stun.ParseBindingRequest(b[:n])
				if !ok {
					continue
				}
				resp := stun.AppendBindingResponse(nil, id, from.(*net.UDPAddr).AddrPort())
				_, _ = pc.WriteTo(resp, from)
				time.AfterFunc(time.Second, func() { _, _ = pc.WriteTo(resp, from) })
			}
		}()
		defer func() { _ = pc.Close(); <-done }()
		cfg := w.config(w.n.PublicHost())
		cfg.Observers, cfg.Checkers = []string{at.String()}, nil
		u := w.keep("udp", cfg).(*UDP)
		_ = u.SetReadDeadline(time.Now().Add(10 * time.Minute))
		var ne net.Error
		if n, from, err := u.ReadFrom(make([]byte, 100)); !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("read %d bytes from %v, %v", n, from, err)
		}
	})
}

// TestRecheckTooSoon: the port answered the checker, so for a while the NAT
// may let it in without letting strangers in.
func TestRecheckTooSoon(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		cfg := w.config(w.n.NAT(patient(nattest.FullCone())).Host())
		cfg.Recheck = time.Minute
		k := w.keep(network, cfg)
		first := w.await(k, "verdict", checked)
		next := w.await(k, "next verdict", func(s State) bool { return s.Checked.After(first.Checked) })
		if gap := next.Checked.Sub(first.Checked); gap < probeMemory-time.Minute || next.Reachable != protocol.TriTrue {
			t.Fatalf("checked again after %v: %+v", gap, next)
		}
	})
}
