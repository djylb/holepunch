package portkeep

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
)

// The simulated world: three STUN servers and a checker on the core, each
// service on its own host. It runs in a synctest bubble, where every wait is
// free and deterministic.
type world struct {
	t         *testing.T
	n         *nattest.Network
	observers []*nattest.Host
	servers   []*server
	checker   *nattest.Host
}

const servicePort = 3478

func listenOn(h *nattest.Host) func(context.Context, netip.AddrPort) (Endpoint, error) {
	return func(ctx context.Context, local netip.AddrPort) (Endpoint, error) {
		e, err := h.ListenTCP(ctx, local)
		if err != nil {
			return nil, err
		}
		return e, nil
	}
}

// server is a STUN server for both transports that a test can stop.
type server struct {
	ln   *nattest.TCPEndpoint
	pc   net.PacketConn
	done chan struct{}
}

func (w *world) serve(h *nattest.Host) *server {
	w.t.Helper()
	return w.serveAt(h, netip.AddrPortFrom(h.Addrs()[0], servicePort))
}

func (w *world) serveAt(h *nattest.Host, at netip.AddrPort) *server {
	w.t.Helper()
	ln, err := h.ListenTCP(w.t.Context(), at)
	if err != nil {
		w.t.Fatal(err)
	}
	pc, err := h.Listen("udp4", at)
	if err != nil {
		w.t.Fatal(err)
	}
	s := &server{ln: ln, pc: pc, done: make(chan struct{}, 2)}
	go func() { _ = (stun.ServerConfig{}).ServeTCP(ln); s.done <- struct{}{} }()
	go func() { _ = stun.Serve(pc); s.done <- struct{}{} }()
	return s
}

func (s *server) stop() {
	_, _ = s.ln.Close(), s.pc.Close()
	<-s.done
	<-s.done
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, n: nattest.NewNetwork(nattest.WithSeed(7), nattest.WithCoreLink(nattest.LinkConfig{Delay: 10 * time.Millisecond}))}
	for range 3 {
		h := w.n.PublicHost()
		w.observers = append(w.observers, h)
		w.servers = append(w.servers, w.serve(h))
	}
	w.checker = w.n.PublicHost()
	ln, err := w.checker.ListenTCP(t.Context(), netip.AddrPortFrom(w.checker.Addrs()[0], servicePort))
	if err != nil {
		t.Fatal(err)
	}
	c := &Checker{Network: w.checker, ListenTCP: listenOn(w.checker)}
	served := make(chan struct{})
	go func() { _ = c.Serve(ln); close(served) }()
	t.Cleanup(func() {
		_ = ln.Close()
		<-served
		for _, s := range w.servers {
			s.stop()
		}
		if err := w.n.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}

func (w *world) index(observer string) int {
	w.t.Helper()
	i := slices.IndexFunc(w.observers, func(h *nattest.Host) bool { return service(h) == observer })
	if i < 0 {
		w.t.Fatalf("unknown observer %q", observer)
	}
	return i
}

// replace stops the server of an observer; another one, that nobody asks,
// takes its place for the cleanup.
func (w *world) replace(i int) {
	w.t.Helper()
	w.servers[i].stop()
	w.servers[i] = w.serve(w.n.PublicHost())
}

func service(h *nattest.Host) string {
	return netip.AddrPortFrom(h.Addrs()[0], servicePort).String()
}

func (w *world) config(h *nattest.Host) Config {
	return Config{
		Network: h, ListenTCP: listenOn(h),
		Observers: []string{service(w.observers[0]), service(w.observers[1]), service(w.observers[2])},
		Checkers:  []string{service(w.checker)},
	}
}

// kept is what TCP and UDP have in common.
type kept interface {
	State() (State, <-chan struct{})
	Close() error
}

func (w *world) keep(network string, cfg Config) kept {
	w.t.Helper()
	var k kept
	var err error
	if network == "tcp" {
		k, err = ListenTCP(w.t.Context(), cfg)
	} else {
		k, err = ListenUDP(w.t.Context(), cfg)
	}
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = k.Close() })
	return k
}

// await waits, in simulated time, for a state.
func (w *world) await(k kept, what string, ok func(State) bool) State {
	w.t.Helper()
	end := time.NewTimer(3 * time.Hour)
	defer end.Stop()
	for {
		s, changed := k.State()
		if ok(s) {
			return s
		}
		select {
		case <-changed:
		case <-end.C:
			w.t.Fatalf("%s: never came; state %+v", what, s)
		}
	}
}

func checked(s State) bool { return !s.Checked.IsZero() }

func patient(cfg nattest.NATConfig) nattest.NATConfig {
	cfg.MappingTimeout = time.Minute // longer than a query interval
	return cfg
}

// simulate runs body for both transports.
func simulate(t *testing.T, body func(t *testing.T, w *world, network string)) {
	t.Helper()
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { body(t, newWorld(t), network) })
		})
	}
}

func TestNATTypes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nat       nattest.NATConfig
		fixed     protocol.Tri
		reachable protocol.Tri
	}{
		{"full cone", nattest.FullCone(), protocol.TriTrue, protocol.TriTrue},
		{"restricted", nattest.RestrictedCone(), protocol.TriTrue, protocol.TriFalse},
		{"port restricted", nattest.PortRestricted(), protocol.TriTrue, protocol.TriFalse},
		{"symmetric", nattest.SymmetricRandom(), protocol.TriFalse, protocol.TriFalse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			simulate(t, func(t *testing.T, w *world, network string) {
				t.Helper()
				nat := w.n.NAT(patient(tc.nat))
				h := nat.Host()
				k := w.keep(network, w.config(h))
				s := w.await(k, "verdict", func(s State) bool { return checked(s) && s.Fixed != protocol.TriUnknown })
				if s.Fixed != tc.fixed || s.Reachable != tc.reachable || s.Outside.Addr() != nat.ExternalIPs()[0] || s.Generation != 1 ||
					s.Other.IsValid() != (tc.fixed == protocol.TriFalse) || s.Other == s.Observed {
					t.Fatalf("state %+v", s)
				}
				// It stays so for hours, without a further change of address.
				time.Sleep(3 * time.Hour)
				if later, _ := k.State(); later.Outside != s.Outside || later.Generation != 1 || later.Reachable != s.Reachable || later.Fixed != s.Fixed || !later.Checked.After(s.Checked) {
					t.Fatalf("later %+v", later)
				}
				if err := k.Close(); err != nil {
					t.Fatal(err)
				}
				if n := h.OpenSockets(); n != 0 {
					t.Fatalf("%d sockets left after Close", n)
				}
				if s, _ := k.State(); s.Outside.IsValid() || !errors.Is(s.Err, net.ErrClosed) {
					t.Fatalf("state after Close %+v", s)
				}
			})
		})
	}
}

// TestAddressChange: the provider hands out another address, silently for
// UDP. The old one is given up before the new one is known.
func TestAddressChange(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		nat := w.n.NAT(patient(nattest.FullCone()))
		k := w.keep(network, w.config(nat.Host()))
		first := w.await(k, "first address", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		nat.Rebind(nil)
		moved := w.await(k, "change", func(s State) bool { return s.Outside != first.Outside })
		if moved.Reachable != protocol.TriUnknown {
			t.Fatalf("verdict kept over a change: %+v", moved)
		}
		s := w.await(k, "new verdict", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		if s.Outside.Addr() != nat.ExternalIPs()[0] || s.Reachable != protocol.TriTrue || s.Generation <= first.Generation {
			t.Fatalf("after the change %+v", s)
		}
	})
}

func TestObserverLost(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		nat := w.n.NAT(patient(nattest.FullCone()))
		k := w.keep(network, w.config(nat.Host()))
		first := w.await(k, "first address", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		for range 2 {
			now, _ := k.State()
			w.replace(w.index(now.Observer))
			w.await(k, "replacement", func(s State) bool { return s.Observer != now.Observer && s.Observer != "" })
			time.Sleep(time.Minute)
		}
		s, _ := k.State()
		if s.Outside != first.Outside || s.Generation != first.Generation || s.Reachable != protocol.TriTrue {
			t.Fatalf("the address did not survive: %+v, first %+v", s, first)
		}
		w.replace(w.index(s.Observer))
		if s := w.await(k, "loss", func(s State) bool { return !s.Outside.IsValid() }); s.Err == nil || s.Reachable != protocol.TriUnknown {
			t.Fatalf("without an observer %+v", s)
		}
	})
}

// TestFixedAfterReplacement: a replaced observer's answer is compared with
// the one in use, whichever link that is.
func TestFixedAfterReplacement(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		k := w.keep(network, w.config(w.n.NAT(patient(nattest.SymmetricRandom())).Host()))
		w.await(k, "comparison", func(s State) bool { return checked(s) && s.Fixed == protocol.TriFalse })
		before, _ := k.State()
		w.replace((w.index(before.Observer) + 1) % 2) // the first two are in use
		time.Sleep(5 * time.Minute)
		if s, _ := k.State(); s.Observer != before.Observer || s.Fixed != protocol.TriFalse {
			t.Fatalf("state %+v", s)
		}
	})
}

// TestMappingExpired: the NAT forgets everything and hands out other ports.
func TestMappingExpired(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		cfg := patient(nattest.FullCone())
		cfg.PortAlloc = nattest.Sequential
		nat := w.n.NAT(cfg)
		k := w.keep(network, w.config(nat.Host()))
		first := w.await(k, "first address", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		nat.ExpireAll()
		s := w.await(k, "new address", func(s State) bool { return checked(s) && s.Outside != first.Outside })
		if s.Outside.Addr() != first.Outside.Addr() || s.Reachable != protocol.TriTrue {
			t.Fatalf("after the expiry %+v", s)
		}
	})
}

// TestDoubleNAT: only the router's own forwarding lets strangers through to
// the host, and only when it forwards the port that is kept open above it.
func TestDoubleNAT(t *testing.T) {
	for _, tc := range []struct {
		name          string
		router, outer nattest.NATConfig
		reachable     protocol.Tri
	}{
		{"both open", nattest.FullCone(), nattest.FullCone(), protocol.TriTrue},
		{"router closed", nattest.PortRestricted(), nattest.FullCone(), protocol.TriFalse},
		{"provider closed", nattest.FullCone(), nattest.PortRestricted(), protocol.TriFalse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			simulate(t, func(t *testing.T, w *world, network string) {
				t.Helper()
				outer := w.n.NAT(patient(tc.outer))
				k := w.keep(network, w.config(outer.NAT(patient(tc.router)).Host()))
				s := w.await(k, "verdict", checked)
				if s.Reachable != tc.reachable || s.Outside.Addr() != outer.ExternalIPs()[0] {
					t.Fatalf("state %+v", s)
				}
			})
		})
	}
}

// TestCheckProvesNothing: each checker could be let in, or not, without any
// meaning for strangers.
func TestCheckProvesNothing(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		nat := w.n.NAT(patient(nattest.FullCone()))
		h, neighbour := nat.Host(), nat.Host()
		serveChecker := func(at *nattest.Host, port uint16) (stop func()) {
			ln, err := at.ListenTCP(t.Context(), netip.AddrPortFrom(at.Addrs()[0], port))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			c := &Checker{Network: at, ListenTCP: listenOn(at), AllowTarget: func(netip.Addr, netip.AddrPort) bool { return true }}
			go func() { _ = c.Serve(ln); close(done) }()
			return func() { _ = ln.Close(); <-done }
		}
		defer serveChecker(neighbour, 99)()
		defer serveChecker(w.observers[1], 99)()
		at := func(h *nattest.Host, port uint16) []string {
			return []string{netip.AddrPortFrom(h.Addrs()[0], port).String()}
		}
		for name, checkers := range map[string][]string{
			"none":        nil,
			"observer":    at(w.observers[1], 99),
			"same router": at(neighbour, 99),
			"absent":      at(w.checker, 9),
		} {
			cfg := w.config(h)
			cfg.Checkers = checkers
			k := w.keep(network, cfg)
			w.await(k, name, func(s State) bool {
				return s.Fixed == protocol.TriTrue && (s.CheckErr != nil || checkers == nil)
			})
			time.Sleep(time.Hour)
			if s, _ := k.State(); s.Reachable != protocol.TriUnknown || checked(s) {
				t.Errorf("%s: %+v", name, s)
			}
			if err := k.Close(); err != nil {
				t.Error(err)
			}
		}
	})
}

// TestVisitors: what strangers send reaches the user, and nothing of the
// upkeep does.
func TestVisitors(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		k := w.keep(network, w.config(w.n.NAT(patient(nattest.FullCone())).Host()))
		s := w.await(k, "verdict", checked)
		visitor := w.n.PublicHost()
		from := netip.AddrPortFrom(visitor.Addrs()[0], 7000)
		b := make([]byte, 100)
		if u, ok := k.(*UDP); ok {
			pc, err := visitor.Listen("udp4", from)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = pc.WriteTo([]byte("hello"), net.UDPAddrFromAddrPort(s.Outside))
			n, addr, err := u.ReadFrom(b)
			if err != nil || string(b[:n]) != "hello" || addr.String() != from.String() {
				t.Fatalf("read %q from %v, %v", b[:n], addr, err)
			}
			_, _ = u.WriteTo([]byte("back"), addr)
			if n, addr, err = pc.ReadFrom(b); err != nil || string(b[:n]) != "back" || addr.String() != s.Outside.String() {
				t.Fatalf("answer %q from %v, %v", b[:n], addr, err)
			}
			_ = u.SetReadDeadline(time.Now().Add(time.Hour))
			var ne net.Error
			if _, _, err := u.ReadFrom(b); !errors.As(err, &ne) || !ne.Timeout() {
				t.Fatalf("a datagram of the upkeep came through: %q, %v", b, err)
			}
			_ = u.Close()
			if _, _, err := u.ReadFrom(b); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("read after Close: %v", err)
			}
			return
		}
		e, err := visitor.ListenTCP(t.Context(), from)
		if err != nil {
			t.Fatal(err)
		}
		c, err := e.DialContext(t.Context(), s.Outside)
		if err != nil {
			t.Fatal(err)
		}
		l := k.(*TCP)
		got, err := l.Accept()
		if err != nil || got.RemoteAddr().String() != from.String() {
			t.Fatalf("accepted %v, %v", got, err)
		}
		time.Sleep(time.Hour) // another check: its connection is not accepted
		_ = l.Close()
		if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("accept after Close: %v", err)
		}
		_, _ = c.Write([]byte("x")) // the accepted connection survives
		if _, err := got.Read(b[:1]); err != nil {
			t.Fatal(err)
		}
	})
}

// roaming is a host network whose outbound address a test changes.
type roaming struct {
	*nattest.Host
	out chan netip.Addr // holds the current one
}

func (r roaming) OutboundAddr(context.Context, string) (netip.Addr, error) {
	a := <-r.out
	r.out <- a
	return a, nil
}

// TestLocalAddressChange: the host moves to another address of its own, and
// the kept port with it.
func TestLocalAddressChange(t *testing.T) {
	simulate(t, func(t *testing.T, w *world, network string) {
		t.Helper()
		h := w.n.NAT(patient(nattest.FullCone())).Host(netip.IPv4Unspecified(), netip.IPv4Unspecified())
		out := make(chan netip.Addr, 1)
		out <- h.Addrs()[0]
		cfg := w.config(h)
		cfg.Network = roaming{h, out}
		k := w.keep(network, cfg)
		first := w.await(k, "first address", func(s State) bool { return checked(s) && s.Fixed == protocol.TriTrue })
		<-out
		out <- h.Addrs()[1]
		s := w.await(k, "move", func(s State) bool { return s.Local != first.Local && checked(s) })
		if s.Local != netip.AddrPortFrom(h.Addrs()[1], first.Local.Port()) || s.Reachable != protocol.TriTrue {
			t.Fatalf("after the move %+v, before %+v", s, first)
		}
	})
}

func TestConfigInvalid(t *testing.T) {
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	h := n.PublicHost()
	for name, cfg := range map[string]Config{
		"no network":  {Observers: []string{"a:1"}},
		"no observer": {Network: h},
		"bad address": {Network: h, Observers: []string{"a"}},
		"port zero":   {Network: h, Observers: []string{"a:0"}},
		"negative":    {Network: h, Observers: []string{"a:1"}, Interval: -1},
	} {
		if _, err := ListenUDP(t.Context(), cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// serveNATPMP adds a host to nat's LAN that is the gateway and answers
// NAT-PMP (RFC 6886) for nat. Each forwarding gets the external port the test
// chooses with port.
func (w *world) serveNATPMP(nat *nattest.NAT, port func(uint16) uint16) (at netip.Addr, stop func()) {
	w.t.Helper()
	gw := nat.Host()
	at = gw.Addrs()[0]
	pc, err := gw.Listen("udp4", netip.AddrPortFrom(at, 5351))
	if err != nil {
		w.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 1100)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 2 || b[0] != 0 {
				continue
			}
			resp := []byte{0, 128 + b[1], 0, 0, 0, 0, 0, 1}
			if b[1] == 0 {
				ext := nat.ExternalIPs()[0].As4()
				_, _ = pc.WriteTo(append(resp, ext[:]...), from)
				continue
			}
			network := "udp"
			if b[1] == 2 {
				network = "tcp"
			}
			inner := binary.BigEndian.Uint16(b[4:])
			ext := port(inner)
			to := from.(*net.UDPAddr).AddrPort().Addr()
			if binary.BigEndian.Uint32(b[8:]) == 0 {
				to = netip.IPv4Unspecified()
			}
			nat.Forward(network, ext, netip.AddrPortFrom(to, inner))
			resp = binary.BigEndian.AppendUint16(append(resp, b[4:6]...), ext)
			_, _ = pc.WriteTo(append(resp, b[8:12]...), from)
		}
	}()
	stop = func() {
		_ = pc.Close()
		<-done
	}
	w.t.Cleanup(stop)
	return at, stop
}

// mapper returns a Mapper of client that asks the current gateway.
func (w *world) mapper(client *nattest.Host, gateway func() netip.Addr) *portmapper.Mapper {
	m := portmapper.New(portmapper.Config{
		Network: client,
		Gateway: func(context.Context, netip.Addr) (netip.Addr, error) { return gateway(), nil },
	})
	w.t.Cleanup(func() { _ = m.Close() })
	return m
}

// TestRouterMapping: a router that admits nobody by itself forwards the port
// when asked. Behind a second NAT the forwarded port is the one kept open.
func TestRouterMapping(t *testing.T) {
	same := func(p uint16) uint16 { return p }
	other := func(p uint16) uint16 { return p ^ 1 }
	for _, tc := range []struct {
		port   func(uint16) uint16
		name   string
		double bool
	}{
		{same, "router alone", false},
		{other, "router alone, another port", false},
		{same, "double NAT", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			simulate(t, func(t *testing.T, w *world, network string) {
				t.Helper()
				var above *nattest.NAT
				newNAT := w.n.NAT
				if tc.double {
					above = w.n.NAT(patient(nattest.FullCone()))
					newNAT = above.NAT
				}
				router := newNAT(patient(nattest.PortRestricted()))
				h := router.Host()
				cfg := w.config(h)
				gateway, _ := w.serveNATPMP(router, tc.port)
				cfg.Mapper = w.mapper(h, func() netip.Addr { return gateway })
				k := w.keep(network, cfg)
				s := w.await(k, "verdict", checked)
				if s.Reachable != protocol.TriTrue || s.Router.External != netip.AddrPortFrom(router.ExternalIPs()[0], tc.port(s.Local.Port())) {
					t.Fatalf("state %+v", s)
				}
				if tc.double {
					if s.Outside.Addr() != above.ExternalIPs()[0] {
						t.Fatalf("state %+v", s)
					}
				} else if s.Outside != s.Router.External {
					t.Fatalf("state %+v", s)
				}

				// The router gets another address: the lease follows, and so
				// does the port.
				router.Rebind(nil)
				moved := w.await(k, "move", func(s State) bool {
					return checked(s) && s.Reachable == protocol.TriTrue && s.Router.External.Addr() == router.ExternalIPs()[0]
				})
				if !tc.double && moved.Outside != moved.Router.External {
					t.Fatalf("after the move %+v", moved)
				}
				if err := k.Close(); err != nil {
					t.Fatal(err)
				}
				if n := h.OpenSockets(); n != 0 {
					t.Fatalf("%d sockets left after Close", n)
				}
			})
		})
	}
}
