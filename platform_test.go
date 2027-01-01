package holepunch

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
)

// Android 11 and later refuse the interface list to ordinary apps. The
// session then runs without LAN addresses, still connects, and says so in
// Diagnostics.Warn and punch_result.warn; a panicking InterfaceAddrs is the
// same failure.
func TestInterfaceListUnavailable(t *testing.T) {
	t.Parallel()
	for _, panics := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "panic"}[panics], func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			ps := &pairScript{w: w, timeouts: testTimeouts()}
			pr := runPair(t, w, [2]*nattest.NATConfig{prc(), prc()}, ps, func(_ int, o *Options) {
				o.Env.Net = noInterfacesNetwork{Network: o.Env.Net, panics: panics}
			})
			defer pr.closeAll()
			wantSuccess(t, pr)
			for i := range 2 {
				d := pr.res[i].sess.Diagnostics()
				if !slices.Contains(d.Warn, protocol.WarnInterfaceListUnavailable) {
					t.Fatalf("client %d: warn %v", i, d.Warn)
				}
				if panics != (d.Counters.CallbackPanics > 0) {
					t.Fatalf("client %d: %d callback panics", i, d.Counters.CallbackPanics)
				}
				if r := ps.results[i]; r == nil || !slices.Contains(r.Warn, protocol.WarnInterfaceListUnavailable) {
					t.Fatalf("client %d: punch_result %+v", i, r)
				}
			}
		})
	}
}

// An unresolvable LocalInterface (Android refuses the interface table; or
// the name does not exist) leaves the session without a preference and
// with the same warning; an interface the Network lists by name
// gives its addresses.
func TestLocalInterfaceUnavailable(t *testing.T) {
	t.Parallel()
	_, h := simHost(t)
	for _, c := range []struct {
		name  string
		netw  Network
		iface string
		want  int
	}{
		{"missing", h, "holepunch-no-such-if", 0},
		{"refused", noInterfacesNetwork{Network: h}, "eth0", 0},
		{"listed", h, "eth0", 1},
	} {
		rt := newTestRuntime(t, fakeClock(t), c.netw)
		rt.opts.Sockets.LocalInterface = c.iface
		if err := rt.readHosts(); err != nil {
			t.Fatal(err)
		}
		if len(rt.ifacePrefer) != c.want || slices.Contains(rt.warnings(), protocol.WarnInterfaceListUnavailable) == (c.want > 0) {
			t.Fatalf("%s: preference %v, warn %v", c.name, rt.ifacePrefer, rt.warnings())
		}
	}
}

// noInterfacesNetwork fails InterfaceAddrs the way Android does (netlink
// permission denied), or panics.
type noInterfacesNetwork struct {
	Network
	panics bool
}

func (n noInterfacesNetwork) InterfaceAddrs() ([]net.Interface, [][]netip.Prefix, error) {
	if n.panics {
		panic("interface list")
	}
	return nil, nil, &net.OpError{Op: "route", Net: "ip+net", Err: os.NewSyscallError("netlinkrib", fs.ErrPermission)}
}

// Without a default gateway — Android may refuse /proc/net/route too — the
// port mapper fails with ErrNoGateway, and only port mapping is off: the
// session punches as usual.
func TestPortMapperWithoutGateway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ps := &pairScript{w: w, timeouts: testTimeouts()}
	var maps [2]*mapErrors
	pr := runPair(t, w, [2]*nattest.NATConfig{prc(), prc()}, ps, func(i int, o *Options) {
		m := portmapper.New(portmapper.Config{
			Network: o.Env.Net,
			Gateway: func(context.Context, netip.Addr) (netip.Addr, error) {
				return netip.Addr{}, &fs.PathError{Op: "open", Path: "/proc/net/route", Err: fs.ErrPermission}
			},
		})
		t.Cleanup(func() { _ = m.Close() })
		maps[i] = &mapErrors{m: m}
		o.Sockets.PortMapper = maps[i]
	})
	defer pr.closeAll()
	wantSuccess(t, pr)
	for i := range 2 {
		errs := maps[i].all()
		if len(errs) == 0 {
			t.Fatalf("client %d: no mapping attempted", i)
		}
		for _, err := range errs {
			if !errors.Is(err, portmapper.ErrNoGateway) {
				t.Fatalf("client %d: Map error %v, want ErrNoGateway", i, err)
			}
		}
		if res := pr.res[i].sess.Result(); res.Path.PortMapping != nil {
			t.Fatalf("client %d: mapping %+v", i, res.Path.PortMapping)
		}
	}
}

// mapErrors is a PortMapper that records the errors of a real Mapper.
type mapErrors struct {
	m    *portmapper.Mapper
	mu   sync.Mutex
	errs []error
}

func (r *mapErrors) Map(ctx context.Context, conn net.PacketConn, p protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	info, release, err := r.m.Map(ctx, conn, p)
	r.mu.Lock()
	r.errs = append(r.errs, err)
	r.mu.Unlock()
	return info, release, err
}

func (r *mapErrors) all() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.errs)
}

// The library binds every socket for one family, "udp4" or "udp6", and
// never asks for a dual-stack one, so no platform's IPV6_V6ONLY default can
// change what a socket receives.
func TestSocketsPerFamily(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ps := &pairScript{w: w, timeouts: testTimeouts()}
	var nets [2]*familyLog
	pr := runPair(t, w, [2]*nattest.NATConfig{prc(), prc()}, ps, func(i int, o *Options) {
		nets[i] = &familyLog{Network: o.Env.Net}
		o.Env.Net = nets[i]
	})
	defer pr.closeAll()
	wantSuccess(t, pr)
	for i := range 2 {
		got := nets[i].all()
		if len(got) == 0 {
			t.Fatalf("client %d opened no socket", i)
		}
		for _, n := range got {
			if n != string(protocol.FamilyUDP4) && n != string(protocol.FamilyUDP6) {
				t.Fatalf("client %d asked for a %q socket", i, n)
			}
		}
	}
}

// familyLog records the network of every ListenPacket.
type familyLog struct {
	Network
	mu   sync.Mutex
	nets []string
}

func (l *familyLog) ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, purpose string) (net.PacketConn, error) {
	l.mu.Lock()
	l.nets = append(l.nets, network)
	l.mu.Unlock()
	return l.Network.ListenPacket(ctx, network, laddr, purpose)
}

func (l *familyLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.nets)
}

// uncomparableNetwork returns its sockets as values of a type == cannot
// compare, which a Network may do.
type uncomparableNetwork struct{ Network }

func (n uncomparableNetwork) ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, purpose string) (net.PacketConn, error) {
	c, err := n.Network.ListenPacket(ctx, network, laddr, purpose)
	if err != nil {
		return nil, err
	}
	return uncomparableConn{PacketConn: c}, nil
}

// Whatever its sockets' type, a session hands over open sockets: the
// session group tells them apart by identity, not by comparing the conns.
func TestUncomparableConnsHandedOpen(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	ps := &pairScript{w: w, timeouts: testTimeouts()}
	pr := runPair(t, w, [2]*nattest.NATConfig{prc(), prc()}, ps, func(_ int, o *Options) {
		o.Env.Net = uncomparableNetwork{o.Env.Net}
	})
	defer pr.closeAll()
	for i, r := range pr.res {
		if r.err != nil {
			t.Fatalf("client %d: %v", i, r.err)
		}
		to := net.UDPAddrFromAddrPort(r.sess.Result().Path.RemoteAddr)
		if _, err := r.sess.PacketConn().WriteTo([]byte("x"), to); errors.Is(err, net.ErrClosed) {
			t.Fatalf("client %d: handed over a closed socket", i)
		}
	}
}

// An explicit address only overrides its own family. Input storage remains
// the caller's after validation, even when a mapped IPv4 address is unwrapped.
func TestSocketAddressPreferences(t *testing.T) {
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	h := n.PublicHost(netip.IPv4Unspecified(), netip.IPv6Unspecified())
	v4, v6 := h.Addrs()[0], h.Addrs()[1]
	mapped := netip.AddrFrom16(v4.As16())
	for _, tc := range []struct {
		name   string
		addrs  []netip.Addr
		v4, v6 netip.Addr
	}{
		{"both", []netip.Addr{mapped, v6}, v4, v6},
		{"reverse", []netip.Addr{v6, mapped}, v4, v6},
		{"one family", []netip.Addr{mapped}, v4, netip.Addr{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := Options{Env: Env{Net: h}, Sockets: SocketOptions{LocalAddrs: tc.addrs}}
			if err := validateOptions(&o); err != nil {
				t.Fatal(err)
			}
			tc.addrs[0] = netip.Addr{}
			rt := testRuntimeWithOptions(t, o)
			if err := rt.readHosts(); err != nil {
				t.Fatal(err)
			}
			if got := rt.preferredAddr(protocol.FamilyUDP4); got != tc.v4 {
				t.Errorf("udp4: got %v, want %v", got, tc.v4)
			}
			if got := rt.preferredAddr(protocol.FamilyUDP6); got != tc.v6 {
				t.Errorf("udp6: got %v, want %v", got, tc.v6)
			}
		})
	}
}

func TestExplicitAddressOnWrongInterface(t *testing.T) {
	t.Parallel()
	so := newSolo(t, newWorld(t), func(o *Options) {
		o.Sockets.LocalInterface = "eth0"
		o.Sockets.LocalAddrs = []netip.Addr{netip.MustParseAddr("192.0.2.231")}
	})
	so.open().send(so.w.startFor(so.s, so.role, testTimeouts(), nil))
	so.wantFailure(so.result(5*time.Second), protocol.ReasonInvalidArgument)
	if so.track.Stats().Total.Opened != 0 {
		t.Fatal("socket opened with incompatible address and interface")
	}
}

type noDefaultRoute struct{ Network }

func (noDefaultRoute) OutboundAddr(context.Context, string) (netip.Addr, error) {
	return netip.Addr{}, errors.New("no default route")
}

// A host can reach a directly connected observer without a default route.
// Its primary must still have a usable local endpoint for the probe report.
func TestOnLinkProbePrimary(t *testing.T) {
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	h := n.PublicHost(netip.IPv4Unspecified(), netip.IPv6Unspecified())
	rt := newTestRuntime(t, fakeClock(t), noDefaultRoute{h})
	if err := rt.readHosts(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6} {
		fs := rt.fam(f)
		if !rt.bindProbePrimary(t.Context(), fs) {
			t.Fatal(fs.bindErr)
		}
		if got := fs.primary.local; !protocol.UsableEndpoint(f, got) || !slices.Contains(h.Addrs(), got.Addr()) {
			t.Errorf("%s primary %v missing from probe report", f, got)
		}
	}
}
