package portmapper

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/netmon"
	"github.com/djylb/timeshim"
)

// lan is a Network whose host has one address, which the test changes, and
// whose gateways are fakes. Behind its addresses are loopback sockets.
type lan struct {
	mu       sync.Mutex
	host     netip.Addr
	gateway  netip.Addr
	gateways map[netip.Addr]*fakeGW // reachable ones
	ears     map[earKey]*fakeEar
	deaf     bool // listening fails
	changed  chan<- struct{}
}

func (n *lan) set(fn func(*lan)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	fn(n)
}

func (n *lan) OutboundAddr(context.Context, string) (netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.host, nil
}

func (n *lan) ListenPacket(_ context.Context, _ string, laddr netip.AddrPort, _ string) (net.PacketConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if laddr.Addr() != n.host {
		return nil, syscall.EADDRNOTAVAIL
	}
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		return nil, err
	}
	return &lanConn{c, n}, nil
}

type lanConn struct {
	net.PacketConn
	n *lan
}

func (c *lanConn) WriteTo(b []byte, to net.Addr) (int, error) {
	at := to.(*net.UDPAddr).AddrPort().Addr().Unmap()
	c.n.mu.Lock()
	gw := c.n.gateways[at]
	c.n.mu.Unlock()
	if gw == nil || to.(*net.UDPAddr).Port != pcpServerPort {
		return len(b), nil // lost
	}
	return c.PacketConn.WriteTo(b, gw.conn.LocalAddr())
}

func (c *lanConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.PacketConn.ReadFrom(b)
	if err != nil {
		return n, from, err
	}
	c.n.mu.Lock()
	defer c.n.mu.Unlock()
	for at, gw := range c.n.gateways {
		if int(gw.port) == from.(*net.UDPAddr).Port {
			return n, net.UDPAddrFromAddrPort(netip.AddrPortFrom(at, pcpServerPort)), nil
		}
	}
	return n, from, nil
}

// fakeEar is a listening socket that hears what the test says.
type fakeEar struct {
	net.PacketConn // nil: other calls panic
	said           chan said
	closed         chan struct{}
	once           sync.Once
}

type said struct {
	from netip.Addr
	b    []byte
}

func (e *fakeEar) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case s := <-e.said:
		return copy(b, s.b), net.UDPAddrFromAddrPort(netip.AddrPortFrom(s.from, pcpServerPort)), nil
	case <-e.closed:
		return 0, nil, net.ErrClosed
	}
}

func (e *fakeEar) Close() error {
	e.once.Do(func() { close(e.closed) })
	return nil
}

func (n *lan) listen(local netip.Addr, group netip.AddrPort) (net.PacketConn, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.deaf {
		return nil, syscall.EADDRINUSE
	}
	if n.ears == nil {
		n.ears = make(map[earKey]*fakeEar)
	}
	e := &fakeEar{said: make(chan said), closed: make(chan struct{})}
	n.ears[earKey{local, group}] = e
	return e, nil
}

// ear returns the open listener of the host on a port, or nil.
func (n *lan) ear(port uint16) *fakeEar {
	n.mu.Lock()
	defer n.mu.Unlock()
	for key, e := range n.ears {
		if key.local == n.host && key.group.Port() == port {
			select {
			case <-e.closed:
			default:
				return e
			}
		}
	}
	return nil
}

func (n *lan) state() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.gateway.IsValid() {
		return ""
	}
	return n.host.String() + " " + n.gateway.String()
}

// move changes the host's address and gateway and tells about it.
func (n *lan) move(host, gateway netip.Addr) {
	n.mu.Lock()
	n.host, n.gateway = host, gateway
	changed := n.changed
	n.mu.Unlock()
	select {
	case changed <- struct{}{}:
	default:
	}
}

var (
	hostA, hostB = netip.MustParseAddr("192.168.7.10"), netip.MustParseAddr("192.168.8.10")
	gwA, gwB     = netip.MustParseAddr("192.168.7.1"), netip.MustParseAddr("192.168.8.1")
)

func newLAN(t *testing.T) (*lan, *Mapper, *timeshim.Fake) {
	t.Helper()
	fc := timeshim.NewFake(newsStart)
	n := &lan{host: hostA, gateway: gwA, gateways: map[netip.Addr]*fakeGW{gwA: newFakeGW(t), gwB: newFakeGW(t)}}
	for _, gw := range n.gateways {
		gw.use(fc)
	}
	m := New(Config{
		Network: n, Watch: true, AttemptTimeout: 300 * time.Millisecond,
		Gateway: func(context.Context, netip.Addr) (netip.Addr, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			if !n.gateway.IsValid() {
				return netip.Addr{}, errNoDefaultRoute
			}
			return n.gateway, nil
		},
	})
	m.clk, m.ssdpMulticast, m.hostState, m.listen = fc, false, n.state, n.listen
	m.subscribe = func(c chan<- struct{}, _ netmon.NotifyOptions) (func(), error) {
		n.set(func(n *lan) { n.changed = c })
		return func() {}, nil
	}
	t.Cleanup(func() { _ = m.Close() })
	return n, m, fc
}

// passes lets time go by in up to 50 steps until ok, limit at most.
func passes(t *testing.T, fc *timeshim.Fake, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	end := fc.Now().Add(limit)
	testkit.WaitFor(t, what, func() bool {
		if ok() {
			return true
		}
		fc.Advance(min(end.Sub(fc.Now()), limit/50)) // by zero at the end, for what is due then
		return false
	})
}

// TestHostMoves: an opening for this host, whatever its address, follows it
// to another address and to another gateway and leaves nothing behind where
// the old gateway can still be reached.
func TestHostMoves(t *testing.T) {
	for _, method := range preference[:2] {
		t.Run(string(method), func(t *testing.T) {
			n, m, fc := newLAN(t)
			base := n.gateways[gwA]
			req := Request{Network: "tcp", Internal: netip.AddrPortFrom(netip.IPv4Unspecified(), 80), ExternalPort: 8080, Policy: policy(0, method)}
			l, err := m.Open(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			opened := func(internal, gateway netip.Addr) func() bool {
				return func() bool {
					info, _ := l.Info()
					c := l.Claim()
					return info.External.Port() == 8080 && info.Internal == netip.AddrPortFrom(internal, 80) && c.Internal == info.Internal && c.Gateway == gateway && c.Local == internal
				}
			}
			if !opened(hostA, gwA)() {
				t.Fatalf("Claim() = %+v", l.Claim())
			}
			testkit.WaitFor(t, "the subscription", func() bool { return n.ear(announcePort) != nil })

			// Another address, the same gateway.
			n.move(hostB, gwA)
			passes(t, fc, time.Second, "the new address", opened(hostB, gwA))
			if method == protocol.PortMapPCP {
				base.set(func(f *fakeGW) {
					if e := f.pcpActive[mappedPort{tcp, 80}]; f.pcpDeletes != 1 || len(f.pcpActive) != 1 || e.internal != hostB {
						t.Errorf("%d deletes, entry %+v", f.pcpDeletes, e)
					}
				})
			}
			// Another gateway, the old one still there.
			n.move(hostB, gwB)
			passes(t, fc, time.Minute, "the new gateway", opened(hostB, gwB))
			if got := base.active(); got != 0 {
				t.Errorf("%d openings left at the old gateway", got)
			}
			// Off the network, and back at a place whose gateway does not answer
			// yet.
			_, changed := l.Info()
			n.move(hostB, netip.Addr{})
			n.set(func(n *lan) { delete(n.gateways, gwA) })
			n.move(hostA, gwA)
			passes(t, fc, time.Minute, "the loss", func() bool { info, _ := l.Info(); return !info.External.IsValid() })
			waitChanged(t, changed)
			n.set(func(n *lan) { n.gateways[gwA] = base })
			passes(t, fc, 2*time.Minute, "the way back", opened(hostA, gwA))
			if err := l.Close(); err != nil {
				t.Fatal(err)
			}
			if base.active() != 0 {
				t.Error("left open")
			}
		})
	}
}

// TestAnnouncementHeard: an announcement at the socket has the opening made
// again, and there are sockets only while there are leases.
func TestAnnouncementHeard(t *testing.T) {
	n, m, fc := newLAN(t)
	base := goroutineBase()
	gw := n.gateways[gwA]
	l, err := m.Open(t.Context(), Request{Network: "udp", Internal: netip.AddrPortFrom(hostA, 80), Policy: policy(0, protocol.PortMapPCP)})
	if err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the listeners", func() bool { return n.ear(announcePort) != nil && n.ear(ssdpPort) != nil })
	gw.restart()
	n.ear(announcePort).said <- said{gwA, pcpAnnouncement(0)}
	passes(t, fc, time.Second, "the opening made again", func() bool { return gw.active() == 1 })
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the listeners' end", func() bool { return n.ear(announcePort) == nil && n.ear(ssdpPort) == nil })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	noLeak(t, base)
}

// TestEarsFollow: the listeners move along with an opening at once.
func TestEarsFollow(t *testing.T) {
	n, m, fc := newLAN(t)
	l, err := m.Open(t.Context(), Request{Network: "tcp", Internal: netip.AddrPortFrom(netip.IPv4Unspecified(), 80), Policy: policy(0, protocol.PortMapPCP)})
	if err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the listeners", func() bool { return n.ear(announcePort) != nil && n.ear(ssdpPort) != nil })
	n.move(hostB, gwA)
	testkit.WaitFor(t, "the new address", func() bool { fc.Advance(0); return l.Claim().Local == hostB })
	testkit.WaitFor(t, "the listeners there", func() bool { return n.ear(announcePort) != nil && n.ear(ssdpPort) != nil })
	n.set(func(n *lan) {
		open := 0
		for key, e := range n.ears {
			select {
			case <-e.closed:
			default:
				open++
				if key.local != hostB {
					t.Errorf("still listening at %v", key)
				}
			}
		}
		if open != 2 {
			t.Errorf("%d listeners", open)
		}
	})
}

// TestListenFails: without the sockets everything else works, and they are
// tried again.
func TestListenFails(t *testing.T) {
	n, m, fc := newLAN(t)
	n.set(func(n *lan) { n.deaf = true })
	if _, err := m.Open(t.Context(), Request{Network: "udp", Internal: netip.AddrPortFrom(hostA, 80), Policy: policy(0, protocol.PortMapPCP)}); err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the subscription", func() bool { n.mu.Lock(); defer n.mu.Unlock(); return n.changed != nil })
	n.set(func(n *lan) { n.deaf = false })
	passes(t, fc, 2*watchPoll, "the listeners", func() bool { return n.ear(announcePort) != nil })
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if n.ear(announcePort) != nil {
		t.Error("a listener outlived the Mapper")
	}
}

// TestForgedAnnouncements: a flood of them causes few requests and no loss.
func TestForgedAnnouncements(t *testing.T) {
	n, m, fc := newLAN(t)
	gw := n.gateways[gwA]
	l, err := m.Open(t.Context(), Request{Network: "udp", Internal: netip.AddrPortFrom(hostA, 80), Policy: policy(86400, protocol.PortMapPCP)})
	if err != nil {
		t.Fatal(err)
	}
	gw.set(func(f *fakeGW) { f.grant = 86400 })
	_, changed := l.Info()
	for range 10 * 60 {
		for i := range 10 {
			m.announced(gwA, pcpAnnouncement(uint32(i)))
		}
		fc.Advance(time.Minute)
	}
	testkit.WaitFor(t, "a check", func() bool { return gw.counts().pcpRenews > 0 })
	if c := gw.counts(); c.received > 25 {
		t.Errorf("%d requests in ten hours", c.received)
	}
	select {
	case <-changed:
		info, _ := l.Info()
		if !info.External.IsValid() {
			t.Error("lost")
		}
	default:
	}
}

func TestSystemHostState(t *testing.T) {
	if a, b := systemHostState(), systemHostState(); a != b {
		t.Errorf("%q, then %q", a, b)
	}
	if _, err := interfaceOf(netip.MustParseAddr("192.0.2.66")); !errors.Is(err, errGatewayInterface) {
		t.Errorf("interfaceOf(foreign address) = %v", err)
	}
}
