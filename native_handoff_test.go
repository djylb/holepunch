package holepunch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/hostaddr"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
)

func listenLoopback(t *testing.T, family protocol.Family) *net.UDPConn {
	t.Helper()
	addrs, err := hostaddr.List()
	if err != nil {
		t.Fatal(err)
	}
	var loop netip.Addr
	for _, a := range addrs {
		if a.Up && a.Addr().IsLoopback() && family.Matches(a.Addr()) {
			loop = a.Addr()
			break
		}
	}
	if !loop.IsValid() {
		t.Skipf("no %s loopback interface", family)
	}
	c, err := net.ListenUDP(string(family), net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
	if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		t.Skipf("%s loopback unavailable: %v", family, err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestNativeHandoffRestoresHopLimit(t *testing.T) {
	for _, f := range []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6} {
		t.Run(string(f), func(t *testing.T) {
			c := listenLoopback(t, f)
			orig, err := udpsock.HopLimit(c)
			if errors.Is(err, errors.ErrUnsupported) {
				t.Skip(err)
			}
			if err != nil {
				t.Fatal(err)
			}
			low := 2
			if orig == low {
				low++
			}
			s := &udpSock{conn: c, fam: f, turn: make(chan struct{}, 1), hop: newHopCtl(c, new(atomic.Int64))}
			if _, err := s.write(t.Context(), []byte{1}, c.LocalAddr().(*net.UDPAddr).AddrPort(), low); err != nil {
				t.Fatal(err)
			}
			if got, err := udpsock.HopLimit(c); err != nil || got != low {
				t.Fatalf("after low-hop write: %d, %v", got, err)
			}
			if !s.detach() {
				t.Fatal("detach failed")
			}
			s.stopRead()
			var failed *failure
			h := handoff{socks: []*handSock{{sock: s}}}
			h.restore(&runtime{}, &failed)
			if failed != nil {
				t.Fatal(failed)
			}
			if got, err := udpsock.HopLimit(c); err != nil || got != orig {
				t.Fatalf("handed-over hop limit: %d, %v; original %d", got, err, orig)
			}
		})
	}
}

// gatedReply holds the native observer's authenticated reply before its UDP write.
type gatedReply struct {
	net.PacketConn
	wait func() error
}

func (c gatedReply) WriteTo(p []byte, to net.Addr) (int, error) {
	if err := c.wait(); err != nil {
		return 0, err
	}
	return c.PacketConn.WriteTo(p, to)
}

// nativeLoopbackNetwork binds real client sockets on the same loopbacks as
// the observers, so the test also works without a public route for either family.
type nativeLoopbackNetwork struct {
	Network
	v4, v6 netip.Addr
}

func (n nativeLoopbackNetwork) ListenPacket(ctx context.Context, network string, local netip.AddrPort, purpose string) (net.PacketConn, error) {
	addr := n.v4
	if network == "udp6" {
		addr = n.v6
	}
	return n.Network.ListenPacket(ctx, network, netip.AddrPortFrom(addr, local.Port()), purpose)
}

func TestNativeEarlyReportWithIPv6Blackhole(t *testing.T) {
	t.Run("warm", func(t *testing.T) { nativeEarlyReport(t, true) })
	t.Run("measured", func(t *testing.T) { nativeEarlyReport(t, false) })
}

func nativeEarlyReport(t *testing.T, warm bool) {
	t.Helper()
	v4 := listenLoopback(t, protocol.FamilyUDP4).LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	v6 := listenLoopback(t, protocol.FamilyUDP6).LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	v6Seen, allowV6 := make(chan struct{}), make(chan struct{})
	var first sync.Once
	wait := func(gate <-chan struct{}) error {
		select {
		case <-gate:
			return nil
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	listen := func(network string, addr netip.AddrPort) (net.PacketConn, error) {
		c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(addr))
		if err != nil {
			return nil, err
		}
		// The first IPv4 ACK cannot precede receipt of a real IPv6 probe.
		if network == "udp4" {
			return gatedReply{c, func() error { return wait(v6Seen) }}, nil
		}
		return gatedReply{c, func() error {
			first.Do(func() { close(v6Seen) })
			return wait(allowV6)
		}}, nil
	}
	w := &world{t: t, reg: natprobe.NewRegistry(natprobe.RegistryConfig{})}
	var err error
	w.srv, err = natprobe.NewServer(natprobe.ServerConfig{Registry: w.reg, Groups: []natprobe.ObserverGroup{{Bind: v4}, {Bind: v6}}, Listen: listen})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.srv.Close(); err != nil {
			t.Error(err)
		}
	})
	s := w.newSession()
	ps := w.startFor(s, protocol.RoleInitiator, testTimeouts(), nil)
	ps.Probe = w.srv.ProbeSpec()
	ps.Probe.Warm = warm
	ps.Probe.Incremental = !warm
	ps.Timeouts.ProbeTimeoutMs = 5000
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	link := newSrvLink(t, b)
	defer link.close()
	paths := 1
	if !warm {
		paths = 2
	}
	out := runClient(ctx, a, Options{
		MaxPaths:        paths,
		Network:         nativeLoopbackNetwork{Network: SystemNetwork(), v4: v4, v6: v6},
		ControlSecurity: protocol.ControlSecurityInsecureForTesting,
	})
	defer func() {
		cancel()
		select {
		case <-out:
		case <-time.After(5 * time.Second):
			t.Error("Punch did not exit")
		}
	}()
	link.send(ps)
	report := func() *protocol.ProbeReport {
		t.Helper()
		m, ok := link.next(6*time.Second, protocol.MsgProbeReport, protocol.MsgPunchResult)
		r, correct := m.(*protocol.ProbeReport)
		if !ok || !correct {
			t.Fatalf("expected probe report, received %T", m)
		}
		return r
	}
	hasPrimaryAck := func(r *protocol.ProbeReport, family protocol.Family) bool {
		for _, f := range r.Families {
			if f.Family != family {
				continue
			}
			for _, s := range f.Sockets {
				if s.Kind == protocol.SocketPrimary && slices.ContainsFunc(s.Rows, func(row protocol.RowReport) bool { return row.Observed.IsValid() }) {
					return true
				}
			}
		}
		return false
	}
	r := report()
	if !r.Early || len(r.Families) != 1 || !hasPrimaryAck(r, protocol.FamilyUDP4) {
		t.Fatalf("IPv6 reply withheld: early=%t, families=%d, elapsed=%d ms", r.Early, len(r.Families), r.ElapsedMs)
	}
	close(allowV6)
	r = report()
	if !hasPrimaryAck(r, protocol.FamilyUDP6) {
		t.Fatalf("IPv6 observer missing after release: early=%t, families=%d", r.Early, len(r.Families))
	}
}
