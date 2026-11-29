package quicpath_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/quicpath"
)

// Verify both ends derived fresh packet keys from the actual successive starts.
func checkSessionIsolation(t *testing.T, a, b protocol.PunchStart) {
	t.Helper()
	codec := func(s protocol.PunchStart, role udpwire.Role) *udpwire.Codec {
		t.Helper()
		c, err := udpwire.NewCodec(s.Token, s.Wire.RouteID, role, udpwire.PadPolicy{Min: s.Wire.PayloadMin, Max: s.Wire.PayloadMax}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	p := codec(a, udpwire.RoleInitiator)
	packet, err := p.Seal(nil, &udpwire.Header{Type: udpwire.TPunch, Role: udpwire.RoleInitiator, Seq: p.NextSeq()}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	plain := make([]byte, udpwire.MaxPlaintext)
	var h udpwire.Header
	var tlvs udpwire.TLVs
	if why := codec(a, udpwire.RoleResponder).Open(packet, plain, &h, &tlvs); why != udpwire.OK {
		t.Fatalf("packet rejected in its own session: %v", why)
	}
	if why := codec(b, udpwire.RoleResponder).Open(packet, plain, &h, &tlvs); why != udpwire.ErrAuth {
		t.Fatalf("old packet under new credentials: %v", why)
	}
}

// The embedding still implements the network contract, but this value cannot
// serve directly as a map key for sharing the fixed UDP port.
type unhashableNetwork struct {
	_ [0]func()
	holepunch.Network
}

func TestSameTupleConflict(t *testing.T) {
	const port = 28045
	r := newRig(t, false, func(i int, cfg *quicpath.EndpointConfig) {
		cfg.Sockets.LocalPort = port + uint16(i)
		cfg.Env.Net = unhashableNetwork{Network: cfg.Env.Net}
	})
	first := r.mustConnect(t)
	ends, _ := r.connect()
	// Abort from the first endpoint to detect the collision can race the
	// other's local claim. At least one endpoint must report the *local*
	// tuple conflict; a peer abort need not carry that local sentinel.
	conflicts := 0
	for i, c := range ends {
		if c.value != nil {
			t.Fatalf("side %d delivered duplicate tuple", i)
		}
		if errors.Is(c.err, holepunch.ErrLocalPathInUse) {
			conflicts++
			if errors.Is(c.err, holepunch.ErrLocalPortInUse) || !errors.Is(c.err, holepunch.ErrLocalPortUnavailable) || r.ep[i].Diagnose().PortInUse {
				t.Fatalf("tuple collision permanently downgraded side %d: %v", i, c.err)
			}
		}
	}
	if conflicts == 0 {
		t.Fatalf("no local conflict reported: %v / %v", ends[0].err, ends[1].err)
	}
	exchange(t, r.ctx, first[0], first[1])
	next := r.mustConnect(t)
	if next[0].Route().Local == first[0].Route().Local && next[1].Route().Local == first[1].Route().Local {
		t.Fatal("next attempt reused both conflicting tuples")
	}
	exchange(t, r.ctx, next[0], next[1])
}

type interruptGate struct {
	armed                     atomic.Bool
	readOnce, interruptOnce   sync.Once
	reading, stopping, resume chan struct{}
}
type gatedNetwork struct {
	holepunch.Network
	gate *interruptGate
}

func (n gatedNetwork) ListenPacket(ctx context.Context, f string, a netip.AddrPort, p string) (net.PacketConn, error) {
	c, err := n.Network.ListenPacket(ctx, f, a, p)
	if err != nil {
		return nil, err
	}
	return gatedSocket{c, n.gate}, nil
}

type gatedSocket struct {
	net.PacketConn
	gate *interruptGate
}

func (c gatedSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.gate.armed.Load() {
		c.gate.readOnce.Do(func() { close(c.gate.reading) })
	}
	return c.PacketConn.ReadFrom(b)
}
func (c gatedSocket) SetReadDeadline(at time.Time) error {
	if c.gate.armed.Load() && !at.IsZero() && !at.After(time.Now()) {
		c.gate.interruptOnce.Do(func() { close(c.gate.stopping); <-c.gate.resume })
	}
	return c.PacketConn.SetReadDeadline(at)
}

func TestSetCloseJoinsTransport(t *testing.T) {
	g := &interruptGate{reading: make(chan struct{}), stopping: make(chan struct{}), resume: make(chan struct{})}
	r := newRig(t, false, func(i int, cfg *quicpath.EndpointConfig) {
		if i == 1 {
			cfg.Env.Net = gatedNetwork{cfg.Env.Net, g}
		}
	})
	release := sync.OnceFunc(func() { close(g.resume) })
	defer release()
	sets := r.sets(t)
	g.armed.Store(true)
	opened := make(chan error, 1)
	r.wg.Go(func() { _, err := sets[1].OpenAny(r.ctx); opened <- err })
	select {
	case <-g.reading:
	case <-r.ctx.Done():
		t.Fatal("transport did not begin reading")
	}
	closed := make(chan error, 1)
	r.wg.Go(func() { closed <- sets[1].Close() })
	select {
	case <-g.stopping:
	case <-r.ctx.Done():
		t.Fatal("transport did not interrupt read")
	}
	select {
	case err := <-closed:
		t.Fatalf("Close returned during transport shutdown: %v", err)
	default:
	}
	if r.hosts[1].OpenSockets() == 0 {
		t.Fatal("released sockets still in use by QUIC")
	}
	release()
	if err := receive(t, r.ctx, closed); err != nil {
		t.Fatal(err)
	}
	if err := receive(t, r.ctx, opened); !errors.Is(err, holepunch.ErrClosed) {
		t.Fatalf("Accept at Close: %v", err)
	}
	if r.hosts[1].OpenSockets() != 0 {
		t.Fatal("closed set retained a socket")
	}
}

func TestSetIdentityFailureIsSticky(t *testing.T) {
	r := newRig(t, true, nil)
	refuse := errors.New("unexpected application identity")
	var calls atomic.Int32
	r.opt[0].VerifyPeer = func(holepunch.PeerID, [32]byte) error { calls.Add(1); return refuse }
	sets := r.sets(t)
	other := make(chan error, 1)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	r.wg.Go(func() { _, err := sets[1].OpenAny(ctx); other <- err })
	if d, err := sets[0].OpenAny(ctx); d != nil || !errors.Is(err, refuse) || !errors.Is(err, quicpath.ErrPin) {
		t.Fatalf("identity failure: %v", err)
	}
	cancel()
	if err := <-other; err == nil {
		t.Fatal("responder completed a handshake rejected by the initiator")
	}
	for i := range sets[0].Routes() {
		if d, err := sets[0].Open(r.ctx, i); d != nil || !errors.Is(err, refuse) || !errors.Is(err, quicpath.ErrPin) {
			t.Fatalf("route %d after identity failure: %v", i, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("retried refused identity %d times", n)
	}
}

func TestCandidateRejectAndRelease(t *testing.T) {
	r := newRig(t, false, nil)
	open, peers := r.incoming()
	p := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	defer func() { _ = p.Close() }()
	up := wantEvent(t, r, p, quicpath.Up, 1)
	peer := receive(t, r.ctx, peers)
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	// An unconfirmed voluntary release immediately requests a replacement.
	if err := up.Direct.Close(); err != nil {
		t.Fatal(err)
	}
	wantEvent(t, r, p, quicpath.Down, 1)
	up = wantEvent(t, r, p, quicpath.Up, 2)
	peer = receive(t, r.ctx, peers)
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	exchange(t, r.ctx, up.Direct, peer.value)
	refused := errors.New("application proof refused")
	up.Direct.Reject(refused)
	down := wantEvent(t, r, p, quicpath.Down, 2)
	retry := wantEvent(t, r, p, quicpath.Retrying, 2)
	if !errors.Is(down.Err, refused) || !errors.Is(retry.Err, refused) || retry.Delay <= 0 || p.State().Failures != 1 || p.Current() != nil {
		t.Fatalf("rejected candidate: %v, %v, %+v", down.Err, retry.Err, p.State())
	}
}

// dropRoute is armed after UDP handoff. Only the primary's QUIC traffic
// disappears; every previously confirmed fallback route remains reachable.
type dropRoute struct {
	holepunch.Network
	blocked *atomic.Pointer[netip.AddrPort]
}

func (n dropRoute) ListenPacket(ctx context.Context, f string, a netip.AddrPort, p string) (net.PacketConn, error) {
	c, err := n.Network.ListenPacket(ctx, f, a, p)
	if err != nil {
		return nil, err
	}
	return dropSocket{c, n.blocked}, nil
}

type dropSocket struct {
	net.PacketConn
	blocked *atomic.Pointer[netip.AddrPort]
}

func (c dropSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p := c.blocked.Load(); p != nil && addr.(*net.UDPAddr).AddrPort() == *p {
		return len(b), nil
	}
	return c.PacketConn.WriteTo(b, addr)
}

func TestOpenAnyFallsBackWithinBudget(t *testing.T) {
	var blocked atomic.Pointer[netip.AddrPort]
	r := newRig(t, true, func(i int, cfg *quicpath.EndpointConfig) {
		if i == 0 {
			cfg.Env.Net = dropRoute{cfg.Env.Net, &blocked}
		}
	})
	sets := r.sets(t)
	routes := sets[0].Routes()
	if len(routes) != 2 {
		t.Fatalf("expected two confirmed routes, got %v", routes)
	}
	blocked.Store(&routes[0].Remote)
	peer := make(chan outcome[*quicpath.Direct], 1)
	r.wg.Go(func() { d, err := sets[1].OpenAny(r.ctx); peer <- outcome[*quicpath.Direct]{d, err} })
	d, err := sets[0].OpenAny(r.ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := receive(t, r.ctx, peer)
	if p.err != nil {
		t.Fatal(p.err)
	}
	if d.Route().Remote != routes[1].Remote {
		t.Fatalf("used failed primary: %v", d.Route())
	}
	exchange(t, r.ctx, d, p.value)
}

type mappingLease struct {
	opened, released atomic.Int32
	external         netip.Addr
	releaseErr       error
	beforeRelease    func()
}

func (m *mappingLease) Map(_ context.Context, pc net.PacketConn, _ protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	m.opened.Add(1)
	port := pc.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	return protocol.PortMappingInfo{Method: protocol.PortMapPCP, External: netip.AddrPortFrom(m.external, port), Lease: time.Minute}, func() error {
		m.released.Add(1)
		m.beforeRelease()
		return m.releaseErr
	}, nil
}

func TestMappingReleaseAfterTransport(t *testing.T) {
	m := &mappingLease{releaseErr: errors.New("mapping release failed")}
	g := &interruptGate{reading: make(chan struct{}), stopping: make(chan struct{}), resume: make(chan struct{})}
	r := newRig(t, false, func(i int, cfg *quicpath.EndpointConfig) {
		if i == 0 {
			cfg.Env.Net = gatedNetwork{cfg.Env.Net, g}
			cfg.Sockets.PortMapper = m
		}
	})
	m.external = r.nats[0].ExternalIPs()[0]
	m.beforeRelease = func() {
		select {
		case <-g.resume:
		default:
			t.Error("mapping released before transport shutdown")
		}
		if r.hosts[0].OpenSockets() == 0 {
			t.Error("mapping released after UDP socket")
		}
	}
	release := sync.OnceFunc(func() { close(g.resume) })
	defer release()
	d := r.mustConnect(t)
	exchange(t, r.ctx, d[0], d[1])
	if m.opened.Load() != 1 || m.released.Load() != 0 {
		t.Fatalf("application owns %d/%d mappings", m.opened.Load(), m.released.Load())
	}
	g.armed.Store(true)
	closed := make(chan error, 1)
	r.wg.Go(func() { closed <- d[0].Close() })
	select {
	case <-g.stopping:
	case <-r.ctx.Done():
		t.Fatal("QUIC shutdown did not interrupt socket")
	}
	if m.released.Load() != 0 {
		t.Fatal("mapping released with QUIC still active")
	}
	release()
	if err := receive(t, r.ctx, closed); !errors.Is(err, m.releaseErr) {
		t.Fatalf("Direct.Close lost release error: %v", err)
	}
	if e := d[0].Close(); !errors.Is(e, m.releaseErr) || m.released.Load() != 1 || r.hosts[0].OpenSockets() != 0 {
		t.Fatalf("Close after mapping failure: %v, releases %d", e, m.released.Load())
	}
}
