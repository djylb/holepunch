package holepunch

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/internal/deadline"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
	"github.com/djylb/timeshim"
)

const testPinnedPort = 41641

// shareHosts returns two public hosts of a fresh network.
func shareHosts(t *testing.T) (h, peer *nattest.Host) {
	t.Helper()
	n := nattest.NewNetwork()
	t.Cleanup(func() { _ = n.Close() })
	return n.PublicHost(netip.MustParseAddr("198.51.100.1")), n.PublicHost(netip.MustParseAddr("198.51.100.2"))
}

func joinT(t *testing.T, sp *SharedPorts, h *nattest.Host, accept packetDecoder) *sharedConn {
	t.Helper()
	c, err := sp.join(context.Background(), Env{Net: h}, "udp4", netip.AddrPortFrom(netip.Addr{}, testPinnedPort), accept, false)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readT(t *testing.T, c net.PacketConn) (string, netip.AddrPort) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, readBufferSize)
	n, a, err := c.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	ap, _ := netip.ParseAddrPort(a.String())
	return string(trimHP(buf[:n])), ap
}

func noRead(t *testing.T, c net.PacketConn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	if n, a, err := c.ReadFrom(make([]byte, readBufferSize)); err == nil {
		t.Fatalf("unexpected datagram of %d bytes from %v", n, a)
	}
}

// hp is a datagram in holepunch's sealed form (first byte and length)
// carrying tag; trimHP returns the tag back, other datagrams unchanged.
func hp(tag string) []byte {
	b := make([]byte, udpwire.MinPeerPacket)
	b[0] = udpwire.B0Min
	copy(b[1:], tag)
	b[len(b)-1] = '#'
	return b
}

func trimHP(b []byte) []byte {
	if len(b) == udpwire.MinPeerPacket && b[0] == udpwire.B0Min && b[len(b)-1] == '#' {
		return bytes.TrimRight(b[1:len(b)-1], "\x00")
	}
	return b
}

// tagged classifies the hp datagrams whose tag starts with p.
func tagged(p string) packetDecoder {
	return func(b []byte, _ *openedPacket) udpwire.DecodeError {
		if strings.HasPrefix(string(trimHP(b)), p) && len(b) == udpwire.MinPeerPacket {
			return udpwire.OK
		}
		return udpwire.ErrAuth
	}
}

// TestSharedPortsOneBind: members share one bind; the last close releases
// the port, and a later join binds it again.
func TestSharedPortsOneBind(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	a := joinT(t, &sp, h, nil)
	b := joinT(t, &sp, h, nil)
	if got := h.Stats().SocketsOpened; got != 1 {
		t.Fatalf("sockets opened = %d, want 1", got)
	}
	if a.LocalAddr().String() != b.LocalAddr().String() {
		t.Fatalf("local addrs differ: %v %v", a.LocalAddr(), b.LocalAddr())
	}
	_ = a.Close()
	if got := h.Stats().SocketsClosed; got != 0 {
		t.Fatal("socket closed with a member left")
	}
	_ = b.Close()
	if got := h.Stats().SocketsClosed; got != 1 {
		t.Fatalf("sockets closed = %d, want 1", got)
	}
	c := joinT(t, &sp, h, nil)
	_ = c.Close()
	if got := h.Stats().SocketsOpened; got != 2 {
		t.Fatalf("sockets opened = %d, want 2", got)
	}
}

// TestSharedPortsRoute checks the routing rules: a sole member gets all;
// among several, the classifier picks a holepunch datagram, the writers of
// a source get the rest, and nobody gets what no rule gives; a claim is
// exclusive and takes its source's datagrams but those a punching member
// classifies.
func TestSharedPortsRoute(t *testing.T) {
	h, ph := shareHosts(t)
	peer, err := ph.ListenPacket(context.Background(), "udp4", netip.AddrPort{}, "peer")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close() }()
	other, err := ph.ListenPacket(context.Background(), "udp4", netip.AddrPort{}, "other")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	var sp SharedPorts
	a := joinT(t, &sp, h, tagged("A"))
	defer func() { _ = a.Close() }()
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(h.Addrs()[0], testPinnedPort))
	send := func(c net.PacketConn, b []byte) {
		t.Helper()
		if _, err := c.WriteTo(b, to); err != nil {
			t.Fatal(err)
		}
	}
	want := func(c net.PacketConn, tag string) {
		t.Helper()
		if got, _ := readT(t, c); got != tag {
			t.Fatalf("read %q, want %q", got, tag)
		}
	}
	send(peer, []byte("x-sole"))
	want(a, "x-sole")
	b := joinT(t, &sp, h, tagged("B"))
	defer func() { _ = b.Close() }()
	send(peer, hp("B1"))
	send(peer, hp("A1"))
	want(b, "B1")
	want(a, "A1")
	// Nobody classifies them and nobody wrote to the source: dropped.
	send(peer, []byte("z-none"))
	send(peer, hp("Z"))
	noRead(t, a)
	noRead(t, b)
	// b wrote to peer: b gets peer's datagrams nobody classifies.
	pp, _ := netip.ParseAddrPort(peer.LocalAddr().String())
	peerAP := netip.AddrPortFrom(ph.Addrs()[0], pp.Port())
	if _, err := b.WriteToUDPAddrPort([]byte("hello"), peerAP); err != nil {
		t.Fatal(err)
	}
	want(peer, "hello")
	send(peer, []byte("z-writer"))
	want(b, "z-writer")
	noRead(t, a)
	// a claims peer; b cannot. Datagrams from the claimed peer go to a, except
	// those that b authenticates while punching.
	if !a.claim([]netip.AddrPort{peerAP}) {
		t.Fatal("claim refused")
	}
	if b.claim([]netip.AddrPort{peerAP}) {
		t.Fatal("second claim of the same remote accepted")
	}
	send(peer, hp("B2"))
	want(b, "B2")
	send(peer, []byte("q-claimed"))
	send(peer, hp("A2"))
	want(a, "q-claimed")
	want(a, "A2")
	noRead(t, b)
	// From another source, b is the only member punching.
	send(other, []byte("o-1"))
	want(b, "o-1")
	noRead(t, a)
}

// TestSharedConnDeadline: a past read deadline wakes a blocked read, and
// Close ends it with net.ErrClosed.
func TestSharedConnDeadline(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	a := joinT(t, &sp, h, nil)
	errc := make(chan error, 1)
	go func() {
		_, _, err := a.ReadFrom(make([]byte, 8))
		errc <- err
	}()
	time.AfterFunc(20*time.Millisecond, func() { _ = a.SetReadDeadline(aLongTimeAgo) })
	if err := <-errc; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read err = %v", err)
	}
	_ = a.SetReadDeadline(time.Time{})
	go func() {
		_, _, err := a.ReadFrom(make([]byte, 8))
		errc <- err
	}()
	time.AfterFunc(20*time.Millisecond, func() { _ = a.Close() })
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read err = %v", err)
	}
}

// TestSharedPortsConcurrentJoin: members joining and leaving at once never
// bind twice at the same time, never fail and leave the port free.
func TestSharedPortsConcurrentJoin(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for range 16 {
		wg.Go(func() {
			for range 8 {
				c, err := sp.join(context.Background(), Env{Net: h}, "udp4", netip.AddrPortFrom(netip.Addr{}, testPinnedPort), nil, false)
				if err != nil {
					errs <- err
					return
				}
				_ = c.SetHopLimit(3)
				_, _ = c.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:9"))
				_ = c.Close()
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	st := h.Stats()
	if st.SocketsOpened != st.SocketsClosed {
		t.Fatalf("opened %d closed %d", st.SocketsOpened, st.SocketsClosed)
	}
	if len(sp.ports) != 0 {
		t.Fatalf("registry keeps %d sockets", len(sp.ports))
	}
}

// TestPinnedPortPairs runs two sessions at once on one host, both pinned to
// one port through SharedPorts, against two peers: both succeed on the
// pinned port over one bound socket, and each Session reads only its peer.
// The other sockets of the host are not pinned.
func TestPinnedPortPairs(t *testing.T) {
	w := newWorld(t)
	shared := w.n.PublicHost() // dual stack: a shared socket per family

	var sp SharedPorts
	// A member that classifies nothing holds the socket throughout: both
	// sessions join it, and every datagram goes through the classifiers.
	hold := joinT(t, &sp, shared, nil)
	defer func() { _ = hold.Close() }()
	pin := func(i int, o *Options) {
		if i == 0 {
			o.Sockets.LocalPort, o.SharedPorts = testPinnedPort, &sp
		}
	}
	var runs [2]*pairRun
	var wg sync.WaitGroup
	for k := range runs {
		wg.Go(func() {
			ps := &pairScript{w: w, timeouts: testTimeouts()}
			runs[k] = runPairHosts(t, w, [2]*nattest.Host{shared, w.n.PublicHost()}, ps, pin)
		})
	}
	wg.Wait()
	defer func() {
		for _, pr := range runs {
			pr.closeAll()
		}
	}()
	for k, pr := range runs {
		for i, r := range pr.res {
			if r.err != nil {
				t.Fatalf("pair %d client %d: %v (script: %v)", k, i, r.err, pr.scriptE)
			}
		}
		if p := pr.res[0].sess.Result().Path.LocalAddr.Port(); p != testPinnedPort {
			t.Fatalf("pair %d: local port %d, want %d", k, p, testPinnedPort)
		}
	}
	// Two probe sockets on the host: the shared one of each family (on a
	// public host the prober opens no second socket).
	if n := shared.Stats().SocketsByPurpose[PurposeProbe]; n != 2 {
		t.Fatalf("probe sockets opened: %d, want 2", n)
	}
	// Each pinned Session hears its own peer and never the other pair's:
	// the datagrams queued before the handover (late server answers,
	// residual handshake packets) come first and are skipped.
	var peers [2]netip.AddrPort
	for k, pr := range runs {
		peers[k] = pr.res[0].sess.Result().Path.RemoteAddr
	}
	for k, pr := range runs {
		msg := []byte{'m', byte('0' + k)}
		to := pr.res[1].sess.Result().Path.RemoteAddr
		if _, err := pr.res[1].sess.PacketConn().WriteTo(msg, net.UDPAddrFromAddrPort(to)); err != nil {
			t.Fatal(err)
		}
	}
	for k, pr := range runs {
		pc := pr.res[0].sess.PacketConn()
		for {
			got, from := readT(t, pc)
			if from == peers[1-k] {
				t.Fatalf("pair %d read the other pair's peer", k)
			}
			if from == peers[k] && got == string([]byte{'m', byte('0' + k)}) {
				break
			}
		}
	}
}

// TestPinnedPortBusy: a pinned port another socket holds fails the session
// with local_port_bind_failed and ErrLocalPortUnavailable.
func TestPinnedPortBusy(t *testing.T) {
	w := newWorld(t)
	h := w.host(nil)
	hold, err := h.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(netip.Addr{}, testPinnedPort), "holder")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Close() }()
	for _, sp := range []*SharedPorts{nil, new(SharedPorts)} {
		ps := &pairScript{w: w, timeouts: testTimeouts()}
		pr := runPairHosts(t, w, [2]*nattest.Host{h, w.host(nil)}, ps, func(i int, o *Options) {
			if i == 0 {
				o.Sockets.LocalPort, o.SharedPorts = testPinnedPort, sp
			}
		})
		pr.closeAll()
		var he *Error
		err := pr.res[0].err
		if !errors.As(err, &he) || he.Reason != protocol.ReasonLocalPortBindFailed || !errors.Is(err, ErrLocalPortUnavailable) || !errors.Is(err, ErrLocalPortInUse) || errors.Is(err, ErrLocalPathInUse) || !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("shared=%v: err = %v", sp != nil, err)
		}
	}
}

// hookNet is a nattest host whose sockets close slowly or fail their reads
// on demand.
type hookNet struct {
	*nattest.Host
	closing  chan struct{} // closed by a socket's Close, which then waits for release
	release  chan struct{}
	readFail chan error // a read takes an error from here
	closes   atomic.Int32
}

func newHookNet(h *nattest.Host) *hookNet {
	return &hookNet{Host: h, closing: make(chan struct{}, 1), release: make(chan struct{}), readFail: make(chan error, 1)}
}

func (n *hookNet) ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, purpose string) (net.PacketConn, error) {
	c, err := n.Host.ListenPacket(ctx, network, laddr, purpose)
	if err != nil {
		return nil, err
	}
	return &hookConn{PacketConn: c, n: n}, nil
}

type hookConn struct {
	net.PacketConn
	n *hookNet
}

func (c *hookConn) ReadFrom(p []byte) (int, net.Addr, error) {
	type res struct {
		a   net.Addr
		err error
		n   int
	}
	ch := make(chan res, 1)
	go func() {
		n, a, err := c.PacketConn.ReadFrom(p)
		ch <- res{a, err, n}
	}()
	select {
	case r := <-ch:
		return r.n, r.a, r.err
	case err := <-c.n.readFail:
		_ = c.SetReadDeadline(aLongTimeAgo)
		<-ch
		_ = c.SetReadDeadline(time.Time{})
		return 0, nil, err
	}
}

func (c *hookConn) Close() error {
	c.n.closes.Add(1)
	select {
	case c.n.closing <- struct{}{}:
		<-c.n.release
	default:
	}
	return c.PacketConn.Close()
}

// TestSharedPortsJoinWhileClosing: a session joining while the last member
// closes the socket waits for the close and binds the port anew, instead
// of failing on the socket still bound.
func TestSharedPortsJoinWhileClosing(t *testing.T) {
	h, _ := shareHosts(t)
	n := newHookNet(h)
	var sp SharedPorts
	laddr := netip.AddrPortFrom(netip.Addr{}, testPinnedPort)
	a, err := sp.join(context.Background(), Env{Net: n}, "udp4", laddr, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = a.Close()
		close(done)
	}()
	<-n.closing // the socket is being closed, still bound
	joined := make(chan error, 1)
	go func() {
		b, err := sp.join(context.Background(), Env{Net: n}, "udp4", laddr, nil, false)
		if err == nil {
			_ = b.Close()
		}
		joined <- err
	}()
	select {
	case err := <-joined:
		t.Fatalf("join returned during the close: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(n.release)
	<-done
	if err := <-joined; err != nil {
		t.Fatal(err)
	}
	if st := h.Stats(); st.SocketsOpened != 2 || st.SocketsClosed != 2 {
		t.Fatalf("opened %d closed %d", st.SocketsOpened, st.SocketsClosed)
	}
}

// TestSharedPortsReadError: a read error ends the members' reads and
// closes the socket, so the next session binds the port anew.
func TestSharedPortsReadError(t *testing.T) {
	for _, boom := range []error{errors.New("boom"), net.ErrClosed} {
		t.Run(boom.Error(), func(t *testing.T) {
			h, _ := shareHosts(t)
			n := newHookNet(h)
			close(n.release)
			var sp SharedPorts
			laddr := netip.AddrPortFrom(netip.Addr{}, testPinnedPort)
			a, err := sp.join(context.Background(), Env{Net: n}, "udp4", laddr, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = a.Close() }()
			_ = a.SetReadDeadline(time.Now().Add(time.Second))
			n.readFail <- boom
			if _, _, err := a.ReadFrom(make([]byte, 8)); !errors.Is(err, boom) {
				t.Fatalf("read err = %v", err)
			}
			b, err := sp.join(context.Background(), Env{Net: n}, "udp4", laddr, nil, false)
			if err != nil {
				t.Fatalf("join after the read error: %v", err)
			}
			_ = b.Close()
			_ = a.Close()
			if got := n.closes.Load(); got != 2 {
				t.Fatalf("%d physical closes for two sockets", got)
			}
		})
	}
}

// TestSharedPortsCanceledJoin: a join with a canceled context leaves no
// socket behind.
func TestSharedPortsCanceledJoin(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c, err := sp.join(ctx, Env{Net: h}, "udp4", netip.AddrPortFrom(netip.Addr{}, testPinnedPort), nil, false)
	if err == nil {
		_ = c.Close()
	}
	if st := h.Stats(); st.SocketsOpened != st.SocketsClosed || len(sp.ports) != 0 {
		t.Fatalf("opened %d closed %d, registry %d", st.SocketsOpened, st.SocketsClosed, len(sp.ports))
	}
}

// TestSharedConnWriteDeadline: a write waiting for another member's write
// honours its deadline.
func TestSharedConnWriteDeadline(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	a := joinT(t, &sp, h, nil)
	defer func() { _ = a.Close() }()
	a.sh.turn <- struct{}{} // another member's write in progress
	_ = a.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := a.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:9")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write err = %v", err)
	}
	<-a.sh.turn
	_ = a.SetWriteDeadline(time.Time{})
	if _, err := a.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:9")); err != nil {
		t.Fatal(err)
	}
}

func TestSharedHandoffDatagram(t *testing.T) {
	var sp SharedPorts
	peer := listenLoopback(t, protocol.FamilyUDP4)
	ap := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	c, err := sp.join(t.Context(), Env{Net: SystemNetwork()}, "udp4", netip.AddrPortFrom(ap.Addr(), 0), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if !c.claim([]netip.AddrPort{ap}) {
		t.Fatal("claim failed")
	}
	want := bytes.Repeat([]byte("XYZ"), 1024)
	if _, err := peer.WriteTo(want, c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, _, err := c.ReadFrom(buf)
	if err != nil || !bytes.Equal(want, buf[:n]) {
		t.Fatalf("read %d bytes, want %d: %v", n, len(want), err)
	}
}

// pipeWriter lets synctest suspend the physical write until its deadline
// changes or the peer reads.
type pipeWriter struct {
	net.PacketConn
	pipe net.Conn
}

func (c pipeWriter) WriteTo(p []byte, _ net.Addr) (int, error) { return c.pipe.Write(p) }
func (c pipeWriter) SetWriteDeadline(d time.Time) error        { return c.pipe.SetWriteDeadline(d) }

func TestSharedWriteDeadlineChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, remote := net.Pipe()
		defer func() { _ = raw.Close() }()
		defer func() { _ = remote.Close() }()
		sh := &portShare{conn: pipeWriter{pipe: raw}, turn: make(chan struct{}, 1)}
		active, queued := addT(t, sh), addT(t, sh)
		dest := netip.AddrPortFrom(netip.IPv4Unspecified(), 1)
		write := func(c *sharedConn) <-chan error {
			done := make(chan error, 1)
			go func() { _, err := c.WriteToUDPAddrPort([]byte("x"), dest); done <- err }()
			synctest.Wait()
			return done
		}
		activeDone := write(active)
		queuedDone := write(queued)
		_ = queued.SetWriteDeadline(time.Now())
		if err := <-queuedDone; !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("queued: %v", err)
		}
		_ = queued.SetWriteDeadline(time.Time{})
		queuedDone = write(queued)
		for _, c := range []*sharedConn{active, queued} {
			_ = c.SetWriteDeadline(time.Now().Add(time.Second))
			_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
			_ = c.SetWriteDeadline(time.Time{})
		}
		time.Sleep(2 * time.Hour)
		for _, done := range []<-chan error{activeDone, queuedDone} {
			select {
			case err := <-done:
				t.Fatalf("deadline cleared: %v", err)
			default:
			}
		}
		_ = active.Close()
		if err := <-activeDone; !errors.Is(err, net.ErrClosed) {
			t.Fatalf("active: %v", err)
		}
		var buf [1]byte
		if _, err := remote.Read(buf[:]); err != nil {
			t.Fatal(err)
		}
		if err := <-queuedDone; err != nil {
			t.Fatalf("other writer: %v", err)
		}
	})
}

func TestSharedClassificationFairness(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(10, 0))
	sh := &portShare{sp: new(SharedPorts), clock: clk, classify: newBucket(1, 1)}
	a := sh.add(tagged("A"), false)
	b := sh.add(tagged("B"), false)
	if a == nil || b == nil {
		t.Fatal("could not add both shared port members")
	}
	src := netip.AddrPortFrom(netip.IPv4Unspecified(), 1)
	for range 2 {
		sh.route(hp("B"), src)
		clk.Advance(time.Second)
	}
	if len(b.q) != 1 {
		t.Fatal("member starved")
	}
	if _, _, err := b.ReadFromUDPAddrPort(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	st := sh.sp.Stats()
	if st.ClassifierAttempts != 2 || st.Authenticated != 1 || st.Datagrams != 2 || st.ClassificationLimited != 1 ||
		st.AttemptHistogram[1] != 2 || st.AuthenticatedReads != 1 || st.DeliveryTime != time.Second {
		t.Fatalf("stats %+v", st)
	}
}

// Two peers behind the same address retain separate ownership by port.
func TestSharedSameIPDistinctPorts(t *testing.T) {
	sh := &portShare{sp: new(SharedPorts), owners: make(map[netip.AddrPort]*sharedConn)}
	a, b := addT(t, sh), addT(t, sh)
	ip := netip.IPv6Loopback()
	p, q := netip.AddrPortFrom(ip, 1), netip.AddrPortFrom(ip, 2)
	if !a.claim([]netip.AddrPort{p}) || !b.claim([]netip.AddrPort{q}) || b.claim([]netip.AddrPort{q, p}) {
		t.Fatal("claims lost endpoint identity")
	}
	sh.route([]byte("a"), p)
	sh.route([]byte("b"), q)
	for i, c := range []*sharedConn{a, b} {
		select {
		case item := <-c.q:
			if string(item.buf) != string(byte('a'+i)) {
				t.Fatalf("member %d read %q", i, item.buf)
			}
		default:
			t.Fatalf("member %d dropped datagram", i)
		}
	}
}

// Exhausting the physical reader's trial budget must not turn one packet
// into an independent AEAD trial at every punching writer of that source.
func TestSharedClassifyExhaustedWriters(t *testing.T) {
	_, host := simHost(t)
	rt := newTestRuntime(t, fakeClock(t), host)
	from := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	sh := &portShare{sp: new(SharedPorts), clock: timeshim.Real, classify: newBucket(1, 1)}
	for range 4 {
		c := sh.add(sharedDecoder(rt.codec), false)
		c.noteWrote(from)
	}
	sh.route(hp("junk"), from)
	if got := sh.sp.Stats().ClassifierAttempts; got != 1 {
		t.Fatalf("trials %d", got)
	}
	for _, c := range sh.punching {
		if len(c.q) > 0 {
			t.Fatal("classification exhausted, sealed packet handed to a punching writer")
		}
	}
}

func TestSharedWritersUsePhysicalClassification(t *testing.T) {
	_, host := simHost(t)
	rt := newTestRuntime(t, fakeClock(t), host)
	sh := &portShare{sp: new(SharedPorts), clock: timeshim.Real, classify: newBucket(1, 10)}
	a, b := sh.add(sharedDecoder(rt.codec), false), sh.add(sharedDecoder(rt.codec), false)
	from := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	for _, c := range []*sharedConn{a, b} {
		c.noteWrote(from)
	}

	// When every classifier rejects the shape, each writer still receives
	// upper-layer evidence with the physical reader's error.
	sh.route(hp("foreign"), from)
	// A single authenticated reflection is rejected by the role check in
	// precisely one member, even with the member's own AEAD bucket empty.
	h := udpwire.Header{Type: udpwire.TPunch, Role: rt.codec.Role(), Seq: 1, Cand: 1}
	msg, err := rt.codec.Seal(nil, &h, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	sh.route(msg, from)
	cnt := &rt.fam(protocol.FamilyUDP6).cnt
	for _, c := range []*sharedConn{a, b} {
		c.deliver(receivedDatagram{err: net.ErrClosed})
		s := udpSock{fam: protocol.FamilyUDP6, conn: c, rate: newBucket(1, 0), readDone: make(chan struct{})}
		s.readLoop(rt, cnt)
	}
	if cnt.drops[dropAuth].Load() != 2 || cnt.drops[dropRole].Load() != 1 || cnt.drops[dropRate].Load() != 0 {
		t.Fatalf("member classification lost: %+v", cnt.snapshot().Drops)
	}
	if got := sh.sp.Stats().ClassifierAttempts; got != 3 {
		t.Fatalf("trials=%d, want 3", got)
	}

	// A standard STUN response from the same server goes to each interested
	// prober without costing a classifier token.
	stunReply := stun.AppendBindingResponse(nil, stun.NewTransactionID(), from)
	sh.route(stunReply, from)
	for _, c := range []*sharedConn{a, b} {
		select {
		case d := <-c.q:
			if !bytes.Equal(d.buf, stunReply) || d.opened != nil {
				t.Fatal("STUN response misclassified")
			}
		default:
			t.Fatal("missing STUN response")
		}
	}
}

func TestSharedQueuedSourceAfterClaim(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	c := joinT(t, &sp, h, nil)
	defer func() { _ = c.Close() }()
	peer := netip.AddrPortFrom(netip.IPv4Unspecified().Next(), 1)
	other := netip.AddrPortFrom(peer.Addr(), 2)
	c.sh.route([]byte("queued"), other)
	if !c.claim([]netip.AddrPort{peer}) {
		t.Fatal("claim failed")
	}
	c.deliver(receivedDatagram{buf: []byte("late snapshot"), from: other})
	c.sh.route([]byte("peer"), peer)
	if data, from := readT(t, c); data != "peer" || from != peer {
		t.Fatalf("received %q from %v", data, from)
	}
}

type deadlineHook struct {
	net.PacketConn
	set func(time.Time) error
}

func (c deadlineHook) SetWriteDeadline(at time.Time) error { return c.set(at) }
func TestSharedReentrantWriteDeadline(t *testing.T) {
	c := &sharedConn{closed: make(chan struct{}), wdWait: deadline.New(), sh: &portShare{}}
	next := time.Now().Add(time.Hour)
	var applied time.Time
	c.sh.conn = deadlineHook{set: func(at time.Time) error {
		if !c.wdMu.TryLock() {
			return errors.New("member locked during callback")
		}
		c.wdMu.Unlock()
		if !at.Equal(next) {
			if err := c.SetWriteDeadline(next); err != nil {
				return err
			}
		}
		applied = at
		return nil
	}}
	if err := c.beginWrite(); err != nil {
		t.Fatal(err)
	}
	c.endWrite()
	if !applied.Equal(next) {
		t.Fatalf("applied %v, want %v", applied, next)
	}
}

func TestSharedCloseDeadlinePanic(t *testing.T) {
	sh := &portShare{conn: deadlineHook{set: func(at time.Time) error {
		if !at.IsZero() {
			panic("deadline")
		}
		return nil
	}}}
	c, other := addT(t, sh), addT(t, sh)
	if err := c.beginWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err == nil {
		t.Fatal("close lost the deadline panic")
	}
	c.endWrite()
	if len(sh.members) != 1 || sh.members[0] != other {
		t.Fatal("closed member still registered")
	}
}

func TestSharedEnvelopeOptIn(t *testing.T) {
	_, host := simHost(t)
	rt := newTestRuntime(t, fakeClock(t), host)
	sh := &portShare{sp: new(SharedPorts), clock: timeshim.Real, classify: newBucket(2, 2)}
	strict := sh.add(tagged("A"), false)
	legacy := sh.add(tagged("B"), true)
	if strict == nil || legacy == nil {
		t.Fatal("could not register both shared sockets")
	}
	src := netip.AddrPortFrom(netip.IPv4Unspecified(), 1)
	sh.route(rt.codec.Wrap(nil, hp("A")), src)
	sh.route(rt.codec.Wrap(nil, hp("B")), src)
	stats := sh.sp.Stats()
	if len(strict.q) != 0 || len(legacy.q) != 1 || stats.ClassifierAttempts != 2 || stats.Authenticated != 1 {
		t.Fatalf("strict %d, compatible %d, stats %+v", len(strict.q), len(legacy.q), stats)
	}
}

type deniedBind struct{ Network }

func (deniedBind) ListenPacket(context.Context, string, netip.AddrPort, string) (net.PacketConn, error) {
	return nil, syscall.EACCES
}

func TestPinnedPortPermissionDenied(t *testing.T) {
	t.Parallel()
	so := newSolo(t, newWorld(t), func(o *Options) {
		o.Sockets.LocalPort = testPinnedPort
		o.Env.Net = deniedBind{o.Env.Net}
	})
	so.start(testTimeouts())
	err := so.wantError(so.result(5*time.Second), protocol.ReasonLocalPortBindFailed)
	if !errors.Is(err, syscall.EACCES) || errors.Is(err, ErrLocalPortUnavailable) {
		t.Fatalf("permission error was classified as a port conflict: %v", err)
	}
}

// An expired write deadline left by an earlier send does not refuse the
// hop limit: the next round's low-TTL packets would otherwise go out at
// normal TTL for the rest of the session.
func TestSharedHopLimitAfterWriteDeadline(t *testing.T) {
	h, _ := shareHosts(t)
	var sp SharedPorts
	a := joinT(t, &sp, h, nil)
	defer func() { _ = a.Close() }()
	_ = a.SetWriteDeadline(time.Now().Add(-time.Second))
	if err := a.SetHopLimit(3); err != nil {
		t.Fatalf("hop limit after an expired write deadline: %v", err)
	}
	if _, err := a.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.2:9")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write err = %v", err)
	}
}

type immediateReplyConn struct {
	net.PacketConn
	reply func(netip.AddrPort)
	err   error
	short bool
}

func (*immediateReplyConn) SetWriteDeadline(time.Time) error { return nil }

func (c *immediateReplyConn) WriteToUDPAddrPort(p []byte, dst netip.AddrPort) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if c.short {
		return len(p) - 1, nil
	}
	if c.reply != nil {
		c.reply(dst)
	}
	return len(p), nil
}

func addT(t testing.TB, sh *portShare) *sharedConn {
	t.Helper()
	c := sh.add(nil, false)
	if c == nil {
		t.Fatal("the shared port is closing")
	}
	return c
}

func TestSharedReplyDuringWrite(t *testing.T) {
	pc := new(immediateReplyConn)
	sh := &portShare{sp: new(SharedPorts), conn: pc, turn: make(chan struct{}, 1)}
	a, b := addT(t, sh), addT(t, sh)
	from := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	id := stun.NewTransactionID()
	req := stun.AppendBindingRequest(nil, id)
	pc.reply = func(dst netip.AddrPort) {
		sh.route(stun.AppendBindingResponse(nil, id, dst), dst)
	}
	if _, err := a.WriteToUDPAddrPort(req, from); err != nil {
		t.Fatal(err)
	}
	if len(a.q) != 1 || len(b.q) != 0 {
		t.Fatalf("reply queues = %d, %d, want 1, 0", len(a.q), len(b.q))
	}
	if d := <-a.q; d.err != nil || d.from != from || !bytes.Equal(d.buf, stun.AppendBindingResponse(nil, id, from)) {
		t.Fatalf("unexpected reply: %+v", d)
	}
}

func BenchmarkSharedClaimedWrite(b *testing.B) {
	sh := &portShare{sp: new(SharedPorts), conn: new(immediateReplyConn), turn: make(chan struct{}, 1), owners: make(map[netip.AddrPort]*sharedConn)}
	c := addT(b, sh)
	to := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	if !c.claim([]netip.AddrPort{to}) {
		b.Fatal("claim")
	}
	data := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.WriteToUDPAddrPort(data, to); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSharedFailedWriteRouting(t *testing.T) {
	for _, mode := range []string{"error", "short", "panic"} {
		for _, existing := range []bool{false, true} {
			pc := new(immediateReplyConn)
			sh := &portShare{sp: new(SharedPorts), conn: pc, turn: make(chan struct{}, 1)}
			writer, other := addT(t, sh), addT(t, sh)
			remote := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
			other.noteWrote(remote)
			if existing {
				writer.noteWrote(remote)
			}
			want := net.ErrClosed
			switch mode {
			case "error":
				pc.err = want
			case "short":
				pc.short = true
				want = io.ErrShortWrite
			case "panic":
				pc.reply = func(netip.AddrPort) { panic(want) }
			}
			var err error
			var panicked any
			func() {
				defer func() { panicked = recover() }()
				_, err = writer.WriteToUDPAddrPort([]byte("request"), remote)
			}()
			panicErr, _ := panicked.(error)
			if mode == "panic" && !errors.Is(panicErr, want) || mode != "panic" && (panicked != nil || !errors.Is(err, want)) {
				t.Errorf("%s: err=%v panic=%v", mode, err, panicked)
			}
			_, remembered := writer.wrote[remote]
			writers := sh.writers[remote]
			if remembered != existing || slices.Contains(writers, writer) != existing || !slices.Contains(writers, other) || len(writers) != 1+len(writer.wrote) {
				t.Fatalf("%s: previous registration=%v, remembered=%v, writers=%d", mode, existing, remembered, len(writers))
			}
		}
	}
}

type fallbackWriter struct{ net.PacketConn }

func (fallbackWriter) SetWriteDeadline(time.Time) error          { return nil }
func (fallbackWriter) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

func BenchmarkSharedWriteRouting(b *testing.B) {
	sh := &portShare{sp: new(SharedPorts), conn: fallbackWriter{}, turn: make(chan struct{}, 1)}
	c := addT(b, sh)
	to := netip.AddrPortFrom(netip.IPv6Loopback(), 1)
	payload := []byte("request")
	c.noteWrote(to)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.WriteToUDPAddrPort(payload, to); err != nil {
			b.Fatal(err)
		}
	}
}

func TestPinnedMapping(t *testing.T) {
	w := newWorld(t)
	ps := &pairScript{w: w, timeouts: testTimeouts()}
	var sp SharedPorts
	var maps [2]*fakeMapper
	pr := runPair(t, w, [2]*nattest.NATConfig{prc(), prc()}, ps, func(i int, o *Options) {
		maps[i] = &fakeMapper{ext: netipAP("198.51.100.200", 30000)}
		o.Sockets.PortMapper = maps[i]
		o.Sockets.LocalPort = testPinnedPort
		o.SharedPorts = &sp
	})
	defer pr.closeAll()
	wantSuccess(t, pr)
	for i, m := range maps {
		if m.mapped.Load() != 1 || m.released.Load() != 0 || pr.res[i].sess.Result().Path.PortMapping == nil {
			t.Fatalf("client %d: mapped %d, released %d", i, m.mapped.Load(), m.released.Load())
		}
	}
	pr.closeAll()
	for _, m := range maps {
		if m.released.Load() != 1 {
			t.Fatal("missing release")
		}
	}
}

func TestSharedMappingLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := shareHosts(t)
		var sp SharedPorts
		mapper := &fakeMapper{ext: netipAP("198.51.100.200", 30000), delay: time.Second}
		start := func() (*runtime, *sharedConn, *portMapping) {
			rt := newTestRuntime(t, nil, h)
			rt.mapper = mapper
			c := joinT(t, &sp, h, nil)
			t.Cleanup(func() { _ = c.Close() })
			pm := rt.startPortMap(&udpSock{fam: protocol.FamilyUDP4, conn: c}, protocol.PortMappingPolicy{})
			return rt, c, pm
		}
		a, one, _ := start()
		b, two, second := start()
		_, three, third := start()
		synctest.Wait()
		_ = a.g.Close(-1)
		_ = one.Close()
		<-time.After(time.Second)
		synctest.Wait()
		for _, m := range []*portMapping{second, third} {
			if r := m.takeReport(); r == nil || r.External != mapper.ext || m.takeReport() != nil {
				t.Fatal("mapping must be reported once per member")
			}
		}
		_ = b.g.Close(-1)
		_ = two.Close()
		_ = two.Close()
		if mapper.mapped.Load() != 1 || mapper.released.Load() != 0 {
			t.Fatalf("mapped %d, released %d", mapper.mapped.Load(), mapper.released.Load())
		}
		_ = three.Close()
		_, four, _ := start()
		<-time.After(time.Second)
		synctest.Wait()
		_ = four.Close()
		if mapper.mapped.Load() != 2 || mapper.released.Load() != 2 {
			t.Fatal("rebind must start a new lease")
		}
	})
}

type changingMapper struct {
	fakeMapper
	live bool
	fail bool
}

func (m *changingMapper) Map(ctx context.Context, conn net.PacketConn, policy protocol.PortMappingPolicy) (protocol.PortMappingInfo, func() error, error) {
	info, release, err := m.fakeMapper.Map(ctx, conn, policy)
	if m.fail {
		return info, release, net.ErrClosed
	}
	m.live = true
	return info, release, err
}

func (m *changingMapper) CurrentMapping(info protocol.PortMappingInfo) (protocol.PortMappingInfo, bool) {
	info.External = m.ext
	return info, m.live
}

func TestSharedMappingChanges(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := shareHosts(t)
		var sp SharedPorts
		m := &changingMapper{fail: true}
		m.ext = netipAP("198.51.100.200", 30000)
		first := joinT(t, &sp, h, nil)
		defer func() { _ = first.Close() }()
		rt := newTestRuntime(t, nil, h)
		rt.mapper = m
		check := func(p protocol.PortMappingPolicy, want netip.AddrPort) {
			t.Helper()
			c := joinT(t, &sp, h, nil)
			defer func() { _ = c.Close() }()
			pm := rt.startPortMap(&udpSock{fam: protocol.FamilyUDP4, conn: c}, p)
			synctest.Wait()
			r := pm.takeReport()
			if (r != nil) != want.IsValid() || r != nil && r.External != want {
				t.Fatalf("report %+v, want %v", r, want)
			}
		}
		var policy protocol.PortMappingPolicy
		check(policy, netip.AddrPort{})
		m.fail = false
		check(policy, m.ext)
		m.ext = netipAP("198.51.100.201", 31000)
		check(policy, m.ext)
		check(protocol.PortMappingPolicy{EnablePCP: new(false)}, netip.AddrPort{})
		m.ext = netip.AddrPort{}
		check(policy, m.ext)
		if m.mapped.Load() != 2 || m.released.Load() != 1 {
			t.Fatal("failed or temporarily lost lease miscounted")
		}
		m.live = false
		m.ext = netipAP("198.51.100.202", 32000)
		check(policy, m.ext)
		_ = first.Close()
		if m.mapped.Load() != 3 || m.released.Load() != 3 {
			t.Fatal("revoked lease reused or replacement leaked")
		}
	})
}
