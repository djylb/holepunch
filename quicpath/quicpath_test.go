package quicpath_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/quicpath"
)

// TestPipe: pinned peers connect on the primary path and carry a stream;
// Close is idempotent, closes the session's sockets, and the peer sees its
// pipe closed by the peer.
func TestPipe(t *testing.T) {
	p := newPinned(t)
	dial, acc := p.connect(t, p.ids, nil)
	if dial.err != nil || acc.err != nil {
		t.Fatalf("dial %v, accept %v", dial.err, acc.err)
	}
	if dial.conn.Path().RemoteAddr != p.sess[0].Result().Path.RemoteAddr || acc.conn.Path().RemoteAddr != p.sess[1].Result().Path.RemoteAddr {
		t.Fatalf("paths %v / %v", dial.conn.Path(), acc.conn.Path())
	}
	if dial.conn.Err() != nil || acc.conn.Err() != nil {
		t.Fatalf("new pipe dead: %v / %v", dial.conn.Err(), acc.conn.Err())
	}
	served := make(chan error, 1)
	go func() { served <- echo(acc.conn) }()
	roundTrip(t, dial.conn, "over the punched path")
	if err := <-served; err != nil {
		t.Fatal(err)
	}

	if !p.sess[0].ConfirmTransport(dial.conn.Path()) || p.sess[0].Result().Transport.PathIndex != 0 {
		t.Fatal("authenticated application round trip was not recorded")
	}
	first := dial.conn.Close()
	if again := dial.conn.Close(); !errors.Is(again, first) {
		t.Fatalf("second Close %v, first %v", again, first)
	}
	if err := dial.conn.Err(); !errors.Is(err, quicpath.ErrClosed) {
		t.Fatalf("closed pipe: %v", err)
	}
	if n := p.hosts[0].OpenSockets(); n != 0 {
		t.Fatalf("%d initiator sockets open after Close", n)
	}
	if err := waitDone(t, acc.conn, 5*time.Second); !errors.Is(err, quicpath.ErrPeerClosed) {
		t.Fatalf("peer's pipe: %v", err)
	}
	_ = acc.conn.Close()
	if n := p.hosts[1].OpenSockets(); n != 0 {
		t.Fatalf("%d responder sockets open after Close", n)
	}
}

// TestPinMismatch: each side refuses a peer whose certificate is not the
// one it announced; neither side gets a pipe, and the sessions stay the
// callers'.
func TestPinMismatch(t *testing.T) {
	for name, impostor := range map[string]int{"initiator": 0, "responder": 1} {
		t.Run(name, func(t *testing.T) {
			p := newPinned(t)
			ids := p.ids
			ids[impostor] = identity(t)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			done := make(chan connected, 1)
			go func() {
				c, err := quicpath.Accept(ctx, p.sess[1], p.tlsConfig(t, 1, ids[1]), nil)
				done <- connected{c, err}
			}()
			start := time.Now()
			c, err := quicpath.Dial(ctx, p.sess[0], p.tlsConfig(t, 0, ids[0]), nil)
			failed := p.sess[:]
			if err == nil {
				failed = p.sess[1:] // the impostor's Conn owned its session
				// A TLS 1.3 client finishes its side of the handshake before
				// the server checks its certificate: the impostor initiator
				// may get a connection, which the responder then closes.
				if impostor != 0 {
					t.Fatal("dialed an impostor responder")
				}
				if err := waitDone(t, c, 2*time.Second); err == nil {
					t.Fatal("impostor's pipe alive")
				}
				_ = c.Close()
			} else if impostor == 1 && time.Since(start) > time.Second {
				t.Fatalf("dial to an impostor took %v: %v", time.Since(start), err)
			}
			a := <-done
			if a.err == nil {
				_ = a.conn.Close()
				t.Fatal("responder accepted")
			}
			for _, failure := range []error{err, a.err} {
				if pending, ok := errors.AsType[*quicpath.CleanupPendingError](failure); ok {
					if err := pending.Wait(); err != nil {
						t.Fatal(err)
					}
				}
			}
			// The failures left the sessions open.
			for i, s := range failed {
				if _, err := s.PacketConn().WriteTo([]byte("x"), net.UDPAddrFromAddrPort(s.Result().Path.RemoteAddr)); err != nil {
					t.Fatalf("side %d socket after failure: %v", i, err)
				}
			}
		})
	}
}

// TestIdleTimeout: a peer that vanishes without closing — its socket
// closed under QUIC — leaves the pipe to die of the idle timeout, which the
// caller's quic.Config shortens; the peer's own pipe died of its closed
// socket.
func TestIdleTimeout(t *testing.T) {
	p := newPinned(t)
	conf := &quic.Config{MaxIdleTimeout: 400 * time.Millisecond, KeepAlivePeriod: 100 * time.Millisecond}
	dial, acc := p.connect(t, p.ids, conf)
	if dial.err != nil || acc.err != nil {
		t.Fatalf("dial %v, accept %v", dial.err, acc.err)
	}
	// Keep-alives hold the idle pipe open meanwhile.
	time.Sleep(time.Second)
	if dial.conn.Err() != nil || acc.conn.Err() != nil {
		t.Fatalf("idle pipe died: %v / %v", dial.conn.Err(), acc.conn.Err())
	}
	_ = p.sess[1].Close()
	if err := waitDone(t, dial.conn, 3*time.Second); !errors.Is(err, quicpath.ErrIdleTimeout) {
		t.Fatalf("pipe to a vanished peer: %v", err)
	}
	if err := waitDone(t, acc.conn, time.Second); !errors.Is(err, quicpath.ErrClosed) {
		t.Fatalf("pipe on a closed socket: %v", err)
	}
}

// TestRoles: the initiator dials and the responder accepts; neither does
// the other's part, and a TLS configuration without an application
// protocol is refused. The sessions stay open.
func TestRoles(t *testing.T) {
	p := newPinned(t)
	ctx := context.Background()
	if _, err := quicpath.Accept(ctx, p.sess[0], p.tlsConfig(t, 0, p.ids[0]), nil); !errors.Is(err, quicpath.ErrRole) {
		t.Fatalf("initiator Accept: %v", err)
	}
	if _, err := quicpath.Dial(ctx, p.sess[1], p.tlsConfig(t, 1, p.ids[1]), nil); !errors.Is(err, quicpath.ErrRole) {
		t.Fatalf("responder Dial: %v", err)
	}
	conf := p.tlsConfig(t, 0, p.ids[0])
	conf.NextProtos = nil
	if _, err := quicpath.Dial(ctx, p.sess[0], conf, nil); err == nil {
		t.Fatal("Dial without NextProtos")
	}
	e, err := quicpath.NewEndpoint(p.sess[0], p.tlsConfig(t, 0, p.ids[0]), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Dial(ctx, len(e.Paths())); err == nil {
		t.Fatal("Dial on a path out of range")
	}
	// A closed Endpoint dials nothing.
	_ = e.Close()
	if _, err := e.Dial(ctx, 0); !errors.Is(err, quicpath.ErrClosed) {
		t.Fatalf("Dial after Close: %v", err)
	}
	if n := p.hosts[0].OpenSockets(); n != 0 {
		t.Fatalf("%d sockets open after Endpoint.Close", n)
	}
}

// TestDialStopsWhenSocketClosed: closing the session under a dial ends it
// at once, without further attempts.
func TestDialStopsWhenSocketClosed(t *testing.T) {
	p := newPinned(t) // the responder never accepts
	timer := time.AfterFunc(200*time.Millisecond, func() { _ = p.sess[0].Close() })
	defer timer.Stop()
	start := time.Now()
	_, err := quicpath.Dial(context.Background(), p.sess[0], p.tlsConfig(t, 0, p.ids[0]), nil)
	if !errors.Is(err, quicpath.ErrClosed) || time.Since(start) > 2*time.Second {
		t.Fatalf("Dial: %v after %v", err, time.Since(start))
	}
}

// TestAcceptBounded: an initiator that never dials leaves the responder
// waiting the session's TransportTimeout at most.
func TestAcceptBounded(t *testing.T) {
	p := newPinned(t)
	limit := p.sess[1].Result().TransportTimeout
	start := time.Now()
	_, err := quicpath.Accept(context.Background(), p.sess[1], p.tlsConfig(t, 1, p.ids[1]), nil)
	if d := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || d < limit-100*time.Millisecond || d > limit+time.Second {
		t.Fatalf("Accept: %v after %v (TransportTimeout %v)", err, d, limit)
	}
}

// TestMultiPath: an Endpoint runs one pipe per confirmed path — a LAN and
// a public path through one hairpinning NAT, which may share a socket —
// whatever order the two sides take them in; a pipe that died is replaced
// on its path; and Close ends every pipe.
func TestMultiPath(t *testing.T) {
	w := newWorld(t)
	cfg := nattest.PortRestricted()
	cfg.Hairpin = true
	nat := w.n.NAT(cfg)
	ids := [2]*quicpath.Identity{identity(t), identity(t)}
	hosts := [2]*nattest.Host{nat.Host(), nat.Host()}
	sess := w.punch(t, [2]side{{hosts[0], ids[0].TransportData()}, {hosts[1], ids[1].TransportData()}}, 2)
	var eps [2]*quicpath.Endpoint
	for i, s := range sess {
		conf, err := ids[i].TLSConfig(s.Result())
		if err != nil {
			t.Fatal(err)
		}
		if eps[i], err = quicpath.NewEndpoint(s, conf, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eps[i].Close() })
	}
	paths := eps[0].Paths()
	if len(paths) != 2 {
		t.Fatalf("%d paths, want 2: %+v", len(paths), paths)
	}
	t.Logf("paths %s/%s, %d socket(s)", paths[0].Kind, paths[1].Kind, len(sess[0].PacketConns()))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The responder accepts the paths in the reverse order of the dials:
	// a pipe arriving for the other path waits for its Accept.
	accepted := make(chan [2]connected, 1)
	go func() {
		var out [2]connected
		for _, i := range []int{1, 0} {
			c, err := eps[1].Accept(ctx, i)
			out[i] = connected{c, err}
		}
		accepted <- out
	}()
	var dials [2]*quicpath.Conn
	for i := range 2 {
		c, err := eps[0].Dial(ctx, i)
		if err != nil {
			t.Fatalf("dial path %d: %v", i, err)
		}
		dials[i] = c
	}
	accs := <-accepted
	for i := range 2 {
		if accs[i].err != nil {
			t.Fatalf("accept path %d: %v", i, accs[i].err)
		}
		if got := accs[i].conn.Path(); got.Kind != paths[i].Kind {
			t.Fatalf("path %d: accepted on %s, dialed on %s", i, got.Kind, paths[i].Kind)
		}
	}
	for i := range 2 {
		served := make(chan error, 1)
		go func() { served <- echo(accs[i].conn) }()
		roundTrip(t, dials[i], "path "+string(paths[i].Kind))
		if err := <-served; err != nil {
			t.Fatal(err)
		}
	}

	// The extra path's pipe dies and is replaced; the primary one stays.
	_ = dials[1].Close()
	if err := waitDone(t, accs[1].conn, 5*time.Second); !errors.Is(err, quicpath.ErrPeerClosed) {
		t.Fatalf("closed pipe: %v", err)
	}
	_ = accs[1].conn.Close()
	again := make(chan connected, 1)
	go func() {
		c, err := eps[1].Accept(ctx, 1)
		again <- connected{c, err}
	}()
	redial, err := eps[0].Dial(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	re := <-again
	if re.err != nil {
		t.Fatal(re.err)
	}
	served := make(chan error, 1)
	go func() { served <- echo(re.conn) }()
	roundTrip(t, redial, "again")
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if dials[0].Err() != nil {
		t.Fatalf("primary pipe died: %v", dials[0].Err())
	}

	// Lose the primary and use a confirmed alternative before a new punch.
	_ = dials[0].Close()
	go func() {
		c, err := eps[1].AcceptAny(ctx)
		again <- connected{c, err}
	}()
	backup, err := eps[0].DialBackup(ctx, dials[0])
	if err != nil {
		t.Fatal(err)
	}
	peer := <-again
	if peer.err != nil || backup.Path().Kind != paths[1].Kind {
		t.Fatalf("backup %v, accept %v", backup.Path(), peer.err)
	}
	go func() { served <- echo(peer.conn) }()
	roundTrip(t, backup, "backup")
	if err := <-served; err != nil {
		t.Fatal(err)
	}

	// Close ends every pipe on both ends.
	if err := eps[0].Close(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*quicpath.Conn{dials[0], redial, backup} {
		if err := c.Err(); !errors.Is(err, quicpath.ErrClosed) {
			t.Fatalf("pipe after Endpoint.Close: %v", err)
		}
	}
	for _, c := range []*quicpath.Conn{accs[0].conn, re.conn, peer.conn} {
		if err := waitDone(t, c, 5*time.Second); !errors.Is(err, quicpath.ErrPeerClosed) {
			t.Fatalf("peer's pipe after Endpoint.Close: %v", err)
		}
	}
	if _, err := eps[0].DialBackup(ctx, peer.conn); err == nil {
		t.Fatal("accepted a previous connection from the other endpoint")
	}
	if err := eps[1].Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := eps[1].AcceptAny(ctx); !errors.Is(err, quicpath.ErrClosed) {
		t.Fatalf("accept on a closed endpoint: %v", err)
	}
	if n := hosts[0].OpenSockets(); n != 0 {
		t.Fatalf("%d sockets open after Endpoint.Close", n)
	}
}

func TestPanicRefusesOneHandshake(t *testing.T) {
	p := newPinned(t)
	var calls atomic.Int32
	conf := &quic.Config{GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) {
		if calls.Add(1) == 1 {
			panic("temporary failure")
		}
		return &quic.Config{}, nil
	}}
	dial, acc := p.connect(t, p.ids, conf)
	if dial.err != nil || acc.err != nil || calls.Load() < 2 {
		t.Fatalf("dial %v accept %v config calls %d", dial.err, acc.err, calls.Load())
	}
}

func TestConnectUsesConfirmedBackup(t *testing.T) {
	w := newWorld(t)
	cfg := nattest.PortRestricted()
	cfg.Hairpin = true
	nat := w.n.NAT(cfg)
	p := &pinned{w: w, hosts: [2]*nattest.Host{nat.Host(), nat.Host()}, ids: [2]*quicpath.Identity{identity(t), identity(t)}}
	p.sess = w.punch(t, [2]side{{p.hosts[0], p.ids[0].TransportData()}, {p.hosts[1], p.ids[1].TransportData()}}, 2)
	primary := p.sess[1].Result().Path.RemoteAddr
	conf := &quic.Config{GetConfigForClient: func(info *quic.ClientInfo) (*quic.Config, error) {
		if info.RemoteAddr.(*net.UDPAddr).AddrPort() == primary {
			return nil, errors.New("primary unavailable")
		}
		return &quic.Config{}, nil
	}}
	dial, acc := p.connect(t, p.ids, conf)
	if dial.err != nil || acc.err != nil {
		t.Fatalf("dial %v accept %v", dial.err, acc.err)
	}
	if acc.conn.Path().RemoteAddr == primary {
		t.Fatal("used refused primary")
	}
}

type delayedCleanupNetwork struct {
	holepunch.Network
	gate *cleanupGate
}

type cleanupGate struct {
	panicOnInterrupt bool
	clearErr         error
	ready            chan struct{}
	readOnce         sync.Once
	armed            atomic.Bool
	entered          chan struct{}
	resume           chan struct{}
}

func (n delayedCleanupNetwork) ListenPacket(ctx context.Context, network string, addr netip.AddrPort, purpose string) (net.PacketConn, error) {
	c, err := n.Network.ListenPacket(ctx, network, addr, purpose)
	if err != nil {
		return nil, err
	}
	return delayedCleanupConn{PacketConn: c, gate: n.gate}, nil
}

type delayedCleanupConn struct {
	net.PacketConn
	gate *cleanupGate
}

func (c delayedCleanupConn) ReadFrom(b []byte) (int, net.Addr, error) {
	if c.gate.armed.Load() {
		c.gate.readOnce.Do(func() { close(c.gate.ready) })
	}
	return c.PacketConn.ReadFrom(b)
}

func (c delayedCleanupConn) SetReadDeadline(at time.Time) error {
	if !at.IsZero() && !at.After(time.Now()) && c.gate.armed.CompareAndSwap(true, false) {
		close(c.gate.entered)
		<-c.gate.resume
		if c.gate.panicOnInterrupt {
			panic("injected cleanup failure")
		}
	}
	if at.IsZero() && c.gate.clearErr != nil {
		select {
		case <-c.gate.entered:
			return c.gate.clearErr
		default:
		}
	}
	return c.PacketConn.SetReadDeadline(at)
}

func TestConvenienceCancelDuringCleanup(t *testing.T) {
	clearErr := errors.New("cannot clear read deadline")
	for _, tc := range []struct {
		name             string
		side             int
		panicOnInterrupt bool
		clearErr         error
	}{
		{name: "dial"},
		{name: "accept", side: 1},
		{name: "interrupt panic", side: 1, panicOnInterrupt: true},
		{name: "clear error", side: 1, clearErr: clearErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			gate := &cleanupGate{ready: make(chan struct{}), entered: make(chan struct{}), resume: make(chan struct{}), panicOnInterrupt: tc.panicOnInterrupt, clearErr: tc.clearErr}
			release := sync.OnceFunc(func() { close(gate.resume) })
			defer release()
			w.wrapNetwork = func(n holepunch.Network) holepunch.Network { return delayedCleanupNetwork{n, gate} }
			id := identity(t)
			sides := [2]side{{w.n.PublicHost(netip.IPv4Unspecified()), id.TransportData()}, {w.n.PublicHost(netip.IPv4Unspecified()), id.TransportData()}}
			sessions := w.punch(t, sides, 1)
			s := sessions[tc.side]
			open := quicpath.Dial
			if tc.side == 1 {
				open = quicpath.Accept
			}
			tlsConf, err := id.TLSConfig(s.Result())
			if err != nil {
				t.Fatal(err)
			}
			gate.armed.Store(true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			returned := make(chan error, 1)
			go func() { _, err := open(ctx, s, tlsConf, nil); returned <- err }()
			select {
			case <-gate.ready:
				cancel()
			case <-time.After(2 * time.Second):
				t.Fatal("QUIC did not start reading")
			}
			select {
			case <-gate.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("cleanup did not reach the barrier")
			}
			select {
			case err := <-returned:
				pending, ok := errors.AsType[*quicpath.CleanupPendingError](err)
				if !ok || !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected cleanup error %v", err)
				}
				select {
				case <-pending.Done():
					t.Fatal("returned socket ownership while cleanup blocked")
				default:
				}
				release()
				select {
				case <-pending.Done():
				case <-time.After(time.Second):
					t.Fatal("socket ownership was not returned")
				}
				err = pending.Wait()
				if tc.panicOnInterrupt || tc.clearErr != nil {
					if !errors.Is(err, quicpath.ErrCleanupFailed) || tc.clearErr != nil && !errors.Is(err, tc.clearErr) {
						t.Fatalf("cleanup result %v", err)
					}
					if n := sides[tc.side].host.OpenSockets(); n != 0 {
						t.Fatalf("discarded session still has %d open sockets", n)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := s.PacketConn().SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				peer := sessions[1-tc.side]
				msg := []byte("reused socket")
				if _, err := peer.PacketConn().WriteTo(msg, net.UDPAddrFromAddrPort(peer.Result().Path.RemoteAddr)); err != nil {
					t.Fatal(err)
				}
				buf := make([]byte, len(msg))
				n, _, err := s.FilterResidual(s.PacketConn()).ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], msg) {
					t.Fatalf("read after cleanup %q, %v", buf[:n], err)
				}
			case <-time.After(time.Second):
				t.Fatal("blocked socket cleanup held the caller past its deadline")
			}
		})
	}
}
