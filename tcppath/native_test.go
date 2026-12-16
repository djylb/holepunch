//go:build linux || darwin || windows

package tcppath_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"syscall"
	"testing"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/tcppath"
)

// Each test peer has a dedicated observation listener and a private channel
// back from the host. The random per-attempt tokens stand in for app credentials.
type peer struct {
	observer    *net.TCPListener
	observation net.Conn
	intro       chan coord.TCPIntroduction
	local       netip.AddrPort
	send, want  [16]byte
	conn        net.Conn
	err         error
	releases    int
}

func (p *peer) exchange(ctx context.Context, local netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
	p.local = local
	c, err := dial(ctx, address(p.observer.Addr()))
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	p.observation = c
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return netip.AddrPort{}, p.release, err
	}
	select {
	case intro := <-p.intro:
		return intro.Remote, p.release, nil
	case <-ctx.Done():
		return netip.AddrPort{}, p.release, ctx.Err()
	}
}

func (p *peer) release() error {
	p.releases++
	return p.observation.Close()
}

type authenticated struct{ net.Conn }

func (p *peer) authenticate(_ context.Context, c net.Conn) (net.Conn, error) {
	if address(c.LocalAddr()) != p.local || address(p.observation.LocalAddr()) != p.local {
		return nil, errors.New("source changed during attempt")
	}
	if _, err := c.Write(p.send[:]); err != nil {
		return nil, err
	}
	var token [16]byte
	if _, err := io.ReadFull(c, token[:]); err != nil {
		return nil, err
	}
	if token != p.want {
		return nil, errors.New("unexpected attempt token")
	}
	// Prove the observation is still live after the direct handshake.
	if _, err := p.observation.Write(token[:1]); err != nil {
		return nil, err
	}
	return &authenticated{c}, nil
}

func freePort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln := listen(t)
	ap := address(ln.Addr())
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return ap
}

func TestNativePair(t *testing.T) {
	testPair(t, [2]tcppath.Mode{tcppath.Passive, tcppath.Active})
}

func refused(err error) bool {
	if runtime.GOOS == "windows" {
		return errors.Is(err, syscall.Errno(10061)) // WSAECONNREFUSED
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

func TestSimultaneous(t *testing.T) {
	testPair(t, [2]tcppath.Mode{tcppath.Simultaneous, tcppath.Simultaneous})
}

func testPair(t *testing.T, modes [2]tcppath.Mode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	var calls int
	host, err := coord.NewHost(ctx, coord.HostConfig{
		NoObserver: true,
		Policy: holepunch.PolicyFuncs{Pair: func(_ context.Context, a, b holepunch.PeerID) error {
			calls++
			if !bytes.Equal(a, []byte{1}) || !bytes.Equal(b, []byte{2}) {
				return holepunch.ErrDenied
			}
			return nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	var peers [2]peer
	for i := range peers {
		peers[i].observer = listen(t)
		peers[i].intro = make(chan coord.TCPIntroduction, 1)
		_, _ = rand.Read(peers[i].send[:])
	}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
		for _, p := range peers {
			if p.conn != nil {
				_ = p.conn.Close()
			}
		}
	}()
	var observed [2]net.Conn
	// Start Passive first so its kernel-selected port is already in use
	// when we choose the explicit Active source.
	for i, mode := range modes {
		p := &peers[i]
		p.want = peers[1-i].send
		local := loopback()
		if mode != tcppath.Passive {
			local = freePort(t)
		}
		wg.Go(func() {
			p.conn, p.err = tcppath.Connect(ctx, tcppath.Options{
				Local: local, Mode: mode, Exchange: p.exchange, Authenticate: p.authenticate,
			})
		})
		observed[i] = accept(t, p.observer)
	}

	a, b, err := host.IntroduceTCP(ctx,
		coord.TCPPeer{ID: holepunch.PeerID{1}, Conn: observed[0]},
		coord.TCPPeer{ID: holepunch.PeerID{2}, Conn: observed[1]})
	if err != nil {
		t.Fatal(err)
	}
	peers[0].intro <- a
	peers[1].intro <- b
	wg.Wait()
	if calls != 1 || len(host.Diagnose().Bound) != 0 {
		t.Fatal("expected one authorization and no UDP sockets")
	}
	// With no listeners a SYN that arrives before the other dial can
	// elicit a reset. Report that outcome separately from a working pair.
	if modes[0] == tcppath.Simultaneous && refused(peers[0].err) &&
		refused(peers[1].err) {
		for i, p := range peers {
			if p.conn != nil || p.releases != 1 {
				t.Fatalf("peer %d: got %T, releases %d", i, p.conn, p.releases)
			}
			checkEOF(t, observed[i])
		}
		t.Skip("both real simultaneous opens refused")
	}
	for i, p := range peers {
		if p.err != nil {
			t.Fatalf("peer %d: %v", i, p.err)
		}
		if _, ok := p.conn.(*authenticated); !ok || p.releases != 1 {
			t.Fatalf("peer %d: got %T, releases %d", i, p.conn, p.releases)
		}
		if p.local != address(observed[i].RemoteAddr()) || address(p.conn.RemoteAddr()) != peers[1-i].local {
			t.Fatal("direct endpoints differ from the host observations")
		}
		var proof [1]byte
		if _, err := io.ReadFull(observed[i], proof[:]); err != nil || proof[0] != p.want[0] {
			t.Fatalf("observation not held: %v", err)
		}
		checkEOF(t, observed[i])
		_ = observed[i].Close()
		_ = p.observer.Close()
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	cancel()
	transfer(t, peers[0].conn, peers[1].conn)
}
