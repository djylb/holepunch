package portkeep_test

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/portkeep"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/stun"
	"github.com/djylb/holepunch/tcpsock"
)

// TestRealSockets keeps a port on loopback with the system's sockets: the
// connections out and the listener share it. The checker has an address of
// its own where the system answers on all of 127.0.0.0/8; elsewhere it
// proves nothing, which is a result as well.
func TestRealSockets(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	stunLn, err := tcpsock.Listen(t.Context(), netip.AddrPortFrom(loopback, 0))
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	stunPC, err := lc.ListenPacket(t.Context(), "udp4", netip.AddrPortFrom(loopback, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	second := netip.MustParseAddr("127.0.0.2")
	checkLn, err := tcpsock.Listen(t.Context(), netip.AddrPortFrom(second, 0))
	own := err == nil
	if !own {
		if checkLn, err = tcpsock.Listen(t.Context(), netip.AddrPortFrom(loopback, 0)); err != nil {
			t.Fatal(err)
		}
	}
	checker := &portkeep.Checker{Network: holepunch.SystemNetwork()}
	done := make(chan struct{}, 3)
	go func() { _ = (stun.ServerConfig{}).ServeTCP(stunLn); done <- struct{}{} }()
	go func() { _ = stun.Serve(stunPC); done <- struct{}{} }()
	go func() { _ = checker.Serve(checkLn); done <- struct{}{} }()
	defer func() {
		_, _, _ = stunLn.Close(), stunPC.Close(), checkLn.Close()
		for range cap(done) {
			<-done
		}
	}()

	cfg := portkeep.Config{
		Network: holepunch.SystemNetwork(), Local: netip.AddrPortFrom(loopback, 0),
		Observers: []string{stunLn.LocalAddr().String()}, Checkers: []string{checkLn.LocalAddr().String()},
		Interval: 100 * time.Millisecond, // so that the test sees several queries
	}
	settled := func(t *testing.T, state func() (portkeep.State, <-chan struct{})) portkeep.State {
		t.Helper()
		limit := time.NewTimer(time.Minute)
		defer limit.Stop()
		for {
			s, changed := state()
			if !s.Checked.IsZero() || s.CheckErr != nil {
				return s
			}
			select {
			case <-changed:
			case <-limit.C:
				t.Fatalf("no verdict: %+v", s)
			}
		}
	}
	judge := func(t *testing.T, s portkeep.State) {
		t.Helper()
		// Loopback has one address: the checker's own when it has none.
		want := protocol.TriUnknown
		if own {
			want = protocol.TriTrue
		}
		if s.Outside != s.Local || s.Reachable != want {
			t.Fatalf("state %+v, want reachable %v", s, want)
		}
	}
	t.Run("tcp", func(t *testing.T) {
		l, err := portkeep.ListenTCP(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		s := settled(t, l.State)
		judge(t, s)
		var d net.Dialer
		c, err := d.DialContext(t.Context(), "tcp4", s.Outside.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		in, err := l.Accept()
		if err != nil || in.RemoteAddr().String() != c.LocalAddr().String() {
			t.Fatalf("accepted %v, %v", in, err)
		}
		_ = in.Close()
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		// The very port is free again, also for a connection to the same server.
		cfg := cfg
		cfg.Local = s.Local
		again, err := portkeep.ListenTCP(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		judge(t, settled(t, again.State))
		if err := again.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("udp", func(t *testing.T) {
		cfg := cfg
		cfg.Observers = []string{stunPC.LocalAddr().String()}
		u, err := portkeep.ListenUDP(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		judge(t, settled(t, u.State))
		if err := u.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
