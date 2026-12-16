package coord

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

func TestIntroduceTCPLoopback(t *testing.T) {
	run := ctx(t)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	deadline, _ := run.Deadline()
	if err := ln.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	observe := func() (net.Conn, netip.AddrPort) {
		client, err := (&net.Dialer{}).DialContext(run, "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		server, err := ln.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = server.Close() })
		if err := server.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		return server, client.LocalAddr().(*net.TCPAddr).AddrPort()
	}
	var calls int
	h := testHost(t, HostConfig{NoObserver: true, Policy: holepunch.PolicyFuncs{
		Pair: func(_ context.Context, a, b holepunch.PeerID) error {
			calls++
			if !bytes.Equal(a, []byte{0, 1}) || !bytes.Equal(b, []byte{0, 2}) {
				t.Error("unexpected identity or role")
			}
			a[0], b[0] = 1, 2
			return nil
		},
	}})
	a := TCPPeer{ID: holepunch.PeerID{0, 1}}
	b := TCPPeer{ID: holepunch.PeerID{0, 2}}
	// Keep the first sockets open. The same identities in a new attempt
	// must get the new observations and a fresh authorization decision.
	for attempt := range byte(2) {
		left, leftAddr := observe()
		right, rightAddr := observe()
		// Only the wrapper's preservation of RemoteAddr matters here.
		// The application owns the handshake and identity checks.
		a.Conn, b.Conn = left, tls.Server(right, &tls.Config{MinVersion: tls.VersionTLS13})
		a.Transport = protocol.Transport{Mode: "stream", Data: []byte{1, attempt}}
		b.Transport = protocol.Transport{Data: []byte{2, attempt}}
		x, y, err := h.IntroduceTCP(run, a, b)
		if err != nil {
			t.Fatal(err)
		}
		if x.Remote != rightAddr || y.Remote != leftAddr ||
			x.Transport.Mode != "stream" || y.Transport.Mode != "stream" ||
			!bytes.Equal(x.Transport.PeerData, b.Transport.Data) || !bytes.Equal(y.Transport.PeerData, a.Transport.Data) {
			t.Fatalf("wrong introductions: %+v, %+v", x, y)
		}
		x.Transport.PeerData[0], a.Transport.Data[0] = 0, 0
		if b.Transport.Data[0] != 2 || y.Transport.PeerData[0] != 1 || a.ID[0] != 0 || b.ID[0] != 0 {
			t.Fatal("caller and recipient share mutable data")
		}
	}
	if calls != 2 || len(h.Diagnose().Bound) != 0 {
		t.Fatalf("policy calls %d, observers %+v", calls, h.Diagnose())
	}
}

// Only RemoteAddr is implemented. I/O, deadline changes, Close and even
// LocalAddr panic so any use of the connection for signaling fails the test.
type tcpObservation struct {
	net.Conn
	remote func() net.Addr
}

func (c tcpObservation) RemoteAddr() net.Addr { return c.remote() }

func observedPeer(id byte, ap netip.AddrPort) TCPPeer {
	return TCPPeer{
		ID:        holepunch.PeerID{id},
		Conn:      tcpObservation{remote: func() net.Addr { return net.TCPAddrFromAddrPort(ap) }},
		Transport: protocol.Transport{Mode: "test", Data: []byte{id}},
	}
}

func failedIntroduction(t *testing.T, run context.Context, h *Host, a, b TCPPeer) error {
	t.Helper()
	x, y, err := h.IntroduceTCP(run, a, b)
	if err == nil || !reflect.DeepEqual(x, TCPIntroduction{}) || !reflect.DeepEqual(y, TCPIntroduction{}) {
		t.Fatalf("expected failure without disclosure, got %+v, %+v, %v", x, y, err)
	}
	return err
}

func TestIntroduceTCPScopes(t *testing.T) {
	h := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true})
	v6 := netip.AddrFrom16([16]byte{0x20, 1, 0x0d, 0xb8, 1})
	ula := netip.AddrFrom16([16]byte{0xfd, 1})
	shared := netip.AddrFrom4([4]byte{100, 64, 1, 1})
	loop := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	for _, tc := range []struct {
		name        string
		left, right netip.Addr
		reason      protocol.Reason
	}{
		{"public", pubI.Addr(), pubR.Addr(), ""},
		{"mapped", netip.AddrFrom16(pubI.Addr().As16()), pubR.Addr(), ""},
		{"public6", v6, v6.Next(), ""},
		{"lan", localI.Addr(), localI.Addr().Next(), ""},
		{"ula", ula, ula.Next(), ""},
		{"shared", shared, shared.Next(), ""},
		{"loop6", netip.IPv6Loopback(), netip.IPv6Loopback(), ""},
		{"mixed family", pubI.Addr(), v6, protocol.ReasonNoCommonFamily},
		{"public to private", pubI.Addr(), localI.Addr(), protocol.ReasonInvalidArgument},
		{"different LANs", localI.Addr(), localR.Addr(), protocol.ReasonInvalidArgument},
		{"ula across networks", ula, ula.Prev(), protocol.ReasonInvalidArgument},
		{"shared to public", shared, pubI.Addr(), protocol.ReasonInvalidArgument},
		{"loopback to private", loop, localI.Addr(), protocol.ReasonInvalidArgument},
		{"loopback to public", loop, pubR.Addr(), protocol.ReasonInvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := netip.AddrPortFrom(tc.left, 1), netip.AddrPortFrom(tc.right, 65535)
			a, b := observedPeer(1, left), observedPeer(2, right)
			if tc.reason != "" {
				if err := failedIntroduction(t, ctx(t), h, a, b); reasonOf(err) != tc.reason {
					t.Fatal(err)
				}
				return
			}
			x, y, err := h.IntroduceTCP(ctx(t), a, b)
			if err != nil || x.Remote != right || y.Remote != netip.AddrPortFrom(tc.left.Unmap(), left.Port()) {
				t.Fatalf("got %+v, %+v, %v", x, y, err)
			}
		})
	}
	v6only := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true, Families: []protocol.Family{protocol.FamilyUDP6}})
	if err := failedIntroduction(t, ctx(t), v6only, observedPeer(1, pubI), observedPeer(2, pubR)); reasonOf(err) != protocol.ReasonNoCommonFamily {
		t.Fatal(err)
	}
}

func TestIntroduceTCPRejectsForgedSources(t *testing.T) {
	h := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true})
	type disguised struct{ *net.TCPAddr }
	ip := pubR.Addr().AsSlice()
	for name, addr := range map[string]net.Addr{
		"nil":                     nil,
		"typed nil":               (*net.TCPAddr)(nil),
		"udp":                     net.UDPAddrFromAddrPort(pubR),
		"tcp string and AddrPort": disguised{net.TCPAddrFromAddrPort(pubR)},
		"duplicate":               net.TCPAddrFromAddrPort(pubI),
		"zero":                    &net.TCPAddr{IP: ip},
		"negative":                &net.TCPAddr{IP: ip, Port: -1},
		"overflow":                &net.TCPAddr{IP: ip, Port: 65537},
		"zone":                    &net.TCPAddr{IP: ip, Port: 1, Zone: "x"},
		"malformed":               &net.TCPAddr{IP: net.IP{1}, Port: 1},
		"unspecified":             &net.TCPAddr{IP: net.IPv4zero, Port: 1},
		"multicast":               &net.TCPAddr{IP: net.IPv4allrouter, Port: 1},
		"broadcast":               &net.TCPAddr{IP: net.IPv4bcast, Port: 1},
		"link local":              &net.TCPAddr{IP: net.IPv4(169, 254, 1, 1), Port: 1},
	} {
		t.Run(name, func(t *testing.T) {
			b := observedPeer(2, pubR)
			b.Conn = tcpObservation{remote: func() net.Addr { return addr }}
			if err := failedIntroduction(t, ctx(t), h, observedPeer(1, pubI), b); !invalidArgument(err) {
				t.Fatal(err)
			}
		})
	}
}

func TestIntroduceTCPValidation(t *testing.T) {
	h := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true, MaxPeerIDBytes: 1})
	a, b := observedPeer(1, pubI), observedPeer(2, pubR)
	for _, tc := range []struct {
		name   string
		change func(*TCPPeer)
	}{
		{"empty ID", func(p *TCPPeer) { p.ID = nil }},
		{"long ID", func(p *TCPPeer) { p.ID = holepunch.PeerID{1, 2} }},
		{"nil", func(p *TCPPeer) { p.Conn = nil }},
		{"typed nil", func(p *TCPPeer) { p.Conn = (*net.TCPConn)(nil) }},
		{"mode", func(p *TCPPeer) { p.Transport.Mode = "bad mode" }},
		{"data", func(p *TCPPeer) { p.Transport.Data = make([]byte, protocol.MaxTransportData+1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := b
			tc.change(&bad)
			if err := failedIntroduction(t, ctx(t), h, a, bad); !invalidArgument(err) {
				t.Fatal(err)
			}
		})
	}
	b.Transport.Mode = "other"
	if err := failedIntroduction(t, ctx(t), h, a, b); reasonOf(err) != protocol.ReasonTransportMismatch {
		t.Fatal(err)
	}
}

func TestIntroduceTCPAuthorization(t *testing.T) {
	for _, mode := range []string{"denied", "panic", "canceled", "timeout", "closed"} {
		t.Run(mode, func(t *testing.T) {
			clock := timeshim.NewFake(time.Unix(1000, 0))
			stop := errors.New("revoked")
			var called, observed bool
			policy := holepunch.PolicyFuncs{Pair: func(context.Context, holepunch.PeerID, holepunch.PeerID) error {
				called = true
				switch mode {
				case "panic":
					panic(stop)
				case "timeout":
					clock.Advance(3 * time.Second)
					return nil
				default:
					return stop
				}
			}}
			h := testHost(t, HostConfig{NoObserver: true, Policy: policy, Env: holepunch.Env{Clock: clock}, TTL: TTLConfig{BindTimeout: 3 * time.Second}})
			run, cancel := context.WithCancelCause(ctx(t))
			defer cancel(nil)
			if mode == "canceled" {
				cancel(stop)
			}
			if mode == "closed" {
				if err := h.Close(); err != nil {
					t.Fatal(err)
				}
			}
			a, b := observedPeer(1, pubI), observedPeer(2, pubR)
			a.Conn = tcpObservation{remote: func() net.Addr { observed = true; return nil }}
			b.Conn = a.Conn
			err := failedIntroduction(t, run, h, a, b)
			if observed || called != (mode != "canceled" && mode != "closed") {
				t.Fatalf("policy called=%v, observed=%v", called, observed)
			}
			switch mode {
			case "denied", "panic":
				_, panicked := errors.AsType[*holepunch.PanicError](err)
				if !errors.Is(err, holepunch.ErrDenied) || !errors.Is(err, stop) || panicked != (mode == "panic") {
					t.Fatal(err)
				}
			case "canceled":
				if !errors.Is(err, stop) || !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "closed":
				if !errors.Is(err, holepunch.ErrClosed) {
					t.Fatal(err)
				}
			case "timeout":
				if reasonOf(err) != protocol.ReasonControlTimeout || !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestIntroduceTCPInterruptedObservation(t *testing.T) {
	h := testHost(t, HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true, Limits: Limits{MaxPending: 1}})
	a, b := observedPeer(1, pubI), observedPeer(2, pubR)
	b.Conn = tcpObservation{remote: func() net.Addr { panic("remote address") }}
	err := failedIntroduction(t, ctx(t), h, a, b)
	if _, ok := errors.AsType[*holepunch.PanicError](err); !ok {
		t.Fatal(err)
	}
	run, cancel := context.WithCancelCause(ctx(t))
	defer cancel(nil)
	stop := errors.New("attempt expired")
	b.Conn = tcpObservation{remote: func() net.Addr {
		cancel(stop)
		return net.TCPAddrFromAddrPort(pubR)
	}}
	if err := failedIntroduction(t, run, h, a, b); !errors.Is(err, stop) {
		t.Fatal(err)
	}
}

func TestIntroduceTCPClose(t *testing.T) {
	entered := make(chan struct{})
	h := testHost(t, HostConfig{NoObserver: true, Limits: Limits{MaxPending: 1}, Policy: holepunch.PolicyFuncs{
		Pair: func(ctx context.Context, _, _ holepunch.PeerID) error {
			close(entered)
			<-ctx.Done()
			return nil
		},
	}})
	run := ctx(t)
	a, b := observedPeer(1, pubI), observedPeer(2, pubR)
	done := make(chan error, 1)
	go func() {
		x, y, err := h.IntroduceTCP(run, a, b)
		if !reflect.DeepEqual(x, TCPIntroduction{}) || !reflect.DeepEqual(y, TCPIntroduction{}) {
			t.Error("disclosed a result during shutdown")
		}
		done <- err
	}()
	select {
	case <-entered:
	case <-run.Done():
		t.Fatal("policy did not start")
	}
	if err := failedIntroduction(t, run, h, a, b); reasonOf(err) != protocol.ReasonServerBusy {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, holepunch.ErrClosed) {
			t.Fatal(err)
		}
	case <-run.Done():
		t.Fatal("introduction did not finish")
	}
}
