package quicpath

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/quic-go/quic-go"
)

func TestDeclaredPin(t *testing.T) {
	id, err := newIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	plain := hex.EncodeToString(id.pin[:])
	for _, b := range [][]byte{id.data(), []byte(pinPrefix + strings.ToUpper(plain))} {
		if pin, err := peerPin(b); err != nil || pin != id.pin {
			t.Fatalf("unable to decode declaration: %v", err)
		}
	}
	for _, s := range []string{"", string(id.pin[:]), plain, pinPrefix, pinPrefix + "zz", pinPrefix + plain[:62], pinPrefix + plain[:2] + ":" + plain[2:], "md5:" + plain} {
		if _, err := peerPin([]byte(s)); !errors.Is(err, ErrNoPin) {
			t.Fatal("accepted malformed pin")
		}
	}
}

// Old tickets must never bypass either direction of the certificate check.
func TestTLSFreshHandshake(t *testing.T) {
	var endpoint [2]*Endpoint
	for i := range endpoint {
		var err error
		endpoint[i], err = NewEndpoint(EndpointConfig{ALPN: "test"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = endpoint[i].Close() })
	}
	var conf [2]*tls.Config
	var calls [2]int
	for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		c, err := endpoint[i].tlsConfig(holepunch.Result{Role: role, TransportMode: transportMode, PeerTransportData: endpoint[1-i].id.data()},
			PathOptions{Peer: holepunch.PeerID{byte(i + 1)}, VerifyPeer: func(_ holepunch.PeerID, _ [32]byte) error { calls[i]++; return nil }}, func(error) {})
		if err != nil {
			t.Fatal(err)
		}
		conf[i] = c
	}
	if err := conf[1].VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrPin) {
		t.Fatal("missing certificate accepted")
	}
	conf[0].ClientSessionCache = tls.NewLRUClientSessionCache(4)
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for range 2 {
		a, b := n.Pipe(nattest.PipeConfig{})
		server := tls.Server(a, conf[1])
		client := tls.Client(b, conf[0])
		done := make(chan error, 1)
		go func() {
			err := server.HandshakeContext(ctx)
			if err == nil {
				_, err = server.Write([]byte{1})
			}
			done <- err
		}()
		deadline, _ := ctx.Deadline()
		_ = a.SetDeadline(deadline)
		_ = b.SetDeadline(deadline)
		err := client.HandshakeContext(ctx)
		if err == nil {
			_, err = client.Read(make([]byte, 1))
		}
		_ = b.Close()
		_ = a.Close()
		if err = errors.Join(err, <-done); err != nil {
			t.Fatal(err)
		}
		if client.ConnectionState().DidResume || server.ConnectionState().DidResume {
			t.Fatal("pinned connection resumed")
		}
	}
	if calls != [2]int{2, 2} {
		t.Fatalf("verification counts %v", calls)
	}
}

func TestPathConfig(t *testing.T) {
	c := pathConfig(nil, holepunch.Path{}, defaultTransportTimeout)
	if c.HandshakeIdleTimeout != defaultTransportTimeout || c.MaxIdleTimeout != defaultIdleTimeout || c.KeepAlivePeriod != defaultIdleTimeout/3 {
		t.Fatalf("defaults %+v", c)
	}
	advice := holepunch.Path{Keepalive: holepunch.KeepaliveAdvice{Interval: 10 * time.Second, Timeout: 30 * time.Second}}
	c = pathConfig(nil, advice, 3*time.Second)
	if c.HandshakeIdleTimeout != 3*time.Second || c.MaxIdleTimeout != 30*time.Second || c.KeepAlivePeriod != 10*time.Second {
		t.Fatalf("advice %+v", c)
	}
	base := &quic.Config{
		MaxIdleTimeout: 6 * time.Second, MaxIncomingStreams: 7,
		GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) { return &quic.Config{}, nil },
	}
	c = pathConfig(base, advice, 3*time.Second)
	if c.MaxIdleTimeout != 6*time.Second || c.KeepAlivePeriod != 2*time.Second || c.MaxIncomingStreams != 7 || c.GetConfigForClient != nil {
		t.Fatalf("caller's %+v", c)
	}
	if base.KeepAlivePeriod != 0 || base.GetConfigForClient == nil {
		t.Fatal("caller's configuration modified")
	}
}

// Each confirmed remote receives its path's settings.
func TestListenConfig(t *testing.T) {
	publicAddr := netip.MustParseAddrPort("203.0.113.7:4000")
	lanAddr := netip.MustParseAddrPort("192.168.1.7:4000")
	public := holepunch.Path{RemoteAddr: publicAddr, Keepalive: holepunch.KeepaliveAdvice{Interval: 10 * time.Second, Timeout: 30 * time.Second}}
	lan := holepunch.Path{RemoteAddr: lanAddr, Keepalive: holepunch.KeepaliveAdvice{Interval: 25 * time.Second, Timeout: 75 * time.Second}}
	sock := &socket{}
	owner := &Endpoint{cfg: EndpointConfig{QUIC: &quic.Config{MaxIncomingStreams: 9}}}
	s := &TransportSet{owner: owner, paths: []holepunch.Path{public, lan}, socks: []*socket{sock}, timeout: time.Second}
	get := s.listenConfig(sock, public).GetConfigForClient
	for a, want := range map[netip.AddrPort]time.Duration{publicAddr: 30 * time.Second, lanAddr: 75 * time.Second} {
		cfg, err := get(&quic.ClientInfo{RemoteAddr: net.UDPAddrFromAddrPort(a)})
		if err != nil || cfg.MaxIdleTimeout != want || cfg.MaxIncomingStreams != 9 {
			t.Fatalf("%v: %+v, %v", a, cfg, err)
		}
	}
	if _, err := get(&quic.ClientInfo{RemoteAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(publicAddr.Addr(), publicAddr.Port()+1))}); !errors.Is(err, errUnexpectedPeer) {
		t.Fatal(err)
	}
}

type panicAddr struct{ net.Addr }

func (panicAddr) String() string { panic("peer address") }

func TestAddrPort(t *testing.T) {
	want := netip.MustParseAddrPort("203.0.113.7:4000")
	for a, ok := range map[net.Addr]bool{
		&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4000}:        true,
		&net.UDPAddr{IP: net.ParseIP("::ffff:203.0.113.7"), Port: 4000}: true,
		&net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4000}:        true,
		&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4001}:        false,
		&net.UnixAddr{Name: "x", Net: "unix"}:                           false,
	} {
		if got, _ := addrPort(a); (got == want) != ok {
			t.Errorf("%v: %v", a, got)
		}
	}
	var nilUDP *net.UDPAddr
	for _, a := range []net.Addr{nil, nilUDP, panicAddr{}} {
		if _, ok := addrPort(a); ok {
			t.Errorf("%#v accepted", a)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := []struct {
		cause error
		want  error
	}{
		{nil, holepunch.ErrClosed},
		{&quic.IdleTimeoutError{}, ErrIdleTimeout},
		{&quic.ApplicationError{ErrorCode: codeClosed}, holepunch.ErrClosed},
		{fmt.Errorf("wrapped: %w", quic.ErrTransportClosed), holepunch.ErrClosed},
		{&quic.ApplicationError{ErrorCode: codeClosed, Remote: true}, ErrPeerClosed},
		{&quic.TransportError{ErrorCode: quic.InternalError, Remote: true}, ErrPeerClosed},
		{&quic.StatelessResetError{}, ErrPeerClosed},
	}
	for _, c := range cases {
		if err := classify(c.cause); !errors.Is(err, c.want) {
			t.Errorf("%v: %v, want %v", c.cause, err, c.want)
		}
	}
	local := &quic.TransportError{ErrorCode: quic.ProtocolViolation}
	if err := classify(local); !errors.Is(err, local) || errors.Is(err, holepunch.ErrClosed) || errors.Is(err, ErrPeerClosed) {
		t.Fatalf("local transport error: %v", err)
	}
}

func TestRemoteRefusalAndHandshakeTimeout(t *testing.T) {
	if final(&quic.TransportError{Remote: true, ErrorCode: quic.ConnectionRefused}) {
		t.Error("remote refusal must allow another attempt")
	}
	timeout := &quic.HandshakeTimeoutError{}
	if err := classify(timeout); errors.Is(err, holepunch.ErrClosed) {
		t.Fatalf("handshake timeout reported as local close: %v", err)
	}
}

func TestBackupExcludesOnlyExactTuple(t *testing.T) {
	a := netip.AddrPortFrom(netip.IPv4Unspecified().Next(), 12000)
	b := netip.AddrPortFrom(a.Addr().Next(), a.Port())
	s := &TransportSet{paths: []holepunch.Path{{SocketIndex: 0, RemoteAddr: a}, {SocketIndex: 0, RemoteAddr: b}, {SocketIndex: 1, RemoteAddr: a}, {SocketIndex: 0, RemoteAddr: a}}}
	if got := s.alternatives(&Direct{set: s, index: 0}); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("alternative indices %v", got)
	}
}

func TestDeclarativeConfig(t *testing.T) {
	for _, cfg := range []EndpointConfig{
		{ALPN: strings.Repeat("x", 256)},
		{QUIC: &quic.Config{Allow0RTT: true}},
		{QUIC: &quic.Config{TokenStore: quic.NewLRUTokenStore(2, 2)}},
		{QUIC: &quic.Config{GetConfigForClient: func(*quic.ClientInfo) (*quic.Config, error) { return &quic.Config{}, nil }}},
	} {
		e, err := NewEndpoint(cfg)
		he, ok := errors.AsType[*holepunch.Error](err)
		if e != nil || !ok || he.Reason != protocol.ReasonInvalidArgument {
			t.Fatalf("configuration accepted: %v", err)
		}
	}
	versions := []quic.Version{quic.Version1}
	addr := []netip.Addr{netip.IPv4Unspecified().Next()}
	cfg := EndpointConfig{Sockets: holepunch.SocketOptions{LocalAddrs: addr}, QUIC: &quic.Config{Versions: versions}}
	e, err := NewEndpoint(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	addr[0] = netip.Addr{}
	versions[0] = quic.Version2
	if !e.cfg.Sockets.LocalAddrs[0].IsValid() || e.cfg.QUIC.Versions[0] != quic.Version1 {
		t.Fatal("mutable configuration escaped")
	}
}

func TestLatePortConflict(t *testing.T) {
	const port = 14021
	e, err := NewEndpoint(EndpointConfig{Sockets: holepunch.SocketOptions{LocalPort: port}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	for _, cause := range []error{holepunch.ErrLocalPortInUse, holepunch.ErrLocalPathInUse} {
		selected, gen := e.port(nil)
		if selected != port {
			t.Fatalf("selected %d, want %d", selected, port)
		}
		if err := e.SetLocalPort(port); err != nil {
			t.Fatal(err)
		}
		e.failed(cause, selected, gen, nil)
		if selected, _ = e.port(nil); selected != port || e.Diagnose().PortInUse {
			t.Fatal("an obsolete failure changed the next attempt")
		}
	}
}

func TestTupleConflictScope(t *testing.T) {
	const port = 25001
	e, err := NewEndpoint(EndpointConfig{Sockets: holepunch.SocketOptions{LocalPort: port}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	var a, b uint64
	check := func(scope *uint64, want uint16) uint64 {
		t.Helper()
		got, gen := e.port(scope)
		if got != want {
			t.Fatalf("port %d, want %d", got, want)
		}
		return gen
	}
	gen := check(&a, port)
	e.failed(holepunch.ErrLocalPathInUse, port, gen, &a)
	check(&b, port)
	check(nil, port)
	check(&a, 0)
	check(&a, port)
	e.failed(holepunch.ErrLocalPathInUse, port, gen, nil)
	check(&a, port)
	check(nil, 0)
	check(nil, port)
	if e.Diagnose().PortInUse {
		t.Fatal("tuple failure persisted as a fixed-port bind failure")
	}
}

func TestEndpointCertificate(t *testing.T) {
	id, err := newIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEndpoint(EndpointConfig{ALPN: "test", Certificate: &id.cert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if e.LocalPin() != id.pin {
		t.Fatal("LocalPin does not match the supplied certificate")
	}
	if _, err := NewEndpoint(EndpointConfig{ALPN: "test", Certificate: &tls.Certificate{}}); err == nil {
		t.Fatal("accepted a certificate without a leaf")
	}
}
