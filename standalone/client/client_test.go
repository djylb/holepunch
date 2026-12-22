package client_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/broker"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/testkit"
	"github.com/djylb/holepunch/standalone/internal/testworld"
	"github.com/djylb/holepunch/standalone/internal/tlsid"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/server"
)

func TestMain(m *testing.M) { holepunchtest.VerifyTestMain(m) }

const echoMode = "udp_echo"

// serve runs c.Serve on a goroutine and returns its result channel; the
// test's cleanup cancels it and checks it returned.
func serve(t *testing.T, c *client.Client, reg client.Registration, h client.Handler) chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- c.Serve(ctx, reg, h) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Logf("Serve returned: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
	})
	return done
}

func punch(ctx context.Context, n holepunch.Network, ch *client.Channel, role protocol.Role) (*holepunch.Session, error) {
	return holepunch.Punch(ctx, ch.Signal, holepunch.Options{Env: holepunch.Env{Net: n}, ExpectRole: role, TransportMode: echoMode})
}

// echo answers the peer's datagrams on the session's filtered socket.
func echo(ctx context.Context, s *holepunch.Session) {
	pc := s.FilterResidual(s.PacketConn())
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		_ = pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		_, _ = pc.WriteTo(buf[:n], from)
	}
}

func ping(t *testing.T, s *holepunch.Session, msg []byte) {
	t.Helper()
	pc := s.FilterResidual(s.PacketConn())
	peer := net.UDPAddrFromAddrPort(s.Result().Path.RemoteAddr)
	buf := make([]byte, 1500)
	for range 20 {
		if _, err := pc.WriteTo(msg, peer); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := pc.ReadFrom(buf)
		if err == nil && bytes.Equal(buf[:n], msg) {
			_ = pc.SetReadDeadline(time.Time{})
			return
		}
	}
	t.Fatal("no echo")
}

// failCode is the code of the server's *proto.Fail in err's chain, or "".
func failCode(err error) proto.Code {
	if f, ok := errors.AsType[*proto.Fail](err); ok {
		return f.Code
	}
	return ""
}

// TestOpenServe: a dialer opens a session with a registered host and the
// two exchange datagrams over the punched path through the residual filter;
// both see the server's description of the session.
func TestOpenServe(t *testing.T) {
	reports := make(chan server.TransportReport, 1)
	w := testworld.New(t, testworld.Options{
		Broker: func(c *broker.Config) {
			c.Authorize = func(broker.OpenRequest, broker.HostInfo) (proto.AccessPolicy, error) {
				return proto.AccessPolicy{Targets: []string{"127.0.0.1:22"}}, nil
			}
		},
		Server: func(c *server.Config) { c.OnTransport = func(r server.TransportReport) { reports <- r } },
	})
	hostNet, dialNet := w.NATHost(nattest.PortRestricted()), w.NATHost(nattest.PortRestricted())
	hostC := w.Client(hostNet, nil)
	hostChannels := make(chan *client.Channel, 1)
	serve(t, hostC, client.Registration{HostID: "office", Metadata: map[string]string{"os": "linux"}},
		func(ctx context.Context, ch *client.Channel) {
			s, err := punch(ctx, hostNet, ch, protocol.RoleResponder)
			if err != nil {
				t.Errorf("host punch: %v", err)
				return
			}
			defer func() { _ = s.Close() }()
			hostChannels <- ch
			if err := ch.ReportTransport(proto.TransportDiagnostic, "echo"); err != nil {
				t.Errorf("report: %v", err)
			}
			echo(ctx, s)
		})
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })

	dialC := w.Client(dialNet, nil)
	ch, err := dialC.Open(t.Context(), client.OpenRequest{HostID: "office", DialerID: "laptop", Metadata: map[string]string{"user": "ann"}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := punch(t.Context(), dialNet, ch, protocol.RoleInitiator)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ping(t, s, []byte("hello"))

	info := ch.Info()
	if info.HostID != "office" || info.DialerID != "laptop" || info.HostMetadata["os"] != "linux" ||
		info.DialerMetadata["user"] != "ann" || len(info.Policy.Targets) != 1 {
		t.Fatalf("dialer info %+v", info)
	}
	info.HostMetadata["os"] = "x"
	if len(info.DialerPeer) == 0 || bytes.Equal(info.DialerPeer, []byte(info.DialerID)) {
		t.Fatal("server did not bind the request to its ingress identity")
	}
	info.DialerPeer[0] ^= 0xff
	if bytes.Equal(ch.Info().DialerPeer, info.DialerPeer) || ch.Info().HostMetadata["os"] != "linux" {
		t.Fatal("Info shares its maps")
	}
	if res := s.Result(); res.TransportMode != echoMode || res.SessionID == info.SessionID || !res.Path.RemoteAddr.IsValid() {
		t.Fatalf("punch result %+v, request ID %s", res, info.SessionID)
	}
	if err := ch.ReportTransport(proto.TransportDiagnostic, ""); !errors.Is(err, client.ErrNoLink) {
		t.Fatalf("dialer report: %v", err)
	}
	hs := <-hostChannels
	if got := hs.Info(); got.SessionID != info.SessionID || got.DialerMetadata["user"] != "ann" {
		t.Fatalf("host request %+v", got)
	}
	select {
	case r := <-reports:
		if r.SessionID != info.SessionID || r.State != proto.TransportDiagnostic || r.Detail != "echo" || r.HostID != "office" {
			t.Fatalf("report %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no transport report")
	}
}

func openRegisteredHost(t *testing.T, w *testworld.World) *client.Channel {
	t.Helper()
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	dialC := w.Client(w.NATHost(nattest.FullCone()), nil)
	ch, err := dialC.Open(t.Context(), client.OpenRequest{HostID: "office"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ch.Signal.Close() })
	return ch
}

// TestCloseStuckHandler: Close cancels the Handlers' context and
// closes their sessions; a Handler that ignores both cannot hold Close for
// more than its 2 s bound, and is reported.
func TestCloseStuckHandler(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	hostC := w.Client(w.NATHost(nattest.FullCone()), nil)
	release := make(chan struct{})
	entered := make(chan struct{})
	var returned atomic.Bool
	done := serve(t, hostC, client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {
		close(entered)
		<-release // ignores its context
		returned.Store(true)
	})
	openRegisteredHost(t, w)
	<-entered

	start := time.Now()
	err := hostC.Close()
	d := time.Since(start)
	// Close waits its 2 s bound, not for the Handler, which only returns
	// once released below; the upper bound is slack for a loaded machine.
	if !errors.Is(err, client.ErrCloseTimeout) || d < 2*time.Second || d > 5*time.Second {
		t.Fatalf("Close: %v after %v", err, d)
	}
	if err2 := hostC.Close(); err2 == nil || err2.Error() != err.Error() {
		t.Fatalf("second Close: %v", err2)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
		done <- nil
	case <-time.After(time.Second):
		t.Fatal("Serve did not return after Close")
	}
	close(release)
	testkit.WaitFor(t, "the released handler to return", returned.Load)
	if _, err := hostC.Open(context.Background(), client.OpenRequest{HostID: "office"}); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("Open after Close: %v", err)
	}
	if err := hostC.Serve(context.Background(), client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {}); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("Serve after Close: %v", err)
	}
}

// TestCloseCancelsHandler: a Handler that watches its context lets Close
// return at once, without error.
func TestCloseCancelsHandler(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	hostC := w.Client(w.NATHost(nattest.FullCone()), nil)
	entered := make(chan struct{})
	serve(t, hostC, client.Registration{HostID: "office"}, func(ctx context.Context, _ *client.Channel) {
		close(entered)
		<-ctx.Done()
	})
	openRegisteredHost(t, w)
	<-entered
	// A Handler left running would hold Close for its 2 s bound and make
	// it fail with ErrCloseTimeout.
	start := time.Now()
	if err := hostC.Close(); err != nil || time.Since(start) >= 2*time.Second {
		t.Fatalf("Close: %v after %v", err, time.Since(start))
	}
}

// Serve owns the handler while the forwarding endpoint is alive. A caller
// can release the endpoint as soon as Serve returns.
func TestServeJoinsIncomingHandlers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		ignore bool
	}{
		{"EPIPE", syscall.EPIPE, true},
		{"ECONNRESET", syscall.ECONNRESET, true},
		{"WSAECONNRESET", syscall.Errno(10054), runtime.GOOS == "windows"},
		{"WSAECONNABORTED", syscall.Errno(10053), runtime.GOOS == "windows"},
		{"closed", net.ErrClosed, true},
		{"closed_pipe", io.ErrClosedPipe, true},
		{"unrelated", syscall.EACCES, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkServeJoinsIncomingHandlers(t, tc.cause, tc.ignore)
		})
	}
}

func checkServeJoinsIncomingHandlers(t *testing.T, cause error, ignore bool) {
	t.Helper()
	finished := make(chan struct{})
	w := testworld.New(t, testworld.Options{Broker: func(c *broker.Config) {
		c.OnResult = func(string, coord.PairResult, error) { close(finished) }
	}})
	h := w.NATHost(nattest.FullCone())
	rd := &recordingDial{dial: w.Dial(h)}
	host := w.Client(h, func(c *client.Config) { c.Dial = rd.Dial })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan *client.Channel, 1)
	cleaning, release := make(chan struct{}), make(chan struct{})
	served := make(chan error, 1)
	go func() {
		served <- host.Serve(ctx, client.Registration{HostID: "office"}, func(ctx context.Context, ch *client.Channel) {
			entered <- ch
			<-ctx.Done()
			close(cleaning)
			<-release
		})
	}()
	dial := openRegisteredHost(t, w)
	ch := <-entered
	// The coordinator closes both signals before OnResult. Hold the
	// handler until Serve has closed the incoming signal (the second
	// connection), so TLS sends closeNotify to an already closed peer.
	_ = dial.Signal.Close()
	<-finished
	signal := rd.conn(1)
	signal.writeErr = cause
	cancel()
	<-cleaning
	select {
	case err := <-served:
		close(release)
		t.Fatalf("Serve returned while the handler owned resources: %v", err)
	case <-signal.closed:
		if err := ch.Signal.Close(); !errors.Is(err, cause) {
			t.Errorf("closeNotify: got %v, want %v", err, cause)
		}
	}
	close(release)
	if err := <-served; (ignore && err != nil) || (!ignore && !errors.Is(err, cause)) {
		t.Fatalf("Serve after closeNotify failure %v: %v", cause, err)
	}
	serve(t, host, client.Registration{HostID: "other"}, func(context.Context, *client.Channel) {})
	testkit.WaitFor(t, "the new registration", func() bool {
		for _, h := range w.Broker.Snapshot().Hosts {
			if h.HostID == "other" {
				return true
			}
		}
		return false
	})
	if err := ch.ReportTransport(proto.TransportDiagnostic, "late"); !errors.Is(err, client.ErrNoLink) {
		t.Fatalf("report across registrations: %v", err)
	}
}

// recordingDial wraps a world dialer and keeps every stream it opened.
type recordingDial struct {
	dial  func(context.Context) (net.Conn, error)
	mu    sync.Mutex
	conns []*recordedConn
}

type recordedConn struct {
	*nattest.PipeConn
	closed   chan struct{}
	writeErr error
}

func (c *recordedConn) Write(p []byte) (int, error) {
	n, err := c.PipeConn.Write(p)
	if c.writeErr == nil || !errors.Is(err, syscall.EPIPE) {
		return n, err
	}
	// net.Pipe returns io.ErrClosedPipe directly. Socket errors carry
	// the operation that failed.
	if errors.Is(c.writeErr, io.ErrClosedPipe) {
		return n, c.writeErr
	}
	return n, &net.OpError{Op: "write", Net: "pipe", Err: c.writeErr}
}

func (c *recordedConn) Close() error {
	err := c.PipeConn.Close()
	if err == nil {
		close(c.closed)
	}
	return err
}

func (r *recordingDial) Dial(ctx context.Context) (net.Conn, error) {
	c, err := r.dial(ctx)
	if err != nil {
		return nil, err
	}
	conn := &recordedConn{PipeConn: c.(*nattest.PipeConn), closed: make(chan struct{})}
	r.mu.Lock()
	r.conns = append(r.conns, conn)
	r.mu.Unlock()
	return conn, nil
}

func (r *recordingDial) conn(i int) *recordedConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns[i]
}

// TestServeReregisters: a host whose link went silent (blackholed, so the
// server still believes it alive) comes back under its ID with the
// credential of its last registration, and serves again.
func TestServeReregisters(t *testing.T) {
	w := testworld.New(t, testworld.Options{Server: func(c *server.Config) { c.Heartbeat = time.Second }})
	h := w.NATHost(nattest.FullCone())
	rd := &recordingDial{dial: w.Dial(h)}
	hostC := w.Client(h, func(c *client.Config) { c.Dial = rd.Dial })
	serve(t, hostC, client.Registration{HostID: "office"}, func(ctx context.Context, ch *client.Channel) {
		s, err := punch(ctx, h, ch, protocol.RoleResponder)
		if err != nil {
			t.Errorf("host punch: %v", err)
			return
		}
		defer func() { _ = s.Close() }()
		echo(ctx, s)
	})
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	dialNet := w.NATHost(nattest.FullCone())
	dialC := w.Client(dialNet, nil)
	session := func(msg string) {
		ch, err := dialC.Open(t.Context(), client.OpenRequest{HostID: "office"})
		if err != nil {
			t.Fatal(err)
		}
		s, err := punch(t.Context(), dialNet, ch, protocol.RoleInitiator)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		ping(t, s, []byte(msg))
	}
	session("first") // the host reads its link: the Incoming came through
	rd.conn(0).Blackhole()
	testkit.WaitFor(t, "the host to register again after its link went silent", func() bool { return w.Server.Stats().Registered == 2 && len(w.Broker.Snapshot().Hosts) == 1 })
	session("again")
}

// TestServeErrors: a refusal retrying cannot cure ends Serve; a second
// concurrent Serve is refused.
func TestServeErrors(t *testing.T) {
	w := testworld.New(t, testworld.Options{Server: func(c *server.Config) { c.AuthToken = "secret" }})
	h := w.NATHost(nattest.FullCone())
	bad := w.Client(h, nil)
	err := bad.Serve(context.Background(), client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {})
	if failCode(err) != proto.CodeUnauthorized {
		t.Fatalf("Serve without token: %v", err)
	}
	if _, err := bad.Open(context.Background(), client.OpenRequest{HostID: "office"}); failCode(err) != proto.CodeUnauthorized {
		t.Fatalf("Open without token: %v", err)
	}
	if err := bad.Serve(context.Background(), client.Registration{HostID: "bad id"}, func(context.Context, *client.Channel) {}); !errors.Is(err, proto.ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	if err := bad.Serve(context.Background(), client.Registration{HostID: "office"}, nil); !errors.Is(err, proto.ErrInvalid) {
		t.Fatalf("nil handler: %v", err)
	}

	good := w.Client(h, func(c *client.Config) { c.AuthToken = " secret " })
	serve(t, good, client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {})
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	if err := good.Serve(context.Background(), client.Registration{HostID: "other"}, func(context.Context, *client.Channel) {}); !errors.Is(err, client.ErrServing) {
		t.Fatalf("second Serve: %v", err)
	}
	other := w.Client(w.NATHost(nattest.FullCone()), func(c *client.Config) { c.AuthToken = "secret" })
	if err := other.Serve(context.Background(), client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {}); failCode(err) != proto.CodeHostExists {
		t.Fatalf("stolen ID: %v", err)
	}
	if _, err := other.Open(context.Background(), client.OpenRequest{HostID: "nobody"}); failCode(err) != proto.CodeHostNotFound {
		t.Fatalf("unknown host: %v", err)
	}
}

// panickyAsError is a dial error whose As method panics.
type panickyAsError struct{}

func (panickyAsError) Error() string { return "unreachable" }
func (panickyAsError) As(_ any) bool { panic("As exploded") }

// TestServeRetriesUntilCanceled: an unreachable server is retried with a
// backoff, and canceling ends Serve with nil. The dial error's methods are
// the caller's code; one that panics is a transient error like any other.
func TestServeRetriesUntilCanceled(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var dials atomic.Int32
	c, err := client.New(client.Config{
		Server: "holepunchd.test:1",
		Dial: func(context.Context) (net.Conn, error) {
			if dials.Add(1) == 2 {
				cancel()
			}
			return nil, panickyAsError{}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.Serve(ctx, client.Registration{HostID: "office"}, func(context.Context, *client.Channel) {}); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if n := dials.Load(); n != 2 {
		t.Fatalf("%d dials, want cancellation during the second attempt", n)
	}
}

// A response that names a different registered host cannot bind the
// dedicated signal to the peer requested by the caller.
func TestOpenRejectsDifferentHost(t *testing.T) {
	const name = "broker.test"
	cert, pin, err := tlsid.New(name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	done := make(chan error, 1)
	go func() {
		c := tls.Server(b, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
		if _, err := proto.Expect[*proto.Open](ctx, c); err != nil {
			done <- err
			return
		}
		if err := proto.Write(c, &proto.SessionInfo{SessionID: "request", HostID: "other", DialerPeer: []byte("ingress")}, time.Second); err != nil {
			done <- err
			return
		}
		var buf [1]byte
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		_, err := c.Read(buf[:])
		if !errors.Is(err, io.EOF) {
			done <- fmt.Errorf("expected signal closure, got %w", err)
			return
		}
		done <- nil
	}()
	c, err := client.New(client.Config{
		TLS:  &tls.Config{ServerName: name, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: tlsid.VerifyPin(pin)},
		Dial: func(context.Context) (net.Conn, error) { return a, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if ch, err := c.Open(ctx, client.OpenRequest{HostID: "chosen"}); ch != nil || !errors.Is(err, proto.ErrUnexpected) {
		t.Fatalf("Open = %v, %v", ch, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDialFailures(t *testing.T) {
	for name, dial := range map[string]func(context.Context) (net.Conn, error){
		"panic": func(context.Context) (net.Conn, error) { panic("dial boom") },
		"nil":   func(context.Context) (net.Conn, error) { return nil, nil }, //nolint:nilnil // the case under test: a Dial that returns neither conn nor error
		"error": func(context.Context) (net.Conn, error) { return nil, errors.New("down") },
		"tls": func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
	} {
		c, err := client.New(client.Config{Server: "h:1", Dial: dial, HandshakeTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Open(context.Background(), client.OpenRequest{HostID: "x"}); err == nil {
			t.Fatalf("%s: Open succeeded", name)
		}
		_ = c.Close()
	}
}

func TestNew(t *testing.T) {
	for _, cfg := range []client.Config{
		{},
		{Server: "no-port"},
		{Server: "h:1", HandshakeTimeout: -1},
		{Dial: func(context.Context) (net.Conn, error) { return nil, errors.ErrUnsupported }},
	} {
		if _, err := client.New(cfg); err == nil {
			t.Fatalf("%+v accepted", cfg)
		}
	}
	c, err := client.New(client.Config{Server: "h:1"})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}
