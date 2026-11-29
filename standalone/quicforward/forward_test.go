package quicforward_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/broker"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/testkit"
	"github.com/djylb/holepunch/standalone/internal/testworld"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/quicforward"
	"github.com/djylb/holepunch/standalone/quicpath"
	"github.com/djylb/holepunch/standalone/server"
)

func TestMain(m *testing.M) { holepunchtest.VerifyTestMain(m) }

// The host reports the outer request ID even when an incoming dialer starts
// no punch. Expiry of its overall attempt also releases every acquired socket.
func TestIncomingAttemptFailureReport(t *testing.T) {
	reports := make(chan server.TransportReport, 1)
	w := testworld.New(t, testworld.Options{Server: func(c *server.Config) {
		c.OnTransport = func(r server.TransportReport) { reports <- r }
	}})
	host := w.NATHost(nattest.FullCone())
	cfg := quicforward.HostConfig{Targets: []string{"svc.test:80"}, Endpoint: endpointConfig(host)}
	cfg.Endpoint.AttemptTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	served := make(chan error, 1)
	c := w.Client(host, nil)
	go func() { served <- quicforward.Serve(ctx, c, client.Registration{HostID: "office"}, cfg) }()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	ch, err := w.Client(w.NATHost(nattest.FullCone()), nil).Open(ctx, client.OpenRequest{HostID: "office"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ch.Signal.Close() }()
	select {
	case report := <-reports:
		if report.State != proto.TransportFailed || report.SessionID != ch.Info().SessionID {
			t.Fatalf("unexpected failure report %+v", report)
		}
	case <-ctx.Done():
		t.Fatal("missing failure report")
	}
	if host.OpenSockets() != 0 {
		t.Fatalf("%d host sockets open", host.OpenSockets())
	}
}

func endpointConfig(h *nattest.Host) quicpath.EndpointConfig {
	return quicpath.EndpointConfig{Env: holepunch.Env{Net: h}, ALPN: quicforward.ALPN}
}

// TestStreamPolicy: a stream reaches only a target the host lists and the
// session's AccessPolicy allows; the host's first target is the default.
func TestStreamPolicy(t *testing.T) {
	w := testworld.New(t, testworld.Options{Broker: func(c *broker.Config) {
		c.Authorize = func(broker.OpenRequest, broker.HostInfo) (proto.AccessPolicy, error) {
			return proto.AccessPolicy{Targets: []string{"b.test:2"}}, nil
		}
	}})
	targets := &echoTargets{}
	ctx, cancel := context.WithCancel(context.Background())
	hostH := w.NATHost(nattest.FullCone())
	hostC := w.Client(hostH, nil)
	served := make(chan error, 1)
	go func() {
		served <- quicforward.Serve(ctx, hostC, client.Registration{HostID: "office"},
			quicforward.HostConfig{Endpoint: endpointConfig(hostH), Targets: []string{"a.test:1", "B.test:2"}, Dial: targets.dial})
	}()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Logf("serve returned: %v", err)
		}
		targets.wg.Wait()
	}()
	conn := dialForwarder(t, w)
	defer func() { _ = conn.Close() }()
	if conn.QUIC() == nil {
		t.Fatal("no QUIC connection")
	}
	for _, target := range []string{"", "a.test:1", "c.test:3", "bad"} {
		if _, err := quicforward.OpenStream(t.Context(), conn, target); !errors.Is(err, quicforward.ErrRefused) {
			t.Fatalf("target %q: %v", target, err)
		}
	}
	if _, ok := conn.Confirmation(); ok {
		t.Fatal("refused stream confirmed transport")
	}
	st, err := quicforward.OpenStream(t.Context(), conn, "b.test:2")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, ok := conn.Confirmation(); !ok {
		t.Fatal("successful application request returned without transport confirmation")
	}
	roundTrip(t, st, []byte("allowed"))
	if got := targets.addresses(); len(got) != 1 || got[0] != "b.test:2" {
		t.Fatalf("dialed %v", got)
	}
	// Half-close: the echo service ends when the stream's sending side
	// does, and the relay hands the end back.
	if err := st.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	if rest, err := io.ReadAll(st); err != nil || len(rest) != 0 {
		t.Fatalf("after half-close: %q %v", rest, err)
	}
}

func dialForwarder(t *testing.T, w *testworld.World) *quicpath.Direct {
	t.Helper()
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	h := w.NATHost(nattest.FullCone())
	ep, err := quicpath.NewEndpoint(endpointConfig(h))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	c := w.Client(h, nil)
	ch, err := c.Open(t.Context(), client.OpenRequest{HostID: "office"})
	if err != nil {
		t.Fatal(err)
	}
	d, err := ep.Connect(t.Context(), ch.Signal, quicpath.PathOptions{Peer: []byte("office"), ExpectRole: protocol.RoleInitiator})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestTargetUnreachable: a target that cannot be dialed is reported to
// the dialer.
func TestTargetUnreachable(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	hostH := w.NATHost(nattest.FullCone())
	hostC := w.Client(hostH, nil)
	served := make(chan error, 1)
	go func() {
		served <- quicforward.Serve(ctx, hostC, client.Registration{HostID: "office"}, quicforward.HostConfig{
			Endpoint: endpointConfig(hostH), Targets: []string{"a.test:1"},
			Dial: func(context.Context, string) (net.Conn, error) {
				return nil, errors.New("connection refused")
			},
		})
	}()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Logf("serve returned: %v", err)
		}
	}()
	conn := dialForwarder(t, w)
	defer func() { _ = conn.Close() }()
	if _, err := quicforward.OpenStream(t.Context(), conn, ""); !errors.Is(err, quicforward.ErrRefused) || !strings.Contains(err.Error(), "unreachable") {
		t.Fatalf("OpenStream: %v", err)
	}
}

// linkDial wraps a world dialer for a host whose registration link, its
// first stream, goes silent when it dials its second, to join a session:
// nothing the host sends on the link reaches the server from then on. After
// cutLink it refuses to dial, so the host cannot register again.
type linkDial struct {
	dial  func(context.Context) (net.Conn, error)
	mu    sync.Mutex
	conns []net.Conn
	cut   bool
}

func (r *linkDial) Dial(ctx context.Context) (net.Conn, error) {
	r.mu.Lock()
	cut := r.cut
	r.mu.Unlock()
	if cut {
		return nil, errors.New("link cut")
	}
	c, err := r.dial(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	r.conns = append(r.conns, c)
	if len(r.conns) == 2 {
		r.conns[0].(*nattest.PipeConn).Blackhole()
	}
	r.mu.Unlock()
	return c, nil
}

// cutLink breaks the registration link and refuses later dials.
func (r *linkDial) cutLink() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cut = true
	r.conns[0].(*nattest.PipeConn).Cut()
}

// TestReportFailureKeepsQUIC: when the host's registration link is gone, the
// transport report fails, and the QUIC connection serves on regardless.
func TestReportFailureKeepsQUIC(t *testing.T) {
	reports := make(chan server.TransportReport, 4)
	w := testworld.New(t, testworld.Options{Server: func(c *server.Config) {
		c.OnTransport = func(r server.TransportReport) { reports <- r }
	}})
	hostH := w.NATHost(nattest.PortRestricted())
	rd := &linkDial{dial: w.Dial(hostH)}
	stop, cut := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(cut)
		// Once the host joined, losing its link no longer aborts the
		// session; the punch that follows mostly leaves time to cut it, so
		// that the report fails at once. Should this goroutine be late, the
		// report goes into the silenced link and is lost all the same.
		for w.Server.Stats().Joined == 0 {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
		rd.cutLink()
	}()
	defer func() {
		close(stop)
		<-cut
	}()
	r := &forwardRig{w: w, targets: &echoTargets{}, ln: newPipeListener(), hostDone: make(chan error, 1), dialDone: make(chan error, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.hostC = w.Client(hostH, func(c *client.Config) { c.Dial = rd.Dial })
	go func() {
		r.hostDone <- quicforward.Serve(ctx, r.hostC, client.Registration{HostID: "office"},
			quicforward.HostConfig{Endpoint: endpointConfig(hostH), Targets: []string{"svc.test:80"}, Dial: r.targets.dial})
	}()
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
	dialH := w.NATHost(nattest.PortRestricted())
	dialC := w.Client(dialH, nil)
	go func() {
		r.dialDone <- quicforward.Connect(ctx, dialC, quicforward.ConnectConfig{Endpoint: endpointConfig(dialH), Open: client.OpenRequest{HostID: "office"}, Listener: r.ln})
	}()
	t.Cleanup(func() {
		r.stop(t)
		r.targets.wg.Wait()
	})
	c := r.ln.dial(t)
	defer func() { _ = c.Close() }()
	roundTrip(t, c, []byte("still forwarding"))
	select {
	case rep := <-reports:
		t.Fatalf("report reached the server: %+v", rep)
	default:
	}
}

// TestConnectReopens: when the host goes away and comes back, the dialer's
// next local connection opens a new session.
func TestConnectReopens(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	targets := &echoTargets{}
	defer targets.wg.Wait()
	serveHost := func() (*client.Client, chan error) {
		ctx := context.Background()
		hostH := w.NATHost(nattest.FullCone())
		c := w.Client(hostH, nil)
		done := make(chan error, 1)
		go func() {
			done <- quicforward.Serve(ctx, c, client.Registration{HostID: "office"},
				quicforward.HostConfig{Endpoint: endpointConfig(hostH), Targets: []string{"svc.test:80"}, Dial: targets.dial})
		}()
		testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) == 1 })
		return c, done
	}
	host1, done1 := serveHost()
	ln := newPipeListener()
	ctx, cancel := context.WithCancel(context.Background())
	dialH := w.NATHost(nattest.FullCone())
	dialC := w.Client(dialH, nil)
	connected := make(chan error, 1)
	go func() {
		connected <- quicforward.Connect(ctx, dialC,
			quicforward.ConnectConfig{Endpoint: endpointConfig(dialH), Open: client.OpenRequest{HostID: "office"}, Listener: ln})
	}()
	defer func() {
		cancel()
		if err := <-connected; err != nil {
			t.Errorf("Connect: %v", err)
		}
	}()
	c1 := ln.dial(t)
	roundTrip(t, c1, []byte("one"))
	_ = c1.Close()

	if err := host1.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done1; err != nil {
		t.Fatal(err)
	}
	testkit.WaitFor(t, "the host to unregister", func() bool { return len(w.Broker.Snapshot().Hosts) == 0 })
	host2, done2 := serveHost()
	defer func() {
		_ = host2.Close()
		if err := <-done2; err != nil {
			t.Logf("serve returned: %v", err)
		}
	}()
	testkit.WaitFor(t, "a round trip through the new host", func() bool {
		c := ln.dial(t)
		defer func() { _ = c.Close() }()
		return tryRoundTrip(c, []byte("two"))
	})
}

func tryRoundTrip(c net.Conn, payload []byte) bool {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	go func() { _, _ = c.Write(payload) }()
	got := make([]byte, len(payload))
	_, err := io.ReadFull(c, got)
	return err == nil && bytes.Equal(got, payload)
}

// TestConnectUnreachableHost: Connect reports a host it cannot reach at
// once and closes the listener.
func TestConnectUnreachableHost(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	ln := newPipeListener()
	err := quicforward.Connect(context.Background(), w.Client(w.NATHost(nattest.FullCone()), nil),
		quicforward.ConnectConfig{Open: client.OpenRequest{HostID: "nobody"}, Listener: ln})
	var f *proto.Fail
	if !errors.As(err, &f) || f.Code != proto.CodeHostNotFound {
		t.Fatalf("Connect: %v", err)
	}
	select {
	case <-ln.closed:
	default:
		t.Fatal("listener left open")
	}
	if err := quicforward.Connect(context.Background(), nil, quicforward.ConnectConfig{}); err == nil {
		t.Fatal("Connect without listener")
	}
}

func TestHostConfig(t *testing.T) {
	w := testworld.New(t, testworld.Options{})
	c := w.Client(w.NATHost(nattest.FullCone()), nil)
	for _, cfg := range []quicforward.HostConfig{{}, {Targets: []string{"no-port"}}} {
		if err := quicforward.Serve(context.Background(), c, client.Registration{HostID: "office"}, cfg); err == nil {
			t.Fatalf("%+v accepted", cfg)
		}
	}
}
