package quicforward

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/internal/testkit"
	"github.com/djylb/holepunch/standalone/internal/testworld"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/quicpath"
)

func TestStreamFrames(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, streamRequest{Target: "a.test:1"}); err != nil {
		t.Fatal(err)
	}
	var req streamRequest
	if err := readFrame(&buf, &req); err != nil || req.Target != "a.test:1" {
		t.Fatalf("%+v %v", req, err)
	}
	if err := writeFrame(&buf, streamRequest{Target: strings.Repeat("x", maxStreamFrame)}); err == nil {
		t.Fatal("oversized frame written")
	}
	if err := readFrame(bytes.NewReader([]byte{0xff, 0xff}), &req); err == nil {
		t.Fatal("oversized frame read")
	}
	if err := readFrame(bytes.NewReader([]byte{0, 5, '{'}), &req); err == nil {
		t.Fatal("truncated frame read")
	}
	if err := readFrame(bytes.NewReader(nil), &req); err == nil {
		t.Fatal("empty stream read")
	}
	if err := writeFrame(&buf, make(chan int)); err == nil {
		t.Fatal("unencodable value written")
	}
}

func TestResolve(t *testing.T) {
	cfg, err := HostConfig{Targets: []string{"A.test:1", "[::1]:22"}}.normalize()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dial == nil || cfg.DialTimeout != DefaultDialTimeout {
		t.Fatalf("defaults %+v", cfg)
	}
	open := proto.AccessPolicy{}
	only := proto.AccessPolicy{Targets: []string{"[::1]:22"}}
	for _, c := range []struct {
		req    string
		policy proto.AccessPolicy
		want   string
	}{
		{"", open, "a.test:1"},
		{"a.TEST:01", open, "a.test:1"},
		{"[0:0::1]:22", open, "[::1]:22"},
		{"[::1]:22", only, "[::1]:22"},
		{"", only, ""},
		{"b.test:1", open, ""},
		{"nonsense", open, ""},
	} {
		got, err := cfg.resolve(c.req, c.policy)
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%q %v: %q %v", c.req, c.policy, got, err)
		}
	}
}

// FuzzStreamRequest: whatever a dialer writes as a stream's request, the
// host never panics and never resolves a target outside its list.
func FuzzStreamRequest(f *testing.F) {
	var buf bytes.Buffer
	_ = writeFrame(&buf, streamRequest{Target: "a.test:1"})
	f.Add(buf.Bytes())
	f.Add([]byte{0, 2, '{', '}'})
	f.Add([]byte{0xff, 0xff})
	cfg, err := HostConfig{Targets: []string{"a.test:1", "[::1]:22"}}.normalize()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var req streamRequest
		if readFrame(bytes.NewReader(data), &req) != nil {
			return
		}
		target, err := cfg.resolve(req.Target, proto.AccessPolicy{})
		if err == nil && target != "a.test:1" && target != "[::1]:22" {
			t.Fatalf("resolved %q", target)
		}
	})
}

type acceptedPeer struct {
	d   *quicpath.Direct
	ch  *client.Channel
	err error
}

// peers uses a single maintained path and accepts each attempt through a
// standalone registration. Each accepted direct is available to the test.
type peers struct {
	path *quicpath.Path
	host <-chan acceptedPeer
	ctx  context.Context
}

func newPeers(t *testing.T) peers {
	t.Helper()
	w := testworld.New(t, testworld.Options{})
	endpoint := func(h *nattest.Host) *quicpath.Endpoint {
		ep, err := newEndpoint(quicpath.EndpointConfig{Env: holepunch.Env{Net: h}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ep.Close() })
		return ep
	}
	hostH, dialH := w.NATHost(nattest.FullCone()), w.NATHost(nattest.FullCone())
	hostC, dialC := w.Client(hostH, nil), w.Client(dialH, nil)
	he, de := endpoint(hostH), endpoint(dialH)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	served := make(chan struct{})
	acc := make(chan acceptedPeer)
	go func() {
		defer close(served)
		_ = hostC.Serve(ctx, client.Registration{HostID: "office"},
			func(ctx context.Context, ch *client.Channel) {
				d, err := he.Connect(ctx, ch.Signal, quicpath.PathOptions{Peer: ch.Info().DialerPeer, ExpectRole: protocol.RoleResponder})
				select {
				case acc <- acceptedPeer{d, ch, err}:
				case <-ctx.Done():
				}
			})
	}()
	t.Cleanup(func() { cancel(); <-served })
	testkit.WaitFor(t, "the host to register", func() bool { return len(w.Broker.Snapshot().Hosts) != 0 })
	p := de.Maintain(ctx, func(ctx context.Context, a holepunch.AttemptInfo) (holepunch.Signal, error) {
		ch, err := dialC.Open(ctx, client.OpenRequest{HostID: "office", Mode: a.Decided})
		if err != nil {
			return nil, err
		}
		return ch.Signal, nil
	}, quicpath.PathOptions{Peer: []byte("office"), ExpectRole: protocol.RoleInitiator})
	t.Cleanup(func() { _ = p.Close() })
	return peers{p, acc, ctx}
}

func (p peers) next(t *testing.T) (host, dial *quicpath.Direct, ch *client.Channel) {
	t.Helper()
	select {
	case e, ok := <-p.path.Events():
		if !ok || e.Kind != quicpath.Up {
			t.Fatalf("expected Up, got %v (%v), path: %v", e.Kind, e.Err, p.path.Err())
		}
		dial = e.Direct
	case <-p.ctx.Done():
		t.Fatal(p.ctx.Err())
	}
	select {
	case h := <-p.host:
		if h.err != nil {
			t.Fatal(h.err)
		}
		return h.d, dial, h.ch
	case <-p.ctx.Done():
		t.Fatal(p.ctx.Err())
		return nil, nil, nil
	}
}

func TestReplacementDrainsForwardStreams(t *testing.T) {
	p := newPeers(t)
	host, first, _ := p.next(t)
	inUse := &streamsInUse{path: p.path, active: make(map[*quicpath.Direct]int)}
	acquire := func(want *quicpath.Direct) {
		t.Helper()
		d, err := inUse.acquire(p.ctx)
		if d != want || err != nil {
			t.Fatalf("acquire %p, %v; want %p", d, err, want)
		}
	}
	acquire(first)
	acquire(first)
	stream, err := first.QUIC().OpenStreamSync(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	p.path.NetworkChanged()
	_, second, _ := p.next(t)
	inUse.retire(first)
	acquire(second)
	inUse.release(first)
	if _, err := stream.Write([]byte("draining")); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	in, err := host.QUIC().AcceptStream(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	limit, _ := p.ctx.Deadline()
	_ = in.SetReadDeadline(limit)
	body, err := io.ReadAll(io.LimitReader(in, 16))
	if err != nil || string(body) != "draining" {
		t.Fatalf("old relay: %q, %v", body, err)
	}
	inUse.release(first)
	select {
	case <-first.Done():
	case <-p.ctx.Done():
		t.Fatal("superseded direct still open after its last relay")
	}
	inUse.release(second)
	if p.path.Current() != second || second.Err() != nil {
		t.Fatal("idle current direct was retired")
	}
}

// TestOpenStreamUnanswered: a stream the host never answers marks the
// connection as dead (unanswered), a stream the host's stream limit does
// not grant yet does not; and the end of ctx ends the wait for either.
func TestOpenStreamUnanswered(t *testing.T) {
	_, dial, _ := newPeers(t).next(t)
	open := func() (unanswered bool, d time.Duration, err error) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, unanswered, err = openStream(ctx, dial, "")
		return unanswered, time.Since(start), err
	}
	if unanswered, d, err := open(); !unanswered || !errors.Is(err, context.DeadlineExceeded) || d > 5*time.Second {
		t.Fatalf("no answer: unanswered %v, %v after %v", unanswered, err, d)
	}
	for i := 0; ; i++ {
		if _, err := dial.QUIC().OpenStream(); err != nil {
			break
		}
		if i > 1<<16 {
			t.Fatal("no stream limit")
		}
	}
	if unanswered, d, err := open(); unanswered || !errors.Is(err, context.DeadlineExceeded) || d > 5*time.Second {
		t.Fatalf("stream limit: unanswered %v, %v after %v", unanswered, err, d)
	}
}

// A wrong receipt leaves the next stream responsible for supplying proof.
// Once the host sees the correct receipt, new streams skip that exchange.
func TestStreamReceipt(t *testing.T) {
	host, dial, ch := newPeers(t).next(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	g := life.New(ctx)
	defer func() { _ = g.Close(time.Second) }()
	for i := range 3 {
		up, down := net.Pipe()
		cfg, err := (HostConfig{Targets: []string{netip.AddrPortFrom(netip.IPv4Unspecified().Next(), 7).String()}, Dial: func(context.Context, string) (net.Conn, error) { return up, nil }}).normalize()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			st, err := host.QUIC().AcceptStream(ctx)
			if err == nil {
				serveStream(ctx, g, host, ch, st, proto.AccessPolicy{}, cfg)
			}
			done <- err
		}()
		st, err := dial.QUIC().OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(st, streamRequest{}); err != nil {
			t.Fatal(err)
		}
		var ans streamAnswer
		if err := readFrame(st, &ans); err != nil {
			t.Fatal(err)
		}
		if !ans.Connected || (ans.Challenge != "") != (i < 2) {
			t.Fatalf("stream %d answer %+v", i, ans)
		}
		if i < 2 {
			receipt := ans.Challenge
			if i == 0 {
				receipt = "wrong"
			}
			if err := writeFrame(st, receipt); err != nil {
				t.Fatal(err)
			}
		}
		_ = st.Close()
		_ = down.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("stream setup failed to finish")
		}
		if _, ok := host.Confirmation(); ok != (i != 0) {
			t.Fatalf("unexpected confirmation after stream %d", i)
		}
	}
}

type relayFailureConn struct {
	net.Conn
	closes       atomic.Int32
	panicOnClose bool
}

func (*relayFailureConn) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (c *relayFailureConn) Close() error {
	c.closes.Add(1)
	if c.panicOnClose {
		panic("close")
	}
	return nil
}

func TestRelayCleanup(t *testing.T) {
	for _, panics := range []bool{false, true} {
		g := life.New(t.Context())
		a, b := &relayFailureConn{panicOnClose: panics}, new(relayFailureConn)
		local := &relayEnd{conn: a}
		g.Own("local", local)
		pe := life.Safe("relay", func() { relay(g, local, b) })
		local.release(g)
		_ = g.Close(time.Second)
		if pe != nil || a.closes.Load() != 1 || b.closes.Load() != 1 || g.Leaked() != 0 {
			t.Errorf("panic on close=%v: recovered %v, closes %d/%d, leaked %d", panics, pe, a.closes.Load(), b.closes.Load(), g.Leaked())
		}
	}
}
