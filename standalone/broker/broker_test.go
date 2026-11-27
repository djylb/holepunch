package broker

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/timeshim"
)

func TestMain(m *testing.M) { holepunchtest.VerifyTestMain(m) }

// signal is a broker.Signal that records what the broker tells the host.
type signal struct {
	mu       sync.Mutex
	incoming []proto.Incoming
	revoked  int
	err      error
	panics   bool
}

func (s *signal) Notify(_ context.Context, in proto.Incoming) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panics {
		panic("notify boom")
	}
	if s.err != nil {
		return s.err
	}
	s.incoming = append(s.incoming, in)
	return nil
}

func (s *signal) Revoke() {
	s.mu.Lock()
	s.revoked++
	s.mu.Unlock()
}

func (s *signal) last(t *testing.T) proto.Incoming {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.incoming) == 0 {
		t.Fatal("no incoming")
	}
	return s.incoming[len(s.incoming)-1]
}

func (s *signal) revocations() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked
}

type completed struct {
	id  string
	err error
}

type rig struct {
	b       *Broker
	results chan completed
}

func newRig(t *testing.T, mutate func(*Config)) *rig {
	t.Helper()
	r := &rig{results: make(chan completed, 1)}
	cfg := Config{
		Host:     coord.HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll()},
		OnResult: func(id string, _ coord.PairResult, err error) { r.results <- completed{id, err} },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.b = b
	t.Cleanup(func() { _ = b.Close() })
	return r
}

func (r *rig) result(t *testing.T) completed {
	t.Helper()
	select {
	case res := <-r.results:
		return res
	case <-time.After(5 * time.Second):
		t.Fatal("no pair result")
		return completed{}
	}
}

func (r *rig) register(t *testing.T, id string) (*Host, *signal) {
	t.Helper()
	sig := &signal{}
	h, err := r.b.Register(Registration{HostID: id, Metadata: map[string]string{"os": "linux"}}, sig)
	if err != nil {
		t.Fatal(err)
	}
	return h, sig
}

// TestOpenJoinPair matches the two inbound signals, binds their identities and
// reports completion under the broker request ID.
func TestOpenJoinPair(t *testing.T) {
	identity := holepunch.PeerID{0, 0xff, 2}
	admitted := make(chan [2]holepunch.PeerID, 1)
	r := newRig(t, func(c *Config) {
		c.Host.Policy = holepunch.PolicyFuncs{Pair: func(_ context.Context, a, b holepunch.PeerID) error {
			admitted <- [2]holepunch.PeerID{a, b}
			return nil
		}}
		c.Authorize = func(req OpenRequest, h HostInfo) (proto.AccessPolicy, error) {
			if h.HostID != "office" || h.Metadata["os"] != "linux" || req.DialerID != "laptop" {
				return proto.AccessPolicy{}, errors.New("unexpected request")
			}
			req.Peer[1] = 0x42 // policy owns the ID it receives
			return proto.AccessPolicy{Targets: []string{"DB.internal:5432"}}, nil
		}
	})
	h, sig := r.register(t, "office")
	s, err := r.b.Open(OpenRequest{HostID: "office", DialerID: "laptop", Metadata: map[string]string{"user": "ann"}, Peer: identity})
	if err != nil {
		t.Fatal(err)
	}
	info := s.Info()
	if info.SessionID != s.ID() || info.HostID != "office" || info.DialerID != "laptop" ||
		info.HostMetadata["os"] != "linux" || info.DialerMetadata["user"] != "ann" ||
		len(info.Policy.Targets) != 1 || info.Policy.Targets[0] != "db.internal:5432" {
		t.Fatalf("info %+v", info)
	}
	if !bytes.Equal(info.DialerPeer, identity) {
		t.Fatal("request identity lost")
	}
	identity[1] = 0
	info.DialerPeer[1] = 0
	info.HostMetadata["os"] = "changed"
	if s.Info().HostMetadata["os"] != "linux" {
		t.Fatal("Info shares its maps")
	}
	in := sig.last(t)
	if in.SessionID != s.ID() || in.Ticket == "" || in.DialerID != "laptop" || in.DialerMetadata["user"] != "ann" {
		t.Fatalf("incoming %+v", in)
	}
	if snap := r.b.Snapshot(); snap.Sessions != 1 || snap.Pending != 1 || len(snap.Hosts) != 1 || snap.Hosts[0].Sessions != 1 {
		t.Fatalf("snapshot %+v", snap)
	}
	if h.Info().Sessions != 1 || h.ID() != "office" || h.Credential() == "" {
		t.Fatalf("host %+v", h.Info())
	}

	if _, err := r.b.Join(s.ID(), in.Ticket+"x"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("wrong ticket: %v", err)
	}
	if _, err := r.b.Join("nope", in.Ticket); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("unknown session: %v", err)
	}
	js, err := r.b.Join(s.ID(), in.Ticket)
	if err != nil || js != s {
		t.Fatalf("join: %v", err)
	}
	if _, err := r.b.Join(s.ID(), in.Ticket); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("second join: %v", err)
	}
	if snap := r.b.Snapshot(); snap.Pending != 1 {
		t.Fatalf("join ticket prematurely released reservation: %+v", snap)
	}

	dial, a := holepunchtest.SignalPair()
	host, b := holepunchtest.SignalPair()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	if err := s.Offer(protocol.RoleInitiator, dial); err != nil {
		t.Fatal(err)
	}
	select {
	case <-admitted:
		t.Fatal("Host.Pair ran before both signals arrived")
	default:
	}
	if err := js.Offer(protocol.RoleResponder, host); err != nil {
		t.Fatal(err)
	}
	select {
	case ids := <-admitted:
		if !bytes.Equal(ids[0], []byte{0, 0xff, 2}) || string(ids[1]) != "office" {
			t.Fatal("incorrect pair identity")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Host.Pair did not authorize matched streams")
	}
	_ = a.Close()
	_ = b.Close()
	res := r.result(t)
	if res.id != s.ID() || res.err == nil {
		t.Fatalf("result %+v", res)
	}
	if snap := r.b.Snapshot(); snap.Sessions != 0 || snap.Hosts[0].Sessions != 0 {
		t.Fatalf("session not forgotten: %+v", snap)
	}
	if _, err := r.b.Join(s.ID(), in.Ticket); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("join after the end: %v", err)
	}
}

// TestOfferAfterClose: once the broker is closed, Offer refuses and still
// takes the stream: it is closed, never left to the caller.
func TestOfferAfterClose(t *testing.T) {
	r := newRig(t, nil)
	r.register(t, "office")
	s, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}
	waiting, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	if err := s.Offer(protocol.RoleInitiator, holepunch.StreamSignal(waiting)); err != nil {
		t.Fatal(err)
	}
	if err := r.b.Close(); err != nil {
		t.Fatal(err)
	}
	assertClosed(t, peer)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if err := s.Offer(protocol.RoleInitiator, holepunch.StreamSignal(a)); err == nil {
		t.Fatal("offer after close accepted")
	}
	assertClosed(t, b)
	if _, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")}); !errors.Is(err, ErrClosed) {
		t.Fatalf("open after close: %v", err)
	}
	if _, err := r.b.Register(Registration{HostID: "x"}, &signal{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("register after close: %v", err)
	}
}

// assertClosed checks that the far end of c was closed: a read fails at
// once.
func assertClosed(t *testing.T, far net.Conn) {
	t.Helper()
	_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := far.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("stream left open: %v", err)
	}
}

// TestDuplicateOffer checks ownership of an extra stream for a role.
func TestDuplicateOffer(t *testing.T) {
	r := newRig(t, nil)
	r.register(t, "office")
	s, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}
	first, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	if err := s.Offer(protocol.RoleInitiator, holepunch.StreamSignal(first)); err != nil {
		t.Fatal(err)
	}
	extra, far := net.Pipe()
	defer func() { _ = far.Close() }()
	if err := s.Offer(protocol.RoleInitiator, holepunch.StreamSignal(extra)); err == nil {
		t.Fatal("duplicate offer accepted")
	}
	assertClosed(t, far)
	s.Cancel()
	assertClosed(t, peer)
}

// TestTakeover: a live host ID is taken over only with its credential; the
// old registration is revoked and its unjoined sessions aborted, while a
// request with a consumed ticket but missing streams also expires.
func TestTakeover(t *testing.T) {
	r := newRig(t, nil)
	old, oldSig := r.register(t, "office")
	joined, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Join(joined.ID(), oldSig.last(t).Ticket); err != nil {
		t.Fatal(err)
	}
	pending, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}

	for _, cred := range []string{"", "wrong", old.Credential() + "x"} {
		if _, err := r.b.Register(Registration{HostID: "office", Credential: cred}, &signal{}); !errors.Is(err, ErrHostExists) {
			t.Fatalf("credential %q: %v", cred, err)
		}
	}
	newSig := &signal{}
	nh, err := r.b.Register(Registration{HostID: "office", Credential: old.Credential()}, newSig)
	if err != nil {
		t.Fatal(err)
	}
	if nh.Credential() == old.Credential() {
		t.Fatal("credential not renewed")
	}
	if oldSig.revocations() != 1 {
		t.Fatal("old link not revoked")
	}
	if joined.ID() == pending.ID() {
		t.Fatal("duplicate request IDs")
	}
	if _, err := r.b.Join(pending.ID(), oldSig.last(t).Ticket); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("old ticket remains usable: %v", err)
	}
	old.Close() // the old link ends later: the new registration stays
	if snap := r.b.Snapshot(); len(snap.Hosts) != 1 || snap.Sessions != 0 {
		t.Fatalf("snapshot %+v", snap)
	}
	s, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}
	if newSig.last(t).SessionID != s.ID() {
		t.Fatal("open did not reach the new link")
	}
}

// TestHostClose: a host whose link ends is unregistered and its unjoined
// sessions are aborted at once rather than at the bind deadline.
func TestHostClose(t *testing.T) {
	r := newRig(t, nil)
	h, sig := r.register(t, "office")
	s, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil {
		t.Fatal(err)
	}
	first, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	if err := s.Offer(protocol.RoleInitiator, holepunch.StreamSignal(first)); err != nil {
		t.Fatal(err)
	}
	h.Close()
	h.Close()
	assertClosed(t, peer)
	if _, err := r.b.Join(s.ID(), sig.last(t).Ticket); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("join after host close: %v", err)
	}
	if _, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")}); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("open: %v", err)
	}
	if sig.revocations() != 0 {
		t.Fatal("a host closed by its owner is not revoked")
	}
	// The ID is free again, without a credential.
	r.register(t, "office")
}

// TestNotifyFailure: a host that cannot be told fails the open and the
// session is aborted and forgotten.
func TestNotifyFailure(t *testing.T) {
	for name, sig := range map[string]*signal{
		"error":         {err: errors.New("link down")},
		"panic":         {panics: true},
		"panicky error": {err: panickyError{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			if _, err := r.b.Register(Registration{HostID: "office"}, sig); err != nil {
				t.Fatal(err)
			}
			_, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
			if !errors.Is(err, ErrHostNotFound) || life.IsPanic(err) != (name != "error") {
				t.Fatalf("open: %v", err)
			}
			if snap := r.b.Snapshot(); snap.Sessions != 0 {
				t.Fatalf("snapshot %+v", snap)
			}
		})
	}
}

// panickyError is an error whose Error panics with itself: even fmt, which
// recovers one panic in Error, panics again on it.
type panickyError struct{}

func (e panickyError) Error() string { panic(e) }

func TestAuthorize(t *testing.T) {
	cases := []struct {
		name string
		fn   func(OpenRequest, HostInfo) (proto.AccessPolicy, error)
		want error
	}{
		{"refused", func(OpenRequest, HostInfo) (proto.AccessPolicy, error) { return proto.AccessPolicy{}, errors.New("no") }, ErrRefused},
		{"panic", func(OpenRequest, HostInfo) (proto.AccessPolicy, error) { panic("boom") }, ErrRefused},
		{"panicky error", func(OpenRequest, HostInfo) (proto.AccessPolicy, error) { return proto.AccessPolicy{}, panickyError{} }, ErrRefused},
		{"bad target", func(OpenRequest, HostInfo) (proto.AccessPolicy, error) {
			return proto.AccessPolicy{Targets: []string{"nope"}}, nil
		}, nil},
		{"too many", func(OpenRequest, HostInfo) (proto.AccessPolicy, error) {
			return proto.AccessPolicy{Targets: make([]string, proto.MaxTargets+1)}, nil
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, func(cfg *Config) { cfg.Authorize = c.fn })
			r.register(t, "office")
			_, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
			if err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("open: %v", err)
			}
			if snap := r.b.Snapshot(); snap.Sessions != 0 {
				t.Fatal("refused open left a session")
			}
		})
	}
	r := newRig(t, func(cfg *Config) {
		cfg.Authorize = func(OpenRequest, HostInfo) (proto.AccessPolicy, error) {
			return proto.AccessPolicy{Targets: []string{}}, nil
		}
	})
	r.register(t, "office")
	s, err := r.b.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
	if err != nil || s.Info().Policy.Targets != nil {
		t.Fatalf("empty policy: %v %+v", err, s)
	}
}

func TestRequestValidation(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxHosts = 1 })
	if _, err := r.b.Register(Registration{HostID: "bad id"}, &signal{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := r.b.Register(Registration{HostID: "h"}, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil signal: %v", err)
	}
	var nilSig *signal
	if _, err := r.b.Register(Registration{HostID: "h"}, nilSig); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("typed nil signal: %v", err)
	}
	r.register(t, "h1")
	if _, err := r.b.Register(Registration{HostID: "h2"}, &signal{}); !errors.Is(err, ErrRegistryFull) {
		t.Fatalf("full: %v", err)
	}
	for _, req := range []OpenRequest{{HostID: "", Peer: []byte("dialer")}, {HostID: "h1", DialerID: "bad id", Peer: []byte("dialer")}, {HostID: "h1"}} {
		if _, err := r.b.Open(req); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%+v: %v", req, err)
		}
	}
	if _, err := r.b.Open(OpenRequest{HostID: "h2", Peer: []byte("dialer")}); !errors.Is(err, ErrHostNotFound) {
		t.Fatalf("unknown host: %v", err)
	}
}

func TestPendingLimitAndExpiry(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(100, 0))
	const timeout = time.Minute
	r := newRig(t, func(c *Config) { c.Host.Env.Clock = clk; c.MaxPending = 1; c.JoinTimeout = timeout })
	_, link := r.register(t, "office")
	req := OpenRequest{HostID: "office", Peer: []byte("caller")}
	first, err := r.b.Open(req)
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	if err := first.Offer(protocol.RoleInitiator, holepunch.StreamSignal(a)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Join(first.ID(), link.last(t).Ticket); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Open(req); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("pending limit: %v", err)
	}
	clk.Advance(timeout)
	assertClosed(t, b)
	if snap := r.b.Snapshot(); snap.Sessions != 0 || snap.Pending != 0 {
		t.Fatalf("expired request retained: %+v", snap)
	}
	late, far := net.Pipe()
	defer func() { _ = far.Close() }()
	if err := first.Offer(protocol.RoleResponder, holepunch.StreamSignal(late)); err == nil {
		t.Fatal("late responder accepted")
	}
	assertClosed(t, far)
	next, err := r.b.Open(req)
	if err != nil || next.ID() == first.ID() {
		t.Fatalf("next open did not reuse capacity: %v", err)
	}
}

// A dialer cannot bypass the rendezvous cap by stalling its authorization
// callback. Time awaiting authorization counts against the same join budget.
func TestPendingAdmissionDuringAuthorization(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(100, 0))
	entered, unblock := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(unblock) })
	r := newRig(t, func(c *Config) {
		c.Host.Env.Clock = clk
		c.MaxPending = 1
		c.JoinTimeout = time.Minute
		c.Authorize = func(OpenRequest, HostInfo) (proto.AccessPolicy, error) {
			select {
			case <-entered:
				return proto.AccessPolicy{}, errors.New("second authorization admitted")
			default:
				close(entered)
			}
			<-unblock
			return proto.AccessPolicy{}, nil
		}
	})
	_, host := r.register(t, "office")
	req := OpenRequest{HostID: "office", Peer: []byte("dialer")}
	done := make(chan error, 1)
	go func() { _, err := r.b.Open(req); done <- err }()
	defer release()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("authorization did not start")
	}
	if _, err := r.b.Open(req); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("pending reservation: %v", err)
	}
	clk.Advance(time.Minute)
	release()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expired open: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("expired open did not finish")
	}
	host.mu.Lock()
	defer host.mu.Unlock()
	if len(host.incoming) != 0 {
		t.Fatal("expired authorization created a ticket")
	}
}

// waitingLink has received its registration but cannot send Incoming yet.
type waitingLink struct {
	signal
	entered chan struct{}
}

func (l *waitingLink) Notify(ctx context.Context, _ proto.Incoming) error {
	close(l.entered)
	<-ctx.Done()
	return context.Cause(ctx)
}

func TestPendingExpiryInterruptsNotify(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(100, 0))
	r := newRig(t, func(c *Config) { c.Host.Env.Clock = clk; c.JoinTimeout = time.Minute; c.MaxPending = 1 })
	host := &waitingLink{entered: make(chan struct{})}
	if _, err := r.b.Register(Registration{HostID: "office"}, host); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	req := OpenRequest{HostID: "office", Peer: []byte("caller")}
	go func() { _, err := r.b.Open(req); done <- err }()
	select {
	case <-host.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not reach the registration link")
	}
	if _, err := r.b.Open(req); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("pending writer lost its reservation: %v", err)
	}
	clk.Advance(time.Minute)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expired request accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("request timer did not interrupt Notify")
	}
	if snap := r.b.Snapshot(); snap.Pending != 0 || snap.Sessions != 0 {
		t.Fatalf("expired notice retained: %+v", snap)
	}
}
func TestNew(t *testing.T) {
	if _, err := New(t.Context(), Config{MaxHosts: -1, Host: coord.HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll()}}); err == nil {
		t.Fatal("negative MaxHosts accepted")
	}
	if _, err := New(t.Context(), Config{}); err == nil {
		t.Fatal("missing host policy accepted")
	}
}

// TestCloseRevokesAndIsIdempotent: Close revokes every host link once and
// returns the same result to every caller.
func TestCloseRevokesAndIsIdempotent(t *testing.T) {
	r := newRig(t, nil)
	_, s1 := r.register(t, "a")
	h2, s2 := r.register(t, "b")
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := r.b.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if s1.revocations() != 1 || s2.revocations() != 1 {
		t.Fatalf("revocations %d %d", s1.revocations(), s2.revocations())
	}
	h2.Close()
	if snap := r.b.Snapshot(); len(snap.Hosts) != 0 {
		t.Fatalf("hosts after close: %+v", snap.Hosts)
	}
}

func TestSnapshotSorted(t *testing.T) {
	r := newRig(t, nil)
	for _, id := range []string{"c", "a", "b"} {
		r.register(t, id)
	}
	snap := r.b.Snapshot()
	if len(snap.Hosts) != 3 || snap.Hosts[0].HostID != "a" || snap.Hosts[2].HostID != "c" {
		t.Fatalf("%+v", snap.Hosts)
	}
}

func TestSecret(t *testing.T) {
	text, sum := newSecret()
	other, _ := newSecret()
	if text == other || len(text) < 20 {
		t.Fatalf("secrets %q %q", text, other)
	}
	if !sum.matches(text) || sum.matches(other) || sum.matches("") || sum.matches(text+text) {
		t.Fatal("matches")
	}
}

// BenchmarkMatch: one dialer matched with a registered host, joined and
// canceled before both streams arrive.
func BenchmarkMatch(b *testing.B) {
	bk, err := New(b.Context(), Config{Host: coord.HostConfig{NoObserver: true, Policy: holepunchtest.AllowAll()}})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = bk.Close() }()
	sig := &signal{}
	if _, err := bk.Register(Registration{HostID: "office"}, sig); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		s, err := bk.Open(OpenRequest{HostID: "office", Peer: []byte("dialer")})
		if err != nil {
			b.Fatal(err)
		}
		sig.mu.Lock()
		in := sig.incoming[len(sig.incoming)-1]
		sig.incoming = sig.incoming[:0]
		sig.mu.Unlock()
		if _, err := bk.Join(in.SessionID, in.Ticket); err != nil {
			b.Fatal(err)
		}
		s.Cancel()
	}
}
