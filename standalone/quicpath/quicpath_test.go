package quicpath_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/quicpath"
)

func TestConnectAcrossNAT(t *testing.T) {
	t.Parallel()
	for name, stream := range map[string][2]bool{"messages": {}, "streams": {true, true}, "mixed": {true, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, false, nil)
			r.stream = stream
			for i := range 2 {
				r.opt[i].VerifyPeer = func(peer holepunch.PeerID, pin [32]byte) error {
					if pin != r.ep[1-i].LocalPin() || !bytes.Equal(peer, r.opt[i].Peer) {
						return errors.New("unexpected peer association")
					}
					clear(peer)
					return nil
				}
			}
			d := r.mustConnect(t)
			for i, c := range d {
				r.checkPeer(t, i, c)
				at, ok := c.Confirmation()
				if !at.IsZero() || ok {
					t.Fatal("confirmed before application exchange")
				}
				if r.opt[i].Peer[0] != 0xff {
					t.Fatal("peer slice escaped into VerifyPeer")
				}
			}
			exchange(t, r.ctx, d[0], d[1])
			if !d[0].Confirm() || d[0].Confirm() {
				t.Fatal("Confirm did not record exactly one application exchange")
			}
			at, ok := d[0].Confirmation()
			if at.IsZero() || !ok {
				t.Fatal("confirmation time missing")
			}
			diag := d[0].Diagnostics()
			if len(diag.Timeline) == 0 || len(diag.Rounds) == 0 || diag.Path == nil || diag.Counters.RxVerified == 0 {
				t.Fatalf("incomplete diagnostics: %+v", diag)
			}
			diag.Path.Remote = netip.AddrPort{}
			diag.Timeline[0].Event = ""
			diag.Counters.Drops["user"] = 1
			for range 2 {
				if err := d[0].Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := d[0].Err(); !errors.Is(err, holepunch.ErrClosed) {
				t.Fatal(err)
			}
			if err := waitDead(t, r.ctx, d[1]); !errors.Is(err, quicpath.ErrPeerClosed) {
				t.Fatal(err)
			}
			snapshot := d[0].Diagnostics()
			if stamp, confirmed := d[0].Confirmation(); stamp != at || !confirmed || d[0].Confirm() {
				t.Fatal("unstable confirmation after Close")
			}
			if !snapshot.Path.Remote.IsValid() || snapshot.Timeline[0].Event == "" || snapshot.Counters.Drops["user"] != 0 {
				t.Fatal("diagnostics escaped by reference")
			}
			if r.hosts[0].OpenSockets() != 0 {
				t.Fatal("Connect's private transport set still owns a socket")
			}
		})
	}
}

func TestMaintainedGenerations(t *testing.T) {
	r := newRig(t, false, nil)
	starts := make(chan protocol.PunchStart, 4)
	r.frame[0] = func(m protocol.Message) {
		if s, ok := m.(*protocol.PunchStart); ok {
			starts <- *s
		}
	}
	open, peers := r.incoming()
	path := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	defer func() { _ = path.Close() }()
	up := func(n uint64) (*quicpath.Direct, *quicpath.Direct, protocol.PunchStart) {
		t.Helper()
		ev := wantEvent(t, r, path, quicpath.Up, n)
		peer := receive(t, r.ctx, peers)
		if peer.err != nil {
			t.Fatal(peer.err)
		}
		wait, err := path.Wait(r.ctx)
		snap := path.State()
		if err != nil || ev.Direct == nil || wait != ev.Direct || snap.Current != wait || path.Current() != wait || snap.Generation != n {
			t.Fatalf("Up %d, Wait %v, State %+v", n, err, snap)
		}
		r.checkPeer(t, 0, ev.Direct)
		exchange(t, r.ctx, ev.Direct, peer.value)
		return ev.Direct, peer.value, receive(t, r.ctx, starts)
	}
	first, peer1, s1 := up(1)
	path.NetworkChanged()
	second, peer2, s2 := up(2)
	if s1.Token == s2.Token || s1.Wire.RouteID == s2.Wire.RouteID || s1.SessionID == s2.SessionID {
		t.Fatal("replacement reused session credentials")
	}
	checkSessionIsolation(t, s1, s2)
	if !first.Confirm() || first.Confirm() {
		t.Fatal("first evidence on the draining generation lost")
	}
	exchange(t, r.ctx, first, peer1)
	path.NetworkChanged()
	blocked := wantEvent(t, r, path, quicpath.Blocked, 2)
	if !errors.Is(blocked.Err, quicpath.ErrGenerationsBusy) || !path.State().Blocked || path.State().BlockedCount != 1 {
		t.Fatalf("Blocked: %+v", path.State())
	}
	for range 8 {
		path.NetworkChanged()
	}
	exchange(t, r.ctx, second, peer2)
	reason := errors.New("application rejected the old direct")
	first.Reject(reason)
	down := wantEvent(t, r, path, quicpath.Down, 1)
	if !errors.Is(down.Err, reason) || !errors.Is(first.Err(), reason) || path.State().Failures != 0 {
		t.Fatal("old Reject changed current generation accounting")
	}
	third, _, s3 := up(3)
	if s2.Token == s3.Token || s2.Wire.RouteID == s3.Wire.RouteID || s2.SessionID == s3.SessionID {
		t.Fatal("rebuild reused the previous pair")
	}
	exchange(t, r.ctx, second, peer2)
	path.NetworkChanged()
	wantEvent(t, r, path, quicpath.Blocked, 3)
	revoked := errors.New("authorization withdrawn")
	path.Revoke(revoked)
	for _, c := range []*quicpath.Direct{second, third} {
		select {
		case <-c.Done():
		default:
			t.Fatal("Revoke returned before a Direct closed")
		}
	}
	if _, err := path.Wait(r.ctx); !errors.Is(err, revoked) || !errors.Is(err, holepunch.ErrDenied) {
		t.Fatalf("Wait after Revoke: %v", err)
	}
	if err := path.Close(); err != nil {
		t.Fatal(err)
	}
	if !path.State().Closed || path.Current() != nil || !errors.Is(path.Err(), revoked) || !errors.Is(path.Err(), holepunch.ErrDenied) {
		t.Fatalf("state after Revoke: %+v", path.State())
	}
	if path.State().BlockedCount != 2 {
		t.Fatalf("coalesced changes: %+v", path.State())
	}
}

func TestTwoMaintainersOpenFromQueues(t *testing.T) {
	r := newRig(t, false, nil)
	r.stream = [2]bool{false, true}
	sigs, pair := r.pair()
	var paths [2]*quicpath.Path
	for i := range sigs {
		queue := make(chan holepunch.Signal, 1)
		queue <- sigs[i]
		paths[i] = r.ep[i].Maintain(r.ctx, func(ctx context.Context, _ holepunch.AttemptInfo) (holepunch.Signal, error) {
			select {
			case sig := <-queue:
				return sig, nil
			case <-ctx.Done():
				return nil, context.Cause(ctx)
			}
		}, r.opt[i])
		t.Cleanup(func() { _ = paths[i].Close() })
	}
	a := wantEvent(t, r, paths[0], quicpath.Up, 1).Direct
	b := wantEvent(t, r, paths[1], quicpath.Up, 1).Direct
	exchange(t, r.ctx, a, b)
	if ret := receive(t, r.ctx, pair); ret.err != nil {
		t.Fatal(ret.err)
	}
}

func TestNetworkChangeBeforeDelivery(t *testing.T) {
	for _, stage := range []string{"policy", "factory", "handshake"} {
		t.Run(stage, func(t *testing.T) {
			entered, resume := make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			gate := sync.OnceFunc(func() {
				close(entered)
				<-resume
			})
			r := newRig(t, false, func(side int, cfg *quicpath.EndpointConfig) {
				if side == 0 && stage == "policy" {
					cfg.Policy = holepunch.PolicyFuncs{Attempt: func(context.Context, holepunch.AttemptInfo) (holepunch.AttemptDecision, error) {
						gate()
						return holepunch.AttemptDecision{}, nil
					}}
				}
			})
			if stage == "handshake" {
				r.opt[0].VerifyPeer = func(holepunch.PeerID, [32]byte) error { gate(); return nil }
			}
			stale, other := holepunchtest.SignalPair()
			t.Cleanup(func() { _ = stale.Close(); _ = other.Close() })
			first, _ := r.incoming()
			replacement, peers := r.incoming()
			var opens atomic.Int32
			path := r.ep[0].Maintain(r.ctx, func(ctx context.Context, info holepunch.AttemptInfo) (holepunch.Signal, error) {
				opens.Add(1)
				if info.Number == 1 {
					if stage == "factory" {
						gate()
						return stale, nil // a late successful return still transfers ownership
					}
					return first(ctx, info)
				}
				return replacement(ctx, info)
			}, r.opt[0])
			t.Cleanup(func() { release(); _ = path.Close() })
			select {
			case <-entered:
			case <-r.ctx.Done():
				t.Fatal("first attempt did not reach", stage)
			}
			for range 3 {
				path.NetworkChanged()
			}
			if s := path.State(); s.Current != nil || s.Generation != 0 {
				t.Fatalf("published before %s completed: %+v", stage, s)
			}
			release()
			d := wantEvent(t, r, path, quicpath.Up, 2).Direct
			peer := receive(t, r.ctx, peers)
			if peer.err != nil {
				t.Fatal(peer.err)
			}
			exchange(t, r.ctx, d, peer.value)
			wantOpens := int32(2)
			if stage == "policy" {
				wantOpens = 1
			}
			if opens.Load() != wantOpens || path.State().Failures != 0 {
				t.Fatalf("after %s: %d opens, state %+v", stage, opens.Load(), path.State())
			}
			if stage == "factory" {
				if _, err := other.Recv(r.ctx); !errors.Is(err, io.EOF) {
					t.Fatalf("stale signal still owned after replacement: %v", err)
				}
			}
		})
	}
}

func TestRecoverVanishedSocket(t *testing.T) {
	r := newRig(t, false, func(_ int, cfg *quicpath.EndpointConfig) {
		cfg.QUIC = &quic.Config{MaxIdleTimeout: 500 * time.Millisecond, KeepAlivePeriod: 100 * time.Millisecond}
	})
	open, peers := r.incoming()
	path := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	defer func() { _ = path.Close() }()
	old := wantEvent(t, r, path, quicpath.Up, 1).Direct
	peer := receive(t, r.ctx, peers)
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	exchange(t, r.ctx, old, peer.value)
	r.hosts[1].Crash()
	down := wantEvent(t, r, path, quicpath.Down, 1)
	if !errors.Is(down.Err, quicpath.ErrIdleTimeout) {
		t.Fatalf("idle path: %v", down.Err)
	}
	wantEvent(t, r, path, quicpath.Retrying, 1)
	path.NetworkChanged()
	d := wantEvent(t, r, path, quicpath.Up, 2).Direct
	peer = receive(t, r.ctx, peers)
	if peer.err != nil {
		t.Fatal(peer.err)
	}
	exchange(t, r.ctx, d, peer.value)
	if d.Diagnostics().SessionID == old.Diagnostics().SessionID {
		t.Fatal("reused dead session")
	}
}

func TestAuthenticatedDelivery(t *testing.T) {
	t.Parallel()
	rejected := errors.New("pin absent from application registry")
	for _, tc := range []struct {
		name                  string
		side                  int
		declaration           *string
		panicHook, substitute bool
	}{
		{name: "initiator compares bad certificate", declaration: new("sha256:" + strings.Repeat("0", 64))},
		{name: "responder compares bad certificate", side: 1, declaration: new("sha256:" + strings.Repeat("0", 64))},
		{name: "missing declaration", declaration: new("")},
		{name: "malformed declaration", declaration: new("sha256:broken")},
		{name: "valid substitute rejected by initiator", substitute: true},
		{name: "valid substitute rejected by responder", side: 1, substitute: true},
		{name: "verifier panic", panicHook: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRig(t, false, nil)
			side := tc.side
			var checked atomic.Int32
			if tc.declaration != nil {
				r.frame[side] = func(m protocol.Message) {
					if s, ok := m.(*protocol.ProbeSummary); ok {
						s.Transport.PeerData = []byte(*tc.declaration)
					}
				}
			}
			// In the substitution cases the entire other endpoint (certificate
			// and declaration) is valid but differs from a trusted identity.
			trusted := r.ep[1-side].LocalPin()
			if tc.substitute {
				original, err := quicpath.NewEndpoint(quicpath.EndpointConfig{})
				if err != nil {
					t.Fatal(err)
				}
				trusted = original.LocalPin()
				_ = original.Close()
			}
			r.opt[side].VerifyPeer = func(id holepunch.PeerID, pin [32]byte) error {
				checked.Add(1)
				if tc.panicHook {
					panic("verification unavailable")
				}
				if !bytes.Equal(id, r.opt[side].Peer) || pin != trusted {
					return rejected
				}
				return nil
			}
			ends, _ := r.connect()
			if ends[side].value != nil {
				t.Fatal("delivered local connection after authentication failed")
			}
			err := ends[side].err
			want := quicpath.ErrPin
			if tc.declaration != nil && len(*tc.declaration) < 64 {
				want = quicpath.ErrNoPin
			}
			if !errors.Is(err, want) {
				t.Fatalf("local comparison: got %v, want %v", err, want)
			}
			switch {
			case tc.declaration != nil && checked.Load() != 0:
				t.Fatal("called verifier without matching declaration")
			case tc.substitute && (checked.Load() != 1 || !errors.Is(err, rejected)):
				t.Fatalf("substitution: %d calls, %v", checked.Load(), err)
			case tc.panicHook:
				if _, ok := errors.AsType[*holepunch.PanicError](err); !ok {
					t.Fatalf("lost verification panic: %v", err)
				}
			}
			if c := ends[1-side].value; c != nil {
				if e := waitDead(t, r.ctx, c); e == nil {
					t.Fatal("peer remained connected")
				}
			}
		})
	}
}

func TestMaintainerTerminatesOnPinRefusal(t *testing.T) {
	r := newRig(t, false, nil)
	refusal := errors.New("expired authorization")
	r.opt[0].VerifyPeer = func(holepunch.PeerID, [32]byte) error { return refusal }
	open, _ := r.incoming()
	path := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	defer func() { _ = path.Close() }()
	select {
	case ev, ok := <-path.Events():
		if ok {
			t.Fatalf("published %s after authentication failed", ev.Kind)
		}
	case <-r.ctx.Done():
		t.Fatal(context.Cause(r.ctx))
	}
	if err := path.Err(); !errors.Is(err, refusal) || !errors.Is(err, quicpath.ErrPin) {
		t.Fatal(err)
	}
}

func TestLocalPortFallback(t *testing.T) {
	const port = 23978
	r := newRig(t, false, func(i int, cfg *quicpath.EndpointConfig) {
		if i == 0 {
			cfg.Sockets.LocalPort = port
		}
	})
	used, err := r.hosts[0].ListenPacket(r.ctx, "udp4", netip.AddrPortFrom(netip.IPv4Unspecified(), port), "reservation")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = used.Close() }()
	ends, _ := r.connect()
	err = ends[0].err
	he, ok := errors.AsType[*holepunch.Error](err)
	if !errors.Is(err, syscall.EADDRINUSE) || !errors.Is(err, holepunch.ErrLocalPortInUse) || !errors.Is(err, holepunch.ErrLocalPortUnavailable) || !ok || he.Reason != protocol.ReasonLocalPortBindFailed {
		t.Fatalf("fixed-port failure: %v", err)
	}
	diag := r.ep[0].Diagnose()
	if !diag.PortInUse || diag.PortInUseAt.IsZero() || !errors.Is(diag.LastFailure, holepunch.ErrLocalPortInUse) || diag.FailedAt.IsZero() {
		t.Fatalf("incomplete port diagnostics: %+v", diag)
	}
	fallback := r.mustConnect(t)
	if fallback[0].Route().Local.Port() == port {
		t.Fatal("used reserved port")
	}
	exchange(t, r.ctx, fallback[0], fallback[1])
	if err := used.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.ep[0].SetLocalPort(port); err != nil {
		t.Fatal(err)
	}
	if diag = r.ep[0].Diagnose(); diag.PortInUse || !diag.PortInUseAt.IsZero() {
		t.Fatal("new config retained port downgrade")
	}
	again := r.mustConnect(t)
	if again[0].Route().Local.Port() != port {
		t.Fatalf("fixed port after reset: %+v", again[0].Route())
	}
}

func TestTransportSet(t *testing.T) {
	r := newRig(t, true, nil)
	sets := r.sets(t)
	routes := sets[0].Routes()
	if len(routes) != 2 {
		t.Fatalf("expected LAN and public paths, got %+v", routes)
	}
	routes[0].Remote = netip.AddrPort{}
	if !sets[0].Routes()[0].Remote.IsValid() {
		t.Fatal("route snapshot escaped")
	}
	if _, err := sets[0].Open(r.ctx, len(routes)); err == nil {
		t.Fatal("accepted invalid route index")
	}
	var dial, acc [2]*quicpath.Direct
	var accepted [2]error
	var wg sync.WaitGroup
	wg.Go(func() {
		for _, i := range []int{1, 0} {
			acc[i], accepted[i] = sets[1].Open(r.ctx, i)
		}
	})
	for i := range dial {
		var err error
		dial[i], err = sets[0].Open(r.ctx, i)
		if err != nil {
			t.Fatalf("route %d: %v", i, err)
		}
	}
	wg.Wait()
	for i, c := range dial {
		if accepted[i] != nil {
			t.Fatal(accepted[i])
		}
		exchange(t, r.ctx, c, acc[i])
		if c.Route().Kind != acc[i].Route().Kind {
			t.Fatal("paired different routes")
		}
	}
	if _, err := sets[0].OpenBackup(r.ctx, acc[0]); err == nil {
		t.Fatal("accepted a previous direct from another set")
	}
	if err := dial[0].Close(); err != nil {
		t.Fatal(err)
	}
	if r.hosts[0].OpenSockets() == 0 {
		t.Fatal("closing a set member released shared sockets")
	}
	wg.Go(func() { acc[0], accepted[0] = sets[1].OpenAny(r.ctx) })
	backup, err := sets[0].OpenBackup(r.ctx, dial[0])
	if err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if accepted[0] != nil {
		t.Fatal(accepted[0])
	}
	if backup.Route().Kind == dial[0].Route().Kind {
		t.Fatal("backup selected the excluded route")
	}
	exchange(t, r.ctx, backup, acc[0])
	if err := sets[0].Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(backup.Err(), holepunch.ErrClosed) || r.hosts[0].OpenSockets() != 0 {
		t.Fatal("set close did not release members and sockets")
	}
}

func TestConnectChecksRole(t *testing.T) {
	r := newRig(t, false, nil)
	r.opt[0].ExpectRole = protocol.RoleResponder
	ends, _ := r.connect()
	err := ends[0].err
	he, ok := errors.AsType[*holepunch.Error](err)
	if !errors.Is(err, quicpath.ErrRole) || !ok || he.Reason != protocol.ReasonProtocolViolation || r.hosts[0].Stats().PacketsSent != 0 {
		t.Fatalf("role check after %d packets: %v", r.hosts[0].Stats().PacketsSent, err)
	}
}

func TestRefusalBeforeSignalIO(t *testing.T) {
	ep, err := quicpath.NewEndpoint(quicpath.EndpointConfig{Policy: holepunch.PolicyFuncs{Attempt: func(context.Context, holepunch.AttemptInfo) (holepunch.AttemptDecision, error) {
		return holepunch.AttemptDecision{}, errors.New("expired")
	}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	a, b := holepunchtest.SignalPair()
	defer func() { _ = b.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if d, err := ep.Connect(ctx, a, quicpath.PathOptions{Peer: holepunch.PeerID{1}}); d != nil || !errors.Is(err, holepunch.ErrDenied) {
		t.Fatalf("Connect: %v, %v", d, err)
	}
	if _, err := b.Recv(ctx); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("refused signal left open")
	}
}

func TestDeniedPathRequiresFreshAuthorization(t *testing.T) {
	refusal := errors.New("pair authorization expired")
	var allowed atomic.Bool
	r := newRig(t, false, func(side int, cfg *quicpath.EndpointConfig) {
		if side == 0 {
			cfg.Policy = holepunch.PolicyFuncs{Attempt: func(context.Context, holepunch.AttemptInfo) (holepunch.AttemptDecision, error) {
				if !allowed.Load() {
					return holepunch.AttemptDecision{}, refusal
				}
				return holepunch.AttemptDecision{}, nil
			}}
		}
	})
	incoming, peers := r.incoming()
	var opens atomic.Int32
	open := func(ctx context.Context, info holepunch.AttemptInfo) (holepunch.Signal, error) {
		opens.Add(1)
		return incoming(ctx, info)
	}
	denied := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	t.Cleanup(func() { _ = denied.Close() })
	select {
	case ev, ok := <-denied.Events():
		if ok {
			t.Fatalf("denied path published %+v", ev)
		}
	case <-r.ctx.Done():
		t.Fatal("authorization did not terminate the path")
	}
	allowed.Store(true)
	denied.NetworkChanged()
	_, err := denied.Wait(r.ctx)
	if !errors.Is(err, holepunch.ErrDenied) || !errors.Is(err, refusal) || opens.Load() != 0 {
		t.Fatalf("denied path reopened: err %v, opens %d", err, opens.Load())
	}
	fresh := r.ep[0].Maintain(r.ctx, open, r.opt[0])
	t.Cleanup(func() { _ = fresh.Close() })
	d := wantEvent(t, r, fresh, quicpath.Up, 1).Direct
	peer := receive(t, r.ctx, peers)
	if peer.err != nil || opens.Load() != 1 {
		t.Fatalf("fresh authorization: peer err %v, opens %d", peer.err, opens.Load())
	}
	exchange(t, r.ctx, d, peer.value)
}
