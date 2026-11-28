package quicpath_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/quicpath"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

type rig struct {
	ctx    context.Context
	wg     sync.WaitGroup
	host   *coord.Host
	net    *nattest.Network
	nats   [2]*nattest.NAT
	hosts  [2]*nattest.Host
	ep     [2]*quicpath.Endpoint
	opt    [2]quicpath.PathOptions
	stream [2]bool
	// Sent by the host to one endpoint. Each test installs its hooks
	// before starting a pair.
	frame [2]func(protocol.Message)
}

type configure func(side int, cfg *quicpath.EndpointConfig)

func newRig(t *testing.T, hairpin bool, setup configure) *rig {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	r := &rig{ctx: ctx, net: nattest.NewNetwork(nattest.WithSeed(1))}
	t.Cleanup(func() {
		cancel()
		r.wg.Wait()
		for i, h := range r.hosts {
			if h != nil && h.OpenSockets() != 0 {
				t.Errorf("side %d leaked %d sockets", i, h.OpenSockets())
			}
		}
		if err := r.net.Close(); err != nil {
			t.Error(err)
		}
	})
	server := r.net.PublicHost(netip.IPv4Unspecified())
	var err error
	r.host, err = coord.NewHost(ctx, coord.HostConfig{
		Env: holepunch.Env{Net: server}, Policy: holepunchtest.AllowAll(),
		Groups: []natprobe.ObserverGroup{{Bind: server.Addrs()[0]}},
		Timeouts: protocol.Timeouts{ProbeTimeoutMs: 600, SummaryWaitMs: 3000, GoWaitMs: 1500, HandshakeTimeoutMs: 4000,
			HandoverTimeoutMs: 1500, TransportTimeoutMs: 2000, MaxRounds: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.host.Close(); err != nil {
			t.Error(err)
		}
		if n := server.OpenSockets(); n != 0 {
			t.Errorf("host leaked %d sockets", n)
		}
	})
	for i := range 2 {
		ncfg := nattest.FullCone()
		ncfg.LANPrefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(i + 1), 0}), 24)
		ncfg.Hairpin = hairpin
		if hairpin && i == 1 {
			r.nats[i] = r.nats[0]
		} else {
			r.nats[i] = r.net.NAT(ncfg)
		}
		r.hosts[i] = r.nats[i].Host()
		cfg := quicpath.EndpointConfig{Env: holepunch.Env{Net: r.hosts[i]}, Sockets: holepunch.SocketOptions{ExcludeOverlay: true}}
		if hairpin {
			cfg.Sockets.MaxPaths = 2
		}
		if setup != nil {
			setup(i, &cfg)
		}
		r.ep[i], err = quicpath.NewEndpoint(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := r.ep[i].Close(); err != nil {
				t.Error(err)
			}
		})
		r.opt[i] = quicpath.PathOptions{Peer: holepunch.PeerID{0xff, 0, byte(1 - i)}, ExpectRole: []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder}[i]}
	}
	return r
}

type observeSignal struct {
	holepunch.Signal
	visit func(protocol.Message)
}

func (s *observeSignal) Send(ctx context.Context, b []byte) error {
	f, err := controlwire.ParseMessage(b, nil)
	if err != nil {
		return err
	}
	msg, err := msgframe.Decode(f)
	if err != nil {
		return err
	}
	s.visit(msg)
	f, err = msgframe.Encode(msg)
	if err != nil {
		return err
	}
	out, err := controlwire.AppendFrame(nil, f)
	if err != nil {
		return err
	}
	return s.Signal.Send(ctx, out)
}

type outcome[T any] struct {
	value T
	err   error
}

func (r *rig) pair() ([2]holepunch.Signal, <-chan outcome[coord.PairResult]) {
	var client [2]holepunch.Signal
	var peers [2]coord.Peer
	for i := range client {
		var srv holepunch.Signal
		if r.stream[i] {
			a, b := net.Pipe()
			client[i], srv = holepunch.StreamSignal(a), holepunch.StreamSignal(b)
		} else {
			client[i], srv = holepunchtest.SignalPair()
		}
		if r.frame[i] != nil {
			srv = &observeSignal{srv, r.frame[i]}
		}
		peers[i] = coord.Peer{ID: r.opt[1-i].Peer, Signal: srv}
	}
	done := make(chan outcome[coord.PairResult], 1)
	r.wg.Go(func() {
		v, err := r.host.Pair(r.ctx, peers[0], peers[1], coord.PairOptions{})
		done <- outcome[coord.PairResult]{v, err}
	})
	return client, done
}

// together starts two operations on dedicated signals and joins both.
func together[T any](r *rig, run func(context.Context, int, holepunch.Signal) (T, error)) ([2]outcome[T], outcome[coord.PairResult]) {
	sig, done := r.pair()
	var wg sync.WaitGroup
	var out [2]outcome[T]
	for i := range sig {
		wg.Go(func() { out[i].value, out[i].err = run(r.ctx, i, sig[i]) })
	}
	wg.Wait()
	return out, <-done
}

func (r *rig) connect() ([2]outcome[*quicpath.Direct], outcome[coord.PairResult]) {
	return together(r, func(ctx context.Context, i int, s holepunch.Signal) (*quicpath.Direct, error) {
		return r.ep[i].Connect(ctx, s, r.opt[i])
	})
}

func mustPair[T any](t *testing.T, ends [2]outcome[T], host outcome[coord.PairResult]) [2]T {
	t.Helper()
	if err := errors.Join(ends[0].err, ends[1].err, host.err); err != nil {
		t.Fatal(err)
	}
	if host.value.Mode != protocol.ModeInteractive || host.value.Rounds == 0 || host.value.Reported == [2]bool{} {
		t.Fatalf("incomplete successful pair result: %+v", host.value)
	}
	return [2]T{ends[0].value, ends[1].value}
}

func (r *rig) mustConnect(t *testing.T) [2]*quicpath.Direct {
	t.Helper()
	ends, host := r.connect()
	return mustPair(t, ends, host)
}

func (r *rig) sets(t *testing.T) [2]*quicpath.TransportSet {
	t.Helper()
	ends, host := together(r, func(ctx context.Context, i int, s holepunch.Signal) (*quicpath.TransportSet, error) {
		return r.ep[i].ConnectSet(ctx, s, r.opt[i])
	})
	return mustPair(t, ends, host)
}

func exchange(t *testing.T, ctx context.Context, dial, accept *quicpath.Direct) {
	t.Helper()
	msg := make([]byte, 32)
	_, _ = rand.Read(msg)
	deadline, _ := ctx.Deadline()
	done := make(chan error, 1)
	go func() {
		st, err := accept.QUIC().AcceptStream(ctx)
		if err == nil {
			_ = st.SetDeadline(deadline)
			_, err = io.Copy(st, io.LimitReader(st, int64(len(msg))+1))
			err = errors.Join(err, st.Close())
		}
		done <- err
	}()
	st, err := dial.QUIC().OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetDeadline(deadline)
	_, err = st.Write(msg)
	if err = errors.Join(err, st.Close()); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(io.LimitReader(st, int64(len(msg))+1))
	if err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("echo %x, %v", got, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

func (r *rig) checkPeer(t *testing.T, side int, d *quicpath.Direct) {
	t.Helper()
	route := d.Route()
	if route.Kind != protocol.PathPublic || !slices.Contains(r.nats[1-side].ExternalIPs(), route.Remote.Addr()) {
		t.Fatalf("side %d did not traverse the peer NAT: %+v", side, route)
	}
	if d.Role() != r.opt[side].ExpectRole || d.PeerPin() != r.ep[1-side].LocalPin() {
		t.Fatalf("side %d delivered the wrong role or identity", side)
	}
	state := d.QUIC().ConnectionState()
	if state.TLS.DidResume || state.Used0RTT || state.TLS.NegotiatedProtocol != "holepunch-direct/1" {
		t.Fatalf("unexpected TLS session on side %d", side)
	}
}

func receive[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	var v T
	var ok bool
	select {
	case v, ok = <-ch:
		if !ok {
			t.Fatal("channel closed before delivery")
		}
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
	}
	return v
}

func waitDead(t *testing.T, ctx context.Context, c *quicpath.Direct) error {
	t.Helper()
	select {
	case <-c.Done():
		return c.Err()
	case <-ctx.Done():
		t.Fatal(context.Cause(ctx))
		return nil
	}
}

func wantEvent(t *testing.T, r *rig, p *quicpath.Path, kind quicpath.EventKind, number uint64) quicpath.PathEvent {
	t.Helper()
	select {
	case ev, ok := <-p.Events():
		if !ok {
			t.Fatalf("expected %v(%d), path ended: %v", kind, number, p.Err())
		}
		if ev.Kind != kind || ev.Attempt != number {
			t.Fatalf("got %v(%d): %v, want %v(%d)", ev.Kind, ev.Attempt, ev.Err, kind, number)
		}
		return ev
	case <-r.ctx.Done():
		t.Fatal(context.Cause(r.ctx))
	}
	return quicpath.PathEvent{}
}

// incoming starts a fresh, on-demand responder for each open.
func (r *rig) incoming() (quicpath.OpenFunc, <-chan outcome[*quicpath.Direct]) {
	peers := make(chan outcome[*quicpath.Direct], 4)
	return func(ctx context.Context, info holepunch.AttemptInfo) (holepunch.Signal, error) {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		if info.Number == 0 || info.Decided != protocol.ModeInteractive || !bytes.Equal(info.Peer, r.opt[0].Peer) {
			return nil, fmt.Errorf("unexpected attempt %d, mode %v", info.Number, info.Decided)
		}
		ends, _ := r.pair()
		r.wg.Go(func() {
			d, err := r.ep[1].Connect(r.ctx, ends[1], r.opt[1])
			select {
			case peers <- outcome[*quicpath.Direct]{d, err}:
			case <-r.ctx.Done():
			}
		})
		return ends[0], nil
	}, peers
}

func TestLegacyCoordinatorStopsMaintainedPath(t *testing.T) {
	r := newRig(t, false, nil)
	r.frame[0] = func(m protocol.Message) {
		if start, ok := m.(*protocol.PunchStart); ok {
			start.Control.Features = slices.DeleteFunc(start.Control.Features, func(f protocol.Feature) bool {
				return f == protocol.FeatureDirectV2
			})
		}
	}
	sigs, paired := r.pair()
	peer := make(chan error, 1)
	r.wg.Go(func() {
		d, err := r.ep[1].Connect(r.ctx, sigs[1], r.opt[1])
		if d != nil {
			_ = d.Close()
		}
		peer <- err
	})
	var calls atomic.Int32
	path := r.ep[0].Maintain(r.ctx, func(context.Context, holepunch.AttemptInfo) (holepunch.Signal, error) {
		if calls.Add(1) != 1 {
			return nil, errors.New("retried an incompatible coordinator")
		}
		return sigs[0], nil
	}, r.opt[0])
	t.Cleanup(func() { _ = path.Close() })
	_, err := path.Wait(r.ctx)
	var pe *holepunch.Error
	if !errors.As(err, &pe) || pe.Reason != protocol.ReasonControlVersionMismatch {
		t.Fatalf("maintained path: %v", err)
	}
	path.NetworkChanged()
	if ev, ok := <-path.Events(); ok || calls.Load() != 1 {
		t.Fatalf("version mismatch did not terminate path: event=%v attempts=%d", ev.Kind, calls.Load())
	}
	if err := <-peer; !errors.As(err, &pe) || pe.Reason != protocol.ReasonControlVersionMismatch {
		t.Errorf("other endpoint missed mismatch notice: %v", err)
	}
	if got := <-paired; !errors.As(got.err, &pe) || pe.Reason != protocol.ReasonControlVersionMismatch {
		t.Fatalf("coordinator missed mismatch notice: %v", got.err)
	}
}
