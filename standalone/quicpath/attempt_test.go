package quicpath

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

type countingSignal struct {
	hp.Signal
	closeErr error
	closed   atomic.Int32
}

func (s *countingSignal) Close() error {
	s.closed.Add(1)
	return errors.Join(s.Signal.Close(), s.closeErr)
}

func TestAttemptFactoryOwnership(t *testing.T) {
	marker := errors.New("factory failure")
	for _, name := range []string{"factory error", "late success", "nil success", "typed nil success", "factory panic"} {
		t.Run(name, func(t *testing.T) {
			clock := timeshim.NewFake(time.Now())
			ep, err := NewEndpoint(EndpointConfig{Env: hp.Env{Clock: clock}, OpenTimeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ep.Close() }()
			a, b := holepunchtest.SignalPair()
			sig := &countingSignal{Signal: a}
			defer func() { _ = a.Close(); _ = b.Close() }()
			var skip uint64
			opt := PathOptions{Peer: hp.PeerID{1}}
			info := hp.AttemptInfo{Peer: opt.Peer, Number: 1, Mode: protocol.ModeInteractive}
			d, err := ep.deliver(t.Context(), func(ctx context.Context, attempt hp.AttemptInfo) (hp.Signal, error) {
				if attempt.Decided != protocol.ModeInteractive || attempt.Number != 1 {
					t.Fatalf("attempt %+v", attempt)
				}
				switch name {
				case "factory error":
					return sig, marker
				case "late success":
					clock.Advance(time.Second)
					if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
						t.Fatalf("factory context error %v", ctx.Err())
					}
					return sig, nil
				case "typed nil success":
					return (*countingSignal)(nil), nil
				case "factory panic":
					panic(marker)
				}
				var missing hp.Signal
				return missing, nil
			}, opt, info, &skip)
			if err == nil || d != nil {
				t.Fatalf("unexpected delivery: %v", err)
			}
			var closes int32
			switch name {
			case "factory error":
				closes = 1
				if !errors.Is(err, marker) {
					t.Fatal(err)
				}
			case "late success":
				closes = 1
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			case "factory panic":
				if _, ok := errors.AsType[*hp.PanicError](err); !ok || !errors.Is(err, marker) {
					t.Fatal(err)
				}
			default:
				h, ok := errors.AsType[*hp.Error](err)
				if !ok || h.Reason != protocol.ReasonInvalidArgument {
					t.Fatal(err)
				}
			}
			if n := sig.closed.Load(); n != closes {
				t.Fatalf("closed %d times, want %d", n, closes)
			}
		})
	}
}

func TestEndpointCloseJoinsOpen(t *testing.T) {
	ep, err := NewEndpoint(EndpointConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started := make(chan struct{})
	a, b := holepunchtest.SignalPair()
	defer func() { _ = b.Close() }()
	cleanup := errors.New("signal cleanup")
	sig := &countingSignal{Signal: a, closeErr: cleanup}
	p := ep.Maintain(ctx, func(ctx context.Context, _ hp.AttemptInfo) (hp.Signal, error) {
		close(started)
		<-ctx.Done()
		return sig, nil
	}, PathOptions{Peer: hp.PeerID{1}})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := ep.Close(); !errors.Is(err, cleanup) {
		t.Fatalf("close lost pending signal cleanup error: %v", err)
	}
	if !errors.Is(p.Err(), hp.ErrClosed) || sig.closed.Load() != 1 {
		t.Fatalf("path err %v, closes %d", p.Err(), sig.closed.Load())
	}
	if _, ok := <-p.Events(); ok {
		t.Fatal("late delivery after endpoint shutdown")
	}
}

// A signal factory can fail to bind its own listener. Only the UDP
// engine has evidence that the endpoint's configured port was in use.
func TestFactoryFailureLeavesUDPPortSelection(t *testing.T) {
	const fixed = 12045
	ep, err := NewEndpoint(EndpointConfig{Sockets: hp.SocketOptions{LocalPort: fixed}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ep.Close() }()
	opt := PathOptions{Peer: hp.PeerID{1}}
	info := hp.AttemptInfo{Mode: protocol.ModeInteractive, Peer: opt.Peer, Number: 1}
	fail := func(context.Context, hp.AttemptInfo) (hp.Signal, error) { return nil, hp.ErrLocalPortInUse }
	var skip uint64
	if _, err = ep.deliver(t.Context(), fail, opt, info, &skip); !errors.Is(err, hp.ErrLocalPortInUse) || ep.Diagnose().PortInUse {
		t.Fatalf("unrelated port failure disabled the endpoint port: %v", err)
	}
	_, generation := ep.port(&skip)
	ep.failed(hp.ErrLocalPathInUse, fixed, generation, &skip)
	if _, err = ep.deliver(t.Context(), fail, opt, info, &skip); !errors.Is(err, hp.ErrLocalPortInUse) {
		t.Fatal(err)
	}
	if port, _ := ep.port(&skip); port != 0 {
		t.Fatalf("factory consumed the UDP exemption, selected %d", port)
	}
	if port, _ := ep.port(&skip); port != fixed {
		t.Fatalf("next UDP attempt selected %d, want %d", port, fixed)
	}
}
