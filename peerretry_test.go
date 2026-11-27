package holepunch

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/protocol"
)

func TestPeerRetryCoalesces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p PeerRetry[int]
		release := make(chan struct{})
		results := make(chan int, 2)
		starts := 0
		open := func(ctx context.Context, _ protocol.SessionMode) (int, error) {
			starts++
			<-release
			return 7, ctx.Err()
		}
		for range 2 {
			go func() {
				value, err := p.Do(t.Context(), "", open)
				if err != nil {
					t.Error(err)
				}
				results <- value
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		joined := make(chan error, 1)
		go func() { _, err := p.Do(ctx, "", open); joined <- err }()
		synctest.Wait()
		cancel()
		if err := <-joined; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(release)
		a, b := <-results, <-results
		if a != 7 || b != 7 || starts != 1 {
			t.Fatalf("concurrent calls started %d attempts", starts)
		}
	})
}

func TestPeerRetryAdviceAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p PeerRetry[int]
		failure := &Error{Reason: protocol.ReasonCandidateTimeout, Advice: protocol.AdviceBackgroundViable}
		refuse := func(context.Context, protocol.SessionMode) (int, error) { return 0, failure }
		_, _ = p.Do(t.Context(), "", refuse)
		_, err := p.Do(t.Context(), "", func(context.Context, protocol.SessionMode) (int, error) {
			t.Error("retried inside the backoff")
			return 0, nil
		})
		if !errors.Is(err, failure) {
			t.Fatal(err)
		}
		time.Sleep(backgroundBase)
		_, _ = p.Do(t.Context(), "", func(_ context.Context, mode protocol.SessionMode) (int, error) {
			if mode != protocol.ModeBackground {
				t.Errorf("retried in mode %q", mode)
			}
			p.Reset() // network changed during open
			return 0, failure
		})
		got, err := p.Do(t.Context(), "", func(_ context.Context, mode protocol.SessionMode) (int, error) {
			if mode != "" {
				t.Errorf("retained old mode %q", mode)
			}
			return 3, nil
		})
		if got != 3 || err != nil {
			t.Fatalf("fresh network: %d, %v", got, err)
		}
		_, err = p.Do(t.Context(), "", func(context.Context, protocol.SessionMode) (int, error) { panic("open") })
		if _, ok := errors.AsType[*PanicError](err); !ok {
			t.Fatalf("open panic: %v", err)
		}
	})
}

func TestPeerRetryNetworkChangeInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p PeerRetry[int]
		finish := make(chan struct{})
		prior, next := make(chan int, 1), make(chan int, 1)
		go func() {
			v, _ := p.Do(t.Context(), "", func(ctx context.Context, _ protocol.SessionMode) (int, error) {
				<-finish
				return 1, ctx.Err()
			})
			prior <- v
		}()
		synctest.Wait()
		p.Reset()
		go func() {
			v, _ := p.Do(t.Context(), "", func(ctx context.Context, _ protocol.SessionMode) (int, error) {
				return 2, ctx.Err()
			})
			next <- v
		}()
		synctest.Wait()
		if len(next) != 0 {
			t.Fatal("second punch overlapped the first")
		}
		close(finish)
		a, b := <-prior, <-next
		if a != 1 || b != 2 {
			t.Fatalf("prior %d, fresh %d", a, b)
		}
	})
}
