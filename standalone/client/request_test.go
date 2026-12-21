package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/standalone/proto"
)

type cancelWriteConn struct{ net.Conn }

func (cancelWriteConn) SetWriteDeadline(time.Time) error {
	return errors.New("write deadlines unavailable")
}

func TestRequestCancellationWithoutDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- writeRequest(ctx, cancelWriteConn{a}, &proto.Heartbeat{}) }()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		default:
			_ = a.Close()
			t.Fatalf("write stayed blocked after cancellation, returned %v only after close", <-done)
		}
	})
}
