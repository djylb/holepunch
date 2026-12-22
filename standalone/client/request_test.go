package client

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/standalone/proto"
)

type failedCloseConn struct {
	net.Conn
	err error
}

func (c failedCloseConn) Close() error { return c.err }

func TestIncomingCloserPreservesFailures(t *testing.T) {
	for _, tc := range []struct {
		started bool
		err     error
	}{
		{false, &net.OpError{Op: "write", Err: syscall.EPIPE}},
		{true, &net.OpError{Op: "read", Err: syscall.ECONNRESET}},
		{true, &net.OpError{Op: "close", Err: syscall.EPIPE}},
		{true, syscall.EPIPE},
	} {
		c := &incomingCloser{sig: holepunch.StreamSignal(failedCloseConn{err: tc.err})}
		c.started.Store(tc.started)
		if err := c.Close(); !errors.Is(err, tc.err) {
			t.Errorf("started=%v: got %v, want %v", tc.started, err, tc.err)
		}
	}
}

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
