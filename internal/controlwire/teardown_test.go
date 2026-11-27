package controlwire

// Regression tests for the teardown paths that close a notification channel:
// whatever panics on the way, the channel is closed, so no caller waits
// forever, and the panic reaches no caller.

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/wiretype"
)

// isPanicsError is an error whose Is method panics: matching it with errors.Is
// runs code of whoever made the error.
type isPanicsError struct{}

func (isPanicsError) Error() string   { return "is panics" }
func (isPanicsError) Is(_ error) bool { panic("Is") }

// TestReadEndRunsNoUserCode: the reader ends because Intercept panicked
// with an error whose Is panics. Settling the end must not call into that
// value — the old errors.Is(err, errStopped) did, outside every boundary,
// and the reader died without closing readDone or Done — so Done closes,
// Err and ReadFrame report the panic, and Close returns.
func TestReadEndRunsNoUserCode(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	c := mustConn(t, a, ConnOptions{Intercept: func(*Conn, Frame) bool { panic(isPanicsError{}) }})
	go func() { _, _ = b.Write(frameBytes(wiretype.PunchGo, "{}")) }()
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("Done is open after the reader ended")
	}
	var pe *life.PanicError
	if !errors.As(c.Err(), &pe) || pe.Where() != "ctl-read:intercept" {
		t.Fatalf("Err = %v", c.Err())
	}
	err := within(t, "ReadFrame", time.Second, func() error {
		_, err := c.ReadFrame(context.Background())
		return err
	})
	if !errors.As(err, &pe) {
		t.Fatalf("ReadFrame = %v", err)
	}
	if err := within(t, "Close", time.Second, c.Close); err != nil {
		t.Fatalf("Close = %v", err)
	}
}
