package quicpath

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/djylb/holepunch"
)

type invalidPacketConn struct {
	net.PacketConn
	n      int
	panics bool
}

func (*invalidPacketConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4zero, Port: 4112} }

func (c *invalidPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	if c.panics {
		panic("read failure")
	}
	return c.n, c.LocalAddr(), nil
}

func (c *invalidPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	if c.panics {
		panic("write failure")
	}
	return c.n, nil
}

func TestInjectedPacketBoundsAndPanics(t *testing.T) {
	stub := &invalidPacketConn{}
	pc, err := transportConn(stub)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	for _, n := range []int{-1, len(buf) + 1} {
		stub.n = n
		if got, _, err := pc.ReadFrom(buf); got != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("ReadFrom count %d: got %d, %v", n, got, err)
		}
		if got, err := pc.WriteTo(buf, pc.LocalAddr()); got != 0 || !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("WriteTo count %d: got %d, %v", n, got, err)
		}
	}
	for _, n := range []int{0, len(buf) - 1} {
		stub.n = n
		if got, err := pc.WriteTo(buf, pc.LocalAddr()); got != n || !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("incomplete datagram: got %d, %v", got, err)
		}
	}
	stub.panics = true
	_, _, readErr := pc.ReadFrom(buf)
	_, writeErr := pc.WriteTo(buf, pc.LocalAddr())
	for _, err := range []error{readErr, writeErr} {
		if _, ok := errors.AsType[*holepunch.PanicError](err); !ok {
			t.Errorf("panic lost: %v", err)
		}
	}
}

type failingDeadlineConn struct {
	invalidPacketConn
	readErr, bothErr error
	closed           bool
}

func (c *failingDeadlineConn) SetReadDeadline(time.Time) error { return c.readErr }
func (c *failingDeadlineConn) SetDeadline(time.Time) error     { return c.bothErr }
func (c *failingDeadlineConn) Close() error {
	c.closed = true
	return nil
}

func TestTransportInterruptFallback(t *testing.T) {
	readErr, bothErr := errors.New("read deadline failed"), errors.New("combined deadline failed")
	for _, tc := range []struct {
		name      string
		at        time.Time
		fallback  error
		wantClose bool
	}{
		{"combined deadline wakes reader", time.Now(), nil, false},
		{"close wakes reader", time.Now(), bothErr, true},
		{"restoring deadline", time.Time{}, bothErr, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &failingDeadlineConn{readErr: readErr, bothErr: tc.fallback}
			pc, err := transportConn(stub)
			if err != nil {
				t.Fatal(err)
			}
			err = pc.SetReadDeadline(tc.at)
			if !errors.Is(err, readErr) || stub.closed != tc.wantClose || errors.Is(err, bothErr) != tc.wantClose {
				t.Fatalf("SetReadDeadline: closed=%v, err=%v", stub.closed, err)
			}
		})
	}
}
