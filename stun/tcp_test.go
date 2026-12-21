package stun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

type frameConn struct {
	net.Conn
	input, output bytes.Buffer
	deadline      time.Time
	wrongID       bool
	cleanupErr    error
}

func (c *frameConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv6loopback, Port: 4321}
}

func (c *frameConn) SetDeadline(d time.Time) error {
	c.deadline = d
	if d.IsZero() {
		return c.cleanupErr
	}
	return nil
}

func (c *frameConn) Write(p []byte) (int, error) {
	return c.output.Write(p[:min(len(p), 3)])
}

func (c *frameConn) Read(p []byte) (int, error) {
	if c.input.Len() == 0 {
		if id, ok := ParseBindingRequest(c.output.Bytes()); ok {
			if c.wrongID {
				id[0] ^= 1
			}
			addr := c.RemoteAddr().(*net.TCPAddr).AddrPort()
			c.input.Write(AppendBindingResponse(nil, id, addr))
			c.input.WriteString("next")
		}
	}
	n, err := c.input.Read(p)
	if err != nil {
		return n, fmt.Errorf("read: %w", err)
	}
	return n, nil
}

func TestQueryTCPFrame(t *testing.T) {
	cleanup := errors.New("clear deadline")
	for _, c := range []*frameConn{{}, {wrongID: true}, {cleanupErr: cleanup}} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		got, err := QueryTCP(ctx, c)
		cancel()
		if _, ok := ParseBindingRequest(c.output.Bytes()); !ok || c.input.String() != "next" || !c.deadline.IsZero() {
			t.Fatalf("request %x, remaining %q, deadline %v", c.output.Bytes(), c.input.String(), c.deadline)
		}
		switch {
		case c.wrongID:
			if err == nil {
				t.Fatalf("wrong ID: %v, %v", got, err)
			}
			if got != (netip.AddrPort{}) {
				t.Fatalf("wrong ID: %v, %v", got, err)
			}
		case c.cleanupErr != nil:
			if !errors.Is(err, cleanup) {
				t.Fatalf("cleanup: %v, %v", got, err)
			}
			if got != (netip.AddrPort{}) {
				t.Fatalf("cleanup: %v, %v", got, err)
			}
		default:
			if err != nil {
				t.Fatalf("mapped: %v", err)
			}
			if got != c.RemoteAddr().(*net.TCPAddr).AddrPort() {
				t.Fatalf("mapped %v", got)
			}
		}
	}
}

func TestServeTCPFrames(t *testing.T) {
	c := new(frameConn)
	var want []byte
	for _, size := range []int{maxMessage, HeaderSize} {
		id := NewTransactionID()
		req := appendHeader(nil, typeBindingRequest, size-HeaderSize, id)
		c.input.Write(req)
		c.input.Write(make([]byte, size-HeaderSize))
		want = AppendBindingResponse(want, id, netip.AddrPortFrom(netip.IPv6Loopback(), 4321))
	}
	if err := ServeTCPConn(t.Context(), c); err != nil || !bytes.Equal(c.output.Bytes(), want) {
		t.Fatalf("responses %x, %v", c.output.Bytes(), err)
	}
}

func TestServeTCPInvalidFrame(t *testing.T) {
	for _, length := range []uint16{1, maxMessage - HeaderSize + 4, 65532} {
		c := new(frameConn)
		h := AppendBindingRequest(nil, TransactionID{})
		binary.BigEndian.PutUint16(h[2:], length)
		c.input.Write(h)
		c.input.WriteString("body")
		if err := ServeTCPConn(t.Context(), c); err == nil || c.input.String() != "body" || c.output.Len() != 0 {
			t.Fatalf("length %d: remaining %q, %v", length, c.input.String(), err)
		}
	}
	for _, n := range []int{1, HeaderSize, HeaderSize + 3} {
		c := new(frameConn)
		frame := appendHeader(nil, typeBindingRequest, 4, TransactionID{})
		frame = append(frame, 0, 0, 0, 0)
		c.input.Write(frame[:n])
		if err := ServeTCPConn(t.Context(), c); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated at %d: %v", n, err)
		}
	}
}

type fragmentConn struct{ net.Conn }

func (c fragmentConn) Read(p []byte) (int, error) {
	return c.Conn.Read(p[:min(len(p), 1)])
}

func (c fragmentConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv6loopback, Port: 4321}
}

func TestTCPCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close(); _ = b.Close() }()
		stop := errors.New("stop")
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		done := make(chan error, 1)
		go func() { done <- ServeTCPConn(ctx, fragmentConn{b}) }()
		for range 2 {
			got, err := QueryTCP(ctx, fragmentConn{a})
			if err != nil || got != netip.AddrPortFrom(netip.IPv6Loopback(), 4321) {
				t.Fatalf("mapped %v, %v", got, err)
			}
		}
		synctest.Wait()
		cancel(stop)
		if err := <-done; !errors.Is(err, stop) {
			t.Fatalf("blocked read: %v", err)
		}
		timeout, end := context.WithTimeoutCause(t.Context(), time.Second, stop)
		defer end()
		if _, err := QueryTCP(timeout, a); !errors.Is(err, stop) {
			t.Fatalf("blocked write: %v", err)
		}
		// Both ends still belong to the caller and have cleared deadlines.
		go func() { _, err := a.Write([]byte{1}); done <- err }()
		var buf [1]byte
		if _, err := b.Read(buf[:]); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
