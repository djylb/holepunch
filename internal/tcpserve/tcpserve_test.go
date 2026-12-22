package tcpserve_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/tcpserve"
	"github.com/djylb/holepunch/nattest"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestServeLimits(t *testing.T) {
	n := nattest.NewNetwork()
	defer func() { _ = n.Close() }()
	listen := func(h *nattest.Host, port uint16) *nattest.TCPEndpoint {
		e, err := h.ListenTCP(t.Context(), netip.AddrPortFrom(h.Addrs()[0], port))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ln := listen(n.PublicHost(), 1)
	served, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- tcpserve.Serve(ln, tcpserve.Limits{Conns: 3, PerSource: 2}, func(_ context.Context, c net.Conn) {
			served <- struct{}{}
			_, _ = c.Read(make([]byte, 1))
		})
	}()
	a, b := n.PublicHost(), n.PublicHost()
	dial := func(h *nattest.Host) net.Conn {
		c, err := listen(h, 0).DialContext(t.Context(), ln.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	refused := func(c net.Conn) {
		t.Helper()
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("connection beyond the limit: %v", err)
		}
	}
	first := dial(a)
	<-served
	dial(a)
	<-served
	refused(dial(a)) // the source's share
	kept := dial(b)
	<-served
	refused(dial(b)) // the total
	_ = first.Close()
	// The place is free once the handler has returned, which nothing outside
	// reports: ask until a connection is served.
	for free := false; !free; {
		c := dial(a)
		ended := make(chan struct{})
		go func() { _, _ = c.Read(make([]byte, 1)); close(ended) }()
		select {
		case <-served:
			free = true
		case <-ended:
		}
	}
	_ = ln.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve = %v", err)
	}
	refused(kept) // Serve closed what was left
}
