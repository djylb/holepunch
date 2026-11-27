package natprobe

import (
	"bytes"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch/nattest"
)

type observedBase struct {
	net.PacketConn
	reading chan struct{}
	once    sync.Once
	closed  atomic.Int32
	last    time.Time
}

func (b *observedBase) Close() error {
	b.closed.Add(1)
	return b.PacketConn.Close()
}

func (b *observedBase) SetDeadline(at time.Time) error {
	b.last = at
	return b.PacketConn.SetDeadline(at)
}

func (b *observedBase) ReadFrom(p []byte) (int, net.Addr, error) {
	b.once.Do(func() { close(b.reading) })
	return b.PacketConn.ReadFrom(p)
}

func TestBorrowedBase(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "shutdown", true: "rollback"}[fail], func(t *testing.T) {
			nw := nattest.NewNetwork()
			t.Cleanup(func() { _ = nw.Close() })
			host := nw.PublicHost(netip.IPv4Unspecified())
			peer := nw.PublicHost(netip.IPv4Unspecified())
			ip := host.Addrs()[0]
			pc, err := host.Listen("udp4", netip.AddrPortFrom(ip, 4100))
			if err != nil {
				t.Fatal(err)
			}
			base := &observedBase{PacketConn: pc, reading: make(chan struct{})}
			var opened, closed atomic.Int32
			listen := func(nw string, ap netip.AddrPort) (net.PacketConn, error) {
				if fail && opened.Load() == 1 {
					return nil, errors.New("injected bind error")
				}
				c, err := host.Listen(nw, ap)
				if err != nil {
					return nil, err
				}
				opened.Add(1)
				return &closeCounter{PacketConn: c, n: &closed}, nil
			}
			s, err := NewServer(ServerConfig{Registry: NewRegistry(RegistryConfig{}), Base: base, Groups: []ObserverGroup{{Bind: ip}}, Listen: listen})
			if err != nil {
				t.Fatal(err)
			}
			if err = s.Start(); (err != nil) != fail {
				t.Fatalf("start=%v", err)
			}
			if !fail {
				select {
				case <-base.reading:
				case <-time.After(time.Second * 5):
					t.Fatal("reader did not start")
				}
				if b := s.Bound(); len(b) != 3 || b[0].Port() != 4100 || b[2].Port() != 4102 {
					t.Fatalf("bound %v", b)
				}
			}
			for range 2 {
				if err = s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if base.closed.Load() != 0 || !base.last.IsZero() || opened.Load() != closed.Load() {
				t.Fatalf("base closed %d deadline %v, owned sockets opened %d closed %d", base.closed.Load(), base.last, opened.Load(), closed.Load())
			}
			// A fresh datagram is immediately available to the owner. A reader
			// left behind by Close could otherwise consume it.
			w, err := peer.Listen("udp4", netip.AddrPortFrom(peer.Addrs()[0], 0))
			if err != nil {
				t.Fatal(err)
			}
			want := []byte("after close")
			if _, err = w.WriteTo(want, base.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			if err = base.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(want))
			n, _, err := base.ReadFrom(buf)
			if err != nil || !bytes.Equal(buf[:n], want) {
				t.Fatalf("borrowed read %q, %v", buf[:n], err)
			}
		})
	}
}

func TestBorrowedBaseConfiguration(t *testing.T) {
	nw := nattest.NewNetwork()
	t.Cleanup(func() { _ = nw.Close() })
	host := nw.PublicHost(netip.IPv4Unspecified())
	ip := host.Addrs()[0]
	pc, err := host.Listen("udp4", netip.AddrPortFrom(ip, math.MaxUint16-1))
	if err != nil {
		t.Fatal(err)
	}
	base := &observedBase{PacketConn: pc, reading: make(chan struct{})}
	for _, tc := range []ServerConfig{
		{Base: base, Groups: []ObserverGroup{{Bind: ip}}},
		{Base: base, PortCount: 2, BasePort: 1, Groups: []ObserverGroup{{Bind: ip}}},
		{Base: base, PortCount: 2, Groups: []ObserverGroup{{Bind: netip.IPv4Unspecified()}}},
		{Base: base, PortCount: 2, Groups: []ObserverGroup{{Bind: ip, Optional: true}}},
		{Base: (*observedBase)(nil), Groups: []ObserverGroup{{Bind: ip}}},
		{BasePort: math.MaxInt, Groups: []ObserverGroup{{Bind: ip}}},
		{Groups: []ObserverGroup{{Bind: ip, Slots: math.MaxInt}}},
	} {
		tc.Registry = NewRegistry(RegistryConfig{})
		if _, err := NewServer(tc); err == nil {
			t.Fatalf("accepted %+v", tc)
		}
		if base.closed.Load() != 0 || !base.last.IsZero() {
			t.Fatal("failed constructor altered Base")
		}
	}
}

type unsupportedBase struct {
	net.PacketConn
	stops atomic.Int32
}

func (c *unsupportedBase) SetDeadline(at time.Time) error {
	if at.IsZero() {
		return nil
	}
	return errors.ErrUnsupported
}

func (c *unsupportedBase) Close() error { c.stops.Add(1); return c.PacketConn.Close() }

func TestBorrowedBaseMustInterruptIO(t *testing.T) {
	nw := nattest.NewNetwork()
	t.Cleanup(func() { _ = nw.Close() })
	host := nw.PublicHost(netip.IPv4Unspecified())
	ip := host.Addrs()[0]
	pc, err := host.Listen("udp4", netip.AddrPortFrom(ip, 4100))
	if err != nil {
		t.Fatal(err)
	}
	base := &unsupportedBase{PacketConn: pc}
	s, err := NewServer(ServerConfig{Registry: NewRegistry(RegistryConfig{}), Base: base, Groups: []ObserverGroup{{Bind: ip}}, Listen: host.Listen})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Start(); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("start on uninterruptible Base: %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if base.stops.Load() != 0 || host.Stats().SocketsOpened != 1 {
		t.Fatalf("unsupported Base closed %d times, stats %+v", base.stops.Load(), host.Stats())
	}
}
