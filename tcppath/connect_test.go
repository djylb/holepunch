//go:build linux || darwin || windows

package tcppath_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/holepunch/tcpsock"
)

const guard = 5 * time.Second

func loopback() netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 0)
}

func address(a net.Addr) netip.AddrPort { return netaddr.Unmap(netaddr.AddrPortOf(a)) }

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(loopback()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	if err := ln.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
	return ln
}

func bound(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(guard)); err != nil {
		t.Fatal(err)
	}
}

func accept(t *testing.T, ln *net.TCPListener) net.Conn {
	t.Helper()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	bound(t, c)
	return c
}

func checkEOF(t *testing.T, c net.Conn) {
	t.Helper()
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %d bytes, %v", n, err)
	}
}

func transfer(t *testing.T, a, b net.Conn) {
	t.Helper()
	bound(t, a)
	bound(t, b)
	for i, pair := range [][2]net.Conn{{a, b}, {b, a}} {
		if _, err := pair[0].Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
		var buf [1]byte
		if _, err := io.ReadFull(pair[1], buf[:]); err != nil || buf[0] != byte(i) {
			t.Fatalf("read %v, %v", buf, err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	checkEOF(t, b)
}

func identity(_ context.Context, c net.Conn) (net.Conn, error) { return c, nil }

func TestActiveWithoutObservation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	ln := listen(t)
	c, err := tcppath.Connect(ctx, tcppath.Options{
		Local: loopback(), Mode: tcppath.Active,
		Authenticate: func(_ context.Context, c net.Conn) (net.Conn, error) {
			return c, c.SetWriteDeadline(time.Unix(1, 0))
		},
		Exchange: func(ctx context.Context, local netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			remote := address(ln.Addr())
			if local.Port() == 0 {
				t.Error("did not reserve a port")
			}
			return remote, nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	cancel()
	peer := accept(t, ln)
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal("authentication deadline survived handoff:", err)
	}
	var b [1]byte
	if _, err := io.ReadFull(peer, b[:]); err != nil {
		t.Fatal(err)
	}
	transfer(t, c, peer)
}

func TestPassivePortChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	observed := address(listen(t).Addr())
	var peer net.Conn
	c, err := tcppath.Connect(ctx, tcppath.Options{
		Local: loopback(), Mode: tcppath.Passive, Authenticate: identity,
		Exchange: func(ctx context.Context, local netip.AddrPort, _ tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			var err error
			peer, err = tcpsock.DialContext(ctx, loopback(), local)
			return observed, nil, err
		},
	})
	if peer != nil {
		defer func() { _ = peer.Close() }()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if address(c.RemoteAddr()) == observed || address(c.RemoteAddr()) != address(peer.LocalAddr()) {
		t.Fatal("expected a different source port")
	}
	transfer(t, c, peer)
}

func TestPassiveWrongIPAndCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	run, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	cause := errors.New("stop accepting")
	var wg sync.WaitGroup
	var readErr error
	var releases int
	var boundAddr netip.AddrPort
	c, err := tcppath.Connect(run, tcppath.Options{
		Local: loopback(), Mode: tcppath.Passive,
		Exchange: func(ctx context.Context, local netip.AddrPort, _ tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			boundAddr = local
			peer, err := tcpsock.DialContext(ctx, loopback(), local)
			if err != nil {
				return netip.AddrPort{}, nil, err
			}
			deadline, _ := ctx.Deadline()
			_ = peer.SetDeadline(deadline)
			wg.Go(func() {
				defer func() { _ = peer.Close() }()
				var buf [1]byte
				_, readErr = peer.Read(buf[:])
				stop(cause)
			})
			return netip.AddrPortFrom(local.Addr().Next(), local.Port()), func() error { releases++; return nil }, nil
		},
		Authenticate: func(context.Context, net.Conn) (net.Conn, error) {
			t.Error("authenticated wrong IP")
			return nil, errors.New("unexpected source")
		},
	})
	wg.Wait()
	if !errors.Is(readErr, io.EOF) || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || c != nil || releases != 1 {
		t.Fatalf("peer read %v, Connect %v, %v, releases %d", readErr, c, err, releases)
	}
	if live, err := tcpsock.DialContext(ctx, loopback(), boundAddr); err == nil {
		_ = live.Close()
		t.Fatal("listener survived cancellation")
	}
}

func TestAuthenticationAndCleanup(t *testing.T) {
	failure := errors.New("failed")
	for _, name := range []string{"denied", "panic", "typed nil", "cancel read", "release error", "release panic", "cancel release"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), guard)
			defer cancel()
			ln := listen(t)
			var releases int
			release := func() error {
				releases++
				switch name {
				case "release error":
					return failure
				case "release panic":
					panic(failure)
				case "cancel release":
					cancel()
				}
				return nil
			}
			c, err := tcppath.Connect(ctx, tcppath.Options{
				Local: loopback(), Mode: tcppath.Active,
				Exchange: func(context.Context, netip.AddrPort, tcppath.DialFunc) (netip.AddrPort, func() error, error) {
					return address(ln.Addr()), release, nil
				},
				Authenticate: func(_ context.Context, raw net.Conn) (net.Conn, error) {
					switch name {
					case "denied":
						return raw, failure
					case "panic":
						panic(failure)
					case "typed nil":
						return (*net.TCPConn)(nil), nil
					case "cancel read":
						cancel()
						var b [1]byte
						_, err := raw.Read(b[:])
						return nil, err
					}
					return raw, nil
				},
			})
			if c != nil || err == nil || releases != 1 {
				t.Fatalf("Connect returned %v, %v, releases %d", c, err, releases)
			}
			switch name {
			case "cancel read", "cancel release":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "panic", "release panic":
				if _, ok := errors.AsType[*life.PanicError](err); !ok {
					t.Fatal(err)
				}
			case "denied", "release error":
				if !errors.Is(err, failure) {
					t.Fatal(err)
				}
			}
			checkEOF(t, accept(t, ln))
		})
	}
}

func TestExchangeFailure(t *testing.T) {
	rejected := errors.New("exchange rejected")
	cleanup := errors.New("cleanup failed")
	for _, name := range []string{"error", "panic", "cancel", "self", "wrong family", "zero port"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), guard)
			defer cancel()
			observer := listen(t)
			var releases int
			release := func() error {
				releases++
				if name == "error" {
					return cleanup
				}
				return nil
			}
			c, err := tcppath.Connect(ctx, tcppath.Options{
				Local: loopback(), Mode: tcppath.Passive, Authenticate: identity,
				Exchange: func(ctx context.Context, local netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
					if _, err := dial(ctx, address(observer.Addr())); err != nil {
						return netip.AddrPort{}, nil, err
					}
					switch name {
					case "panic":
						panic(rejected)
					case "error":
						return local, release, rejected
					case "cancel":
						cancel()
						return address(observer.Addr()), release, nil
					case "self":
						return netip.AddrPortFrom(netip.AddrFrom16(local.Addr().As16()), local.Port()), release, nil
					case "wrong family":
						return netip.AddrPortFrom(netip.IPv6Loopback(), local.Port()), release, nil
					default:
						return loopback(), release, nil
					}
				},
			})
			if c != nil || err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got %v, %v", c, err)
			}
			if name == "panic" {
				if _, ok := errors.AsType[*life.PanicError](err); !ok {
					t.Fatal(err)
				}
			} else if releases != 1 {
				t.Fatalf("releases %d", releases)
			}
			if name == "cancel" && !errors.Is(err, context.Canceled) ||
				name == "error" && (!errors.Is(err, rejected) || !errors.Is(err, cleanup)) {
				t.Fatal(err)
			}
			checkEOF(t, accept(t, observer))
		})
	}
}

func TestOptions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	unexpected := func(context.Context, netip.AddrPort, tcppath.DialFunc) (netip.AddrPort, func() error, error) {
		t.Error("called Exchange")
		return netip.AddrPort{}, nil, errors.New("unexpected Exchange")
	}
	for _, opts := range []tcppath.Options{
		{Mode: tcppath.Active, Local: loopback(), Authenticate: identity},
		{Mode: tcppath.Active, Local: loopback(), Exchange: unexpected},
		{Mode: tcppath.Active, Exchange: unexpected, Authenticate: identity},
		{Mode: tcppath.Simultaneous, Exchange: unexpected, Authenticate: identity},
		{Local: loopback(), Exchange: unexpected, Authenticate: identity},
	} {
		if c, err := tcppath.Connect(ctx, opts); err == nil || c != nil {
			t.Fatalf("invalid options returned %v, %v", c, err)
		}
	}
	cancel()
	c, err := tcppath.Connect(ctx, tcppath.Options{
		Local: loopback(), Mode: tcppath.Active, Exchange: unexpected, Authenticate: identity,
	})
	if c != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Connect returned %v, %v", c, err)
	}
}

func TestSourceInUse(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	local := address(listen(t).Addr())
	peer := listen(t)
	for _, mode := range []tcppath.Mode{tcppath.Passive, tcppath.Active} {
		var calls, releases int
		c, err := tcppath.Connect(ctx, tcppath.Options{
			Local: local, Mode: mode, Authenticate: identity,
			Exchange: func(context.Context, netip.AddrPort, tcppath.DialFunc) (netip.AddrPort, func() error, error) {
				calls++
				if mode == tcppath.Passive {
					t.Error("offered a busy listening port")
				}
				return address(peer.Addr()), func() error { releases++; return nil }, nil
			},
		})
		if err == nil || c != nil || ctx.Err() != nil || calls != releases {
			t.Fatalf("mode %d: got %v, %v, releases %d", mode, c, err, releases)
		}
	}
}

func TestSocketPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	denied := errors.New("test route unavailable")
	dst := address(listen(t).Addr())
	for _, mode := range []tcppath.Mode{tcppath.Active, tcppath.Simultaneous, tcppath.Passive} {
		local := loopback()
		if mode == tcppath.Simultaneous {
			ln, err := tcpsock.Listen(ctx, local)
			if err != nil {
				t.Fatal(err)
			}
			local = ln.LocalAddr()
			if err = ln.Close(); err != nil {
				t.Fatal(err)
			}
		}
		var controlled bool
		o := tcppath.Options{
			Local: local, Mode: mode,
			Sockets: tcpsock.Config{Control: func(network, addr string, raw syscall.RawConn) error {
				controlled = network == "tcp4" && raw != nil
				if mode == tcppath.Passive {
					// Winsock may have assigned the port before Control.
					got, err := netip.ParseAddrPort(addr)
					if err != nil || got.Addr() != local.Addr() {
						t.Errorf("listener address %q, want IP %v", addr, local.Addr())
					}
				} else if addr != dst.String() && addr != local.String() {
					t.Errorf("dial to %s", addr)
				}
				return denied
			}},
			Exchange: func(context.Context, netip.AddrPort, tcppath.DialFunc) (netip.AddrPort, func() error, error) {
				if mode == tcppath.Passive {
					t.Error("advertised an unprotected listener")
				}
				return dst, nil, nil
			},
			Authenticate: func(context.Context, net.Conn) (net.Conn, error) {
				t.Error("unexpected authentication")
				return nil, denied
			},
		}
		if c, err := tcppath.Connect(ctx, o); !controlled || !errors.Is(err, denied) || c != nil {
			t.Fatalf("mode %v: controlled=%t conn=%v err=%v", mode, controlled, c, err)
		}
	}
}

func TestControlFailureReleasesObservedPort(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), guard)
	defer cancel()
	ob := listen(t)
	peer := address(listen(t).Addr())
	var local netip.AddrPort
	var calls []string
	o := tcppath.Options{
		Local: loopback(), Mode: tcppath.Passive,
		Sockets: tcpsock.Config{Control: func(_, addr string, _ syscall.RawConn) error {
			calls = append(calls, addr)
			if len(calls) == 2 {
				panic("policy failed")
			}
			return nil
		}},
		Exchange: func(ctx context.Context, src netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
			local = src
			_, err := dial(ctx, address(ob.Addr()))
			return peer, nil, err
		},
		Authenticate: func(context.Context, net.Conn) (net.Conn, error) { return nil, errors.New("unexpected authentication") },
	}
	c, err := tcppath.Connect(ctx, o)
	var caught *life.PanicError
	if c != nil || !errors.As(err, &caught) || len(calls) != 2 || calls[1] != ob.Addr().String() {
		t.Fatalf("calls=%v conn=%v err=%v", calls, c, err)
	}
	ln, err := tcpsock.Listen(ctx, local)
	if err != nil {
		t.Fatal(err)
	}
	if err = ln.Close(); err != nil {
		t.Fatal(err)
	}
}
