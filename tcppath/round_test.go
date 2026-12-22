package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

type stubConn struct {
	net.Conn
	from   netip.AddrPort
	closed bool
}

func (c *stubConn) LocalAddr() net.Addr       { return net.TCPAddrFromAddrPort(testAddr(1)) }
func (c *stubConn) RemoteAddr() net.Addr      { return net.TCPAddrFromAddrPort(c.from) }
func (c *stubConn) Close() error              { c.closed = true; return nil }
func (*stubConn) SetDeadline(time.Time) error { return nil }
func testAddr(n uint16) netip.AddrPort        { return netip.AddrPortFrom(netip.IPv6Loopback(), n) }

type stubPort struct {
	dial   DialFunc
	local  netip.AddrPort
	closed bool
}

func (p *stubPort) DialContext(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	return p.dial(ctx, dst)
}
func (p *stubPort) LocalAddr() netip.AddrPort { return p.local }
func (p *stubPort) Close() error              { p.closed = true; return nil }

type stubListener struct {
	*stubPort
	queue []net.Conn
}

func (l *stubListener) Accept() (net.Conn, error) {
	if len(l.queue) == 0 {
		return nil, net.ErrClosed
	}
	c := l.queue[0]
	l.queue = l.queue[1:]
	return c, nil
}
func (*stubListener) SetDeadline(time.Time) error { return nil }

func TestResetSchedule(t *testing.T) {
	for _, success := range []int{1, 3, 4} {
		clock := timeshim.NewFake(time.Time{})
		ctx, cancel := timeshim.WithTimeout(t.Context(), clock, time.Second)
		o := Options{Mode: Simultaneous, Policy: Policy{Clock: clock, Redials: 3, RedialDelay: time.Millisecond}}
		var calls int
		p := &stubPort{dial: func(context.Context, netip.AddrPort) (net.Conn, error) {
			calls++
			if calls == success+1 {
				return &stubConn{}, nil
			}
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNRESET}
		}}
		done := make(chan opened, 1)
		go func() { done <- o.dial(ctx, p, testAddr(2)) }()
		for i := range min(success, 3) {
			at := clock.Now().Add(time.Millisecond << i)
			if err := clock.WaitDeadline(t.Context(), at); err != nil {
				t.Fatal(err)
			}
			clock.AdvanceTo(at)
		}
		r := <-done
		cancel()
		if r.redials != min(success, 3) || calls != 1+r.redials || (r.conn != nil) != (success <= 3) {
			t.Fatalf("calls=%d result=%+v", calls, r)
		}
	}
}

func TestAcceptWins(t *testing.T) {
	wrong, right := &stubConn{from: testAddr(3)}, &stubConn{from: testAddr(2)}
	p := &stubListener{stubPort: &stubPort{dial: func(ctx context.Context, _ netip.AddrPort) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }}, queue: []net.Conn{wrong, right}}
	r := (Options{Mode: Simultaneous}).open(t.Context(), p, testAddr(2))
	if !wrong.closed || right.closed || r.conn != right || !r.accepted {
		t.Fatalf("result %+v", r)
	}
	p.queue = []net.Conn{wrong}
	if r := accept(t.Context(), p, testAddr(2), true); classify(r.err, Socket) != WrongSource {
		t.Fatal(r.err)
	}
}

func TestFailures(t *testing.T) {
	for err, want := range map[error]Reason{syscall.ECONNREFUSED: Reset, syscall.ECONNRESET: Reset, context.DeadlineExceeded: Timeout, syscall.EADDRINUSE: PortBusy, errors.ErrUnsupported: Unsupported, context.Canceled: Canceled, &Error{Authentication, syscall.ECONNRESET}: Authentication} {
		if got := classify(err, Socket); got != want {
			t.Errorf("%v: %s", err, got)
		}
	}
	var calls int
	o := Options{Local: testAddr(1), Mode: Simultaneous, Exchange: func(context.Context, netip.AddrPort, DialFunc) (netip.AddrPort, func() error, error) {
		panic("unexpected exchange")
	}, Authenticate: func(context.Context, net.Conn) (net.Conn, error) { panic("unexpected authentication") }}
	r := connectRound(t.Context(), o, func(context.Context) (port, error) { calls++; return nil, syscall.EADDRINUSE }, 0)
	if calls != 1 || classify(r.err, Socket) != PortBusy {
		t.Fatalf("%d %v", calls, r.err)
	}
}

func TestAttemptRounds(t *testing.T) {
	clock := timeshim.NewFake(time.Time{})
	var sent []Message
	var ports []*stubPort
	var streams []*stubConn
	var observed []uint16
	var input []Message
	for n := uint16(1); n <= 3; n++ {
		mode := Simultaneous
		if n == 1 {
			mode = Active
		}
		input = append(input, Message{Kind: Start, Round: n, Mode: mode})
		if n != 1 {
			for i := uint16(1); i <= 3; i++ {
				input = append(input, Message{Kind: Echo, Round: n, Sequence: i})
			}
		}
		input = append(input, Message{Kind: Target, Round: n, Remote: testAddr(20)}, Message{Kind: Verdict, Round: n, Commit: n == 3, Retry: n < 3})
	}
	o := AttemptOptions{
		Policy: Policy{Clock: clock, Redials: -1},
		Local:  testAddr,
		Signal: Signal{
			Send:    func(_ context.Context, m Message) error { sent = append(sent, m); return nil },
			Receive: func(context.Context) (Message, error) { m := input[0]; input = input[1:]; return m, nil },
		},
		Observe: func(_ context.Context, _ uint16, a netip.AddrPort, _ DialFunc) (func() error, error) {
			observed = append(observed, a.Port())
			return nil, nil
		},
		Authenticate: func(_ context.Context, n uint16, c net.Conn) (net.Conn, [32]byte, error) {
			return c, [32]byte{byte(n)}, nil
		},
	}
	c, rounds, err := attempt(t.Context(), o, func(o Options) binder {
		return func(ctx context.Context) (port, error) {
			if len(ports) > 0 && !ports[len(ports)-1].closed {
				t.Error("previous port still open")
			}
			p := &stubPort{local: o.Local, dial: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
				end, _ := ctx.Deadline()
				if end.Sub(clock.Now()) != 5*time.Second {
					t.Error("wrong budget")
				}
				if o.Mode == Active {
					return nil, syscall.ECONNREFUSED
				}
				c := &stubConn{from: dst}
				streams = append(streams, c)
				return c, nil
			}}
			ports = append(ports, p)
			return p, nil
		}
	})
	if err != nil || len(rounds) != 3 || rounds[0].Failure != Reset || rounds[1].Failure != Authentication || len(input) != 0 || len(sent) != 13 || len(observed) != 3 || observed[1] == observed[2] || c != streams[1] || !streams[0].closed || streams[1].closed || clock.Pending() != 0 {
		t.Fatalf("rounds=%v observed=%v sent=%d err=%v", rounds, observed, len(sent), err)
	}
	c.Close()
}

func TestLimitsAndDeadline(t *testing.T) {
	l, err := (Limits{}).Defaults()
	if err != nil || l.Rounds != 3 || l.Samples != 3 || l.Budget != 5*time.Second {
		t.Fatal(l, err)
	}
	for _, invalid := range []Limits{{Rounds: 65535}, {Samples: 65536}, {Budget: -1}} {
		if _, err := invalid.Defaults(); err == nil {
			t.Fatal(invalid)
		}
	}
	clock := timeshim.NewFake(time.Time{})
	ctx, cancel := timeshim.WithTimeout(t.Context(), clock, time.Millisecond)
	defer cancel()
	calls := 0
	p := &stubPort{dial: func(context.Context, netip.AddrPort) (net.Conn, error) { calls++; return nil, syscall.ECONNREFUSED }}
	o := Options{Mode: Simultaneous, Policy: Policy{Clock: clock}}
	if r := o.dial(ctx, p, testAddr(2)); calls != 1 || r.redials != 0 || classify(r.err, Socket) != Reset {
		t.Fatal(r)
	}
}

func TestFailedVerdictClosesStream(t *testing.T) {
	for _, msg := range []Message{{Kind: Verdict, Round: 1, Failure: Authentication}, {Kind: Verdict, Round: 2, Commit: true}} {
		c := &stubConn{from: testAddr(2)}
		p := &stubPort{local: testAddr(1), dial: func(context.Context, netip.AddrPort) (net.Conn, error) { return c, nil }}
		input := []Message{{Kind: Start, Mode: Simultaneous, Round: 1}, {Kind: Target, Round: 1, Remote: c.from}, msg}
		o := AttemptOptions{
			Limits: Limits{Samples: -1, Rounds: 1}, Policy: Policy{Clock: timeshim.NewFake(time.Time{})},
			Signal:       Signal{Send: func(context.Context, Message) error { return nil }, Receive: func(context.Context) (Message, error) { v := input[0]; input = input[1:]; return v, nil }},
			Local:        testAddr,
			Observe:      func(context.Context, uint16, netip.AddrPort, DialFunc) (func() error, error) { return nil, nil },
			Authenticate: func(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error) { return c, [32]byte{1}, nil },
		}
		conn, _, err := attempt(t.Context(), o, func(Options) binder { return func(context.Context) (port, error) { return p, nil } })
		if conn != nil || err == nil || !c.closed || !p.closed || errors.Is(err, ErrExhausted) != (msg.Round == 1) {
			t.Fatal(conn, err)
		}
	}
}
