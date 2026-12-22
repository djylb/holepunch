package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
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
	if r := accept(t.Context(), p, testAddr(2), true); classify(r.err, ReasonSocket) != ReasonWrongSource {
		t.Fatal(r.err)
	}
}

func TestFailures(t *testing.T) {
	for err, want := range map[error]Reason{syscall.ECONNREFUSED: ReasonReset, syscall.ECONNRESET: ReasonReset, context.DeadlineExceeded: ReasonTimeout, syscall.EADDRINUSE: ReasonPortBusy, errors.ErrUnsupported: ReasonUnsupported, context.Canceled: ReasonCanceled, &Error{ReasonAuthentication, syscall.ECONNRESET}: ReasonAuthentication} {
		if got := classify(err, ReasonSocket); got != want {
			t.Errorf("%v: %s", err, got)
		}
	}
	var calls int
	o := Options{Local: testAddr(1), Mode: Simultaneous, Exchange: func(context.Context, netip.AddrPort, DialFunc) (netip.AddrPort, func() error, error) {
		panic("unexpected exchange")
	}, Authenticate: func(context.Context, net.Conn) (net.Conn, error) { panic("unexpected authentication") }}
	r := connectRound(t.Context(), o, func(context.Context) (port, error) { calls++; return nil, syscall.EADDRINUSE }, 0)
	if calls != 1 || classify(r.err, ReasonSocket) != ReasonPortBusy {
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
	limits, _ := (Limits{}).Defaults()
	for n := uint16(1); n <= 3; n++ {
		mode := Simultaneous
		if n == 1 {
			mode = Active
		}
		input = append(input, Message{Kind: KindStart, Limits: limits, Round: n, Mode: mode})
		if n != 1 {
			for i := uint16(1); i <= 3; i++ {
				input = append(input, Message{Kind: KindEcho, Round: n, Sequence: i})
			}
		}
		reason := [...]Reason{"", ReasonReset, ReasonAuthentication, ""}
		input = append(input, Message{Kind: KindTarget, Round: n, Remote: testAddr(20)}, Message{Kind: KindVerdict, Round: n, Failure: reason[n], Commit: n == 3, Retry: n < 3})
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
	if err != nil || len(rounds) != 3 || rounds[0].Failure != ReasonReset || rounds[1].Failure != ReasonAuthentication || len(input) != 0 || len(sent) != 13 || len(observed) != 3 || observed[1] == observed[2] || c != streams[1] || !streams[0].closed || streams[1].closed || clock.Pending() != 0 {
		t.Fatalf("rounds=%v observed=%v sent=%d err=%v", rounds, observed, len(sent), err)
	}
	c.Close()
}

func TestLimitsAndDeadline(t *testing.T) {
	l, err := (Limits{}).Defaults()
	if err != nil || l.Rounds != 3 || l.Samples != 3 || l.Budget != 5*time.Second {
		t.Fatal(l, err)
	}
	for _, invalid := range []Limits{{Rounds: 65535}, {Samples: 65536}} {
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
	if r := o.dial(ctx, p, testAddr(2)); calls != 1 || r.redials != 0 || classify(r.err, ReasonSocket) != ReasonReset {
		t.Fatal(r)
	}
}

func TestFailedVerdictClosesStream(t *testing.T) {
	for _, msg := range []Message{{Kind: KindVerdict, Round: 1, Failure: ReasonAuthentication}, {Kind: KindVerdict, Round: 2, Commit: true}} {
		c := &stubConn{from: testAddr(2)}
		p := &stubPort{local: testAddr(1), dial: func(context.Context, netip.AddrPort) (net.Conn, error) { return c, nil }}
		input := []Message{{Kind: KindStart, Mode: Simultaneous, Limits: Limits{Samples: -1, Rounds: 1, Budget: 5 * time.Second}, Round: 1}, {Kind: KindTarget, Round: 1, Remote: c.from}, msg}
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

type waitingListener struct {
	*stubPort
	waiting, interrupted chan struct{}
}

func (l *waitingListener) Accept() (net.Conn, error) {
	close(l.waiting)
	<-l.interrupted
	return nil, context.DeadlineExceeded
}
func (l *waitingListener) SetDeadline(d time.Time) error {
	if !d.IsZero() {
		close(l.interrupted)
	}
	return nil
}

func TestListenerTail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct{ tail, want time.Duration }{
			{0, 22 * time.Millisecond}, {time.Millisecond, 3 * time.Millisecond}, {-1, time.Second},
		} {
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			p := &waitingListener{&stubPort{dial: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, syscall.ECONNRESET }}, make(chan struct{}), make(chan struct{})}
			o := Options{Mode: Simultaneous, Policy: Policy{Redials: 1, ListenTail: tc.tail}}
			r := o.open(ctx, p, testAddr(2))
			cancel()
			if elapsed := time.Since(start); elapsed != tc.want || r.redials != 1 || classify(r.err, ReasonSocket) != ReasonReset {
				t.Fatalf("tail %v elapsed %v result %+v", tc.tail, elapsed, r)
			}
		}
	})
}

func TestPassiveRejectsFirstHandshake(t *testing.T) {
	first, second := &stubConn{from: testAddr(3)}, &stubConn{from: testAddr(4)}
	p := &stubListener{stubPort: &stubPort{local: testAddr(1)}, queue: []net.Conn{first, second}}
	o := Options{Local: p.local, Mode: Passive,
		Exchange: func(context.Context, netip.AddrPort, DialFunc) (netip.AddrPort, func() error, error) {
			return testAddr(2), nil, nil
		},
		Authenticate: func(_ context.Context, c net.Conn) (net.Conn, error) {
			if c == first {
				return nil, errors.New("wrong identity")
			}
			if !first.closed {
				t.Error("first stream still open")
			}
			return c, nil
		},
	}
	r := connectRound(t.Context(), o, func(context.Context) (port, error) { return p, nil }, 0)
	if r.err != nil || r.conn != second || second.closed || !p.closed {
		t.Fatal(r)
	}
	second.Close()
}

func TestObservationRefused(t *testing.T) {
	p := &stubPort{local: testAddr(1), dial: func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, syscall.ECONNREFUSED }}
	o := Options{Local: p.local, Mode: Active,
		Exchange: func(ctx context.Context, _ netip.AddrPort, dial DialFunc) (netip.AddrPort, func() error, error) {
			_, err := dial(ctx, testAddr(3))
			return testAddr(2), nil, err
		},
		Authenticate: func(context.Context, net.Conn) (net.Conn, error) { panic("unexpected") },
	}
	r := connectRound(t.Context(), o, func(context.Context) (port, error) { return p, nil }, 0)
	var e *Error
	if !errors.As(r.err, &e) || e.Reason != ReasonObservation || !errors.Is(r.err, syscall.ECONNREFUSED) || strings.Count(r.err.Error(), "tcppath:") != 1 {
		t.Fatal(r.err)
	}
}

func TestPassiveStopsOnActiveFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		l, _ := (Limits{Budget: -time.Second}).Defaults()
		p := &waitingListener{&stubPort{local: testAddr(1)}, make(chan struct{}), make(chan struct{})}
		input := []Message{
			{Kind: KindStart, Round: 1, Mode: Passive, Limits: l},
			{Kind: KindTarget, Round: 1, Remote: testAddr(2)},
			{Kind: KindActiveResult, Round: 1, Failure: ReasonReset},
			{Kind: KindVerdict, Round: 1, Failure: ReasonReset, PeerFailure: ReasonReset},
		}
		o := AttemptOptions{
			Limits: Limits{Budget: -1}, Local: testAddr, Reachable: true,
			Observe:      func(context.Context, uint16, netip.AddrPort, DialFunc) (func() error, error) { return nil, nil },
			Authenticate: func(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error) { panic("unexpected") },
			Signal: Signal{
				Send: func(_ context.Context, m Message) error {
					if m.Failure != "" {
						t.Error("incorrect local failure", m)
					}
					return nil
				},
				Receive: func(ctx context.Context) (Message, error) {
					if d, ok := ctx.Deadline(); !ok || d.Sub(start) != time.Minute {
						t.Error("unexpected stage deadline", d)
					}
					m := input[0]
					input = input[1:]
					if m.Kind == KindActiveResult {
						<-p.waiting
					}
					return m, nil
				},
			},
		}
		c, rounds, err := attempt(ctx, o, func(Options) binder { return func(context.Context) (port, error) { return p, nil } })
		if c != nil || !errors.Is(err, ErrExhausted) || classify(err, "") != ReasonPeer || len(rounds) != 1 || rounds[0].Failure != "" || rounds[0].PeerFailure != ReasonReset || !p.closed || time.Since(start) != 0 {
			t.Fatal(rounds, err)
		}
	})
}

func TestStartProtocolErrors(t *testing.T) {
	for _, m := range []Message{
		{Kind: KindStart, Round: 1, Mode: Simultaneous, Limits: Limits{Samples: 2, Rounds: 3, Budget: 5 * time.Second}},
		{Kind: KindStart, Round: 2}, {Kind: KindEcho, Round: 1}, {Kind: KindStart, Round: 1, Failure: "unknown"},
	} {
		o := AttemptOptions{
			Local: testAddr, Signal: Signal{Send: func(context.Context, Message) error { return nil }, Receive: func(context.Context) (Message, error) { return m, nil }},
			Observe:      func(context.Context, uint16, netip.AddrPort, DialFunc) (func() error, error) { panic("unexpected") },
			Authenticate: func(context.Context, uint16, net.Conn) (net.Conn, [32]byte, error) { panic("unexpected") },
		}
		_, _, err := Attempt(t.Context(), o)
		var te *Error
		if !errors.As(err, &te) || te.Reason != ReasonSignaling || errors.Is(err, ErrLimitsMismatch) != (m.Limits.Samples == 2) {
			t.Fatal(err)
		}
	}
}
