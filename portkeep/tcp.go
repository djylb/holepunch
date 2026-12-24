package portkeep

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/stun"
)

const (
	tcpInterval   = 30 * time.Second
	acceptBacklog = 128
	acceptErrors  = 100 // in a row before the listener counts as broken
	acceptPause   = 10 * time.Millisecond
)

// TCP is a kept TCP port. It is a net.Listener for the connections that come
// in, whichever way they come.
type TCP struct {
	k        *keeper
	accepted chan net.Conn
}

var _ net.Listener = (*TCP)(nil)

// ListenTCP opens a TCP port, connects from it to the observers and keeps
// doing so until Close. ctx bounds the opening only. It fails when the port
// cannot be opened; whatever fails later is in the State.
func ListenTCP(ctx context.Context, cfg Config) (*TCP, error) {
	cfg, err := withDefaults(cfg, tcpInterval)
	if err != nil {
		return nil, err
	}
	t := &TCP{k: newKeeper(cfg, "tcp"), accepted: make(chan net.Conn, acceptBacklog)}
	t.k.open = func(ctx context.Context, local netip.AddrPort) (socket, error) {
		e, err := cfg.listenTCP(ctx, local)
		if err != nil {
			return nil, err
		}
		return &tcpSocket{k: t.k, e: e, accepted: t.accepted}, nil
	}
	if err := t.k.start(ctx); err != nil {
		return nil, err
	}
	return t, nil
}

// State returns the current state and a channel that is closed when it
// changes. Call State again then.
func (t *TCP) State() (state State, changed <-chan struct{}) { return t.k.State() }

// Accept returns the next incoming connection, which the caller owns.
// Connections of a [Checker] are answered and not returned. Up to 128
// connections wait to be accepted; more are closed.
func (t *TCP) Accept() (net.Conn, error) {
	done := t.k.g.Context().Done()
	select {
	case <-done:
	default:
		select {
		case c := <-t.accepted:
			return c, nil
		case <-done:
		}
	}
	return nil, &net.OpError{Op: "accept", Net: "tcp", Addr: t.Addr(), Err: net.ErrClosed}
}

// Addr returns the local address, a *net.TCPAddr.
func (t *TCP) Addr() net.Addr {
	s, _ := t.k.State()
	return net.TCPAddrFromAddrPort(s.Local)
}

// Close gives the port up: it ends the connections to the observers, removes
// the opening in the router and closes the connections nobody accepted. The
// accepted ones stay open. It waits for all of it, 5 s at most, and may be
// called more than once.
func (t *TCP) Close() error {
	err := t.k.stop()
	for {
		select {
		case c := <-t.accepted:
			_ = c.Close()
		default:
			return err
		}
	}
}

type tcpSocket struct {
	k        *keeper
	e        Endpoint
	accepted chan<- net.Conn
}

func (s *tcpSocket) local() netip.AddrPort { return netaddr.Unmap(s.e.LocalAddr()) }

func (s *tcpSocket) close() { _ = life.Safe("Endpoint.Close", func() { _ = s.e.Close() }) }

func (s *tcpSocket) run(ctx context.Context) error {
	stop := life.OnDone(ctx, s.close)
	defer stop()
	probes := life.New(ctx)
	defer func() { _ = probes.Close(-1) }()
	for failed := 0; ; {
		c, err := s.e.Accept()
		if err != nil {
			failed++
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || failed >= acceptErrors {
				return err
			}
			sleep(ctx, acceptPause)
			continue
		}
		failed = 0
		// A probe takes its time, and the next connection must not wait.
		if s.k.asker.expected(netaddr.Canon(netaddr.AddrPortOf(c.RemoteAddr()))) == nil {
			s.deliver(c)
		} else if !probes.Go("portkeep.probe", func(ctx context.Context) {
			if c := s.k.asker.FilterConn(ctx, c); c != nil {
				s.deliver(c)
			}
		}) {
			_ = c.Close()
		}
	}
}

func (s *tcpSocket) deliver(c net.Conn) {
	select {
	case s.accepted <- c:
	default:
		_ = c.Close()
	}
}

func (s *tcpSocket) connect(ctx context.Context, remote netip.AddrPort) (link, error) {
	c, err := s.e.DialContext(ctx, remote)
	if err != nil {
		return nil, err
	}
	return &tcpLink{conn: c}, nil
}

// tcpLink is a connection to a STUN server that is asked again and again.
type tcpLink struct {
	conn net.Conn

	mu     sync.Mutex // guards the fields below and the deadline while idling
	idling bool
	poked  bool
}

func (l *tcpLink) ask(ctx context.Context) (netip.AddrPort, error) { return stun.QueryTCP(ctx, l.conn) }

func (l *tcpLink) poke() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.poked = true
	if l.idling {
		_ = l.conn.SetReadDeadline(time.Now())
	}
}

// idle reads, although nothing should come, to notice at once when the
// server closes the connection.
func (l *tcpLink) idle(ctx context.Context, d time.Duration) error {
	stop := life.OnDone(ctx, l.poke)
	defer stop()
	if err := l.setIdling(true, d); err != nil {
		return err
	}
	n, err := l.conn.Read(make([]byte, 1))
	var ne net.Error
	switch {
	case n > 0:
		return errors.New("unexpected data")
	case errors.As(err, &ne) && ne.Timeout(): // time to ask again
	case err != nil:
		return err
	}
	_ = l.setIdling(false, 0)
	return ctx.Err()
}

func (l *tcpLink) setIdling(on bool, d time.Duration) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.idling = on
	if !on {
		l.poked = false
		return nil
	}
	if l.poked {
		d = 0
	}
	return l.conn.SetReadDeadline(time.Now().Add(d))
}

func (l *tcpLink) close() {
	// The same port has to be able to connect to the same server again, and
	// a connection that ends in order would block that for a minute or more.
	if c, ok := l.conn.(interface{ SetLinger(sec int) error }); ok {
		_ = c.SetLinger(0)
	}
	_ = l.conn.Close()
}
