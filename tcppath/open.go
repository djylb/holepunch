package tcppath

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/timeshim"
)

// Reason is the outcome of one TCP round. The zero value denotes success.
type Reason string

// Failure reasons reported by a local or remote endpoint.
const (
	ReasonObservation    Reason = "observation"
	ReasonPeer           Reason = "peer_failed"
	ReasonReset          Reason = "reset_or_refused"
	ReasonTimeout        Reason = "timeout"
	ReasonWrongSource    Reason = "wrong_source"
	ReasonAuthentication Reason = "authentication"
	ReasonPortBusy       Reason = "port_busy"
	ReasonUnsupported    Reason = "unsupported"
	ReasonCanceled       Reason = "canceled"
	ReasonSignaling      Reason = "signaling"
	ReasonSocket         Reason = "socket"
)

// Valid reports whether the reason is a known outcome, including success.
func (r Reason) Valid() bool {
	switch r {
	case "", ReasonObservation, ReasonPeer, ReasonReset, ReasonTimeout, ReasonWrongSource, ReasonAuthentication, ReasonPortBusy, ReasonUnsupported, ReasonCanceled, ReasonSignaling, ReasonSocket:
		return true
	}
	return false
}

// Error preserves the underlying socket, callback or cancellation error.
type Error struct {
	Reason Reason
	Err    error
}

// Error reports the reason and the underlying failure.
func (e *Error) Error() string { return fmt.Sprintf("tcppath: %s: %v", e.Reason, e.Err) }

// Unwrap returns the underlying failure.
func (e *Error) Unwrap() error { return e.Err }

// Keep a single classification even when joining cleanup and context errors.
func classified(err error, reason Reason) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	return &Error{Reason: reason, Err: err}
}

func protocolError(detail string) error {
	return &Error{Reason: ReasonSignaling, Err: errors.New(detail)}
}

func classify(err error, fallback Reason) Reason {
	var te *Error
	var ne net.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &te):
		return te.Reason
	case errors.Is(err, context.Canceled):
		return ReasonCanceled
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout():
		return ReasonTimeout
	case errors.Is(err, errors.ErrUnsupported):
		return ReasonUnsupported
	case errors.Is(err, syscall.EADDRINUSE) || winsock(err, 10048):
		return ReasonPortBusy
	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || winsock(err, 10061) || winsock(err, 10054):
		return ReasonReset
	default:
		return fallback
	}
}
func winsock(err error, n syscall.Errno) bool { return runtime.GOOS == "windows" && errors.Is(err, n) }

// Policy controls simultaneous opens. Zero values select the defaults.
type Policy struct {
	Clock timeshim.Clock
	// Redials counts additional dials after refusal or reset (default 5).
	// A negative value disables redialing.
	Redials int
	// RedialDelay starts at 2 ms by default and doubles between resets.
	// A negative delay means no wait.
	RedialDelay time.Duration
	// ListenTail bounds the extra wait for an incoming connection after
	// the final dial fails. Zero selects 20 ms. Negative leaves the wait
	// to the socket context, including any round budget.
	ListenTail time.Duration
	// DisableListener selects outbound only. Windows always dials only in
	// simultaneous mode. Passive mode always listens.
	DisableListener bool
}

type port interface {
	LocalAddr() netip.AddrPort
	DialContext(context.Context, netip.AddrPort) (net.Conn, error)
	Close() error
}
type listener interface {
	port
	Accept() (net.Conn, error)
	SetDeadline(time.Time) error
}

func (o Options) bind(ctx context.Context) (port, error) {
	if o.Mode == Passive || o.Mode == Simultaneous && !o.Policy.DisableListener && runtime.GOOS != "windows" {
		return o.Sockets.Listen(ctx, o.Local)
	}
	return o.Sockets.NewDialer(ctx, o.Local)
}

type opened struct {
	conn     net.Conn
	err      error
	redials  int
	started  time.Time
	accepted bool
}

func (o Options) dial(ctx context.Context, p port, dst netip.AddrPort) opened {
	cfg := o.Policy
	if cfg.Redials == 0 {
		cfg.Redials = 5
	}
	if cfg.RedialDelay == 0 {
		cfg.RedialDelay = 2 * time.Millisecond
	}
	clock := timeshim.Or(cfg.Clock)
	var r opened
	for {
		if err := life.Cause(ctx); err != nil {
			r.err = err
			return r
		}
		if r.redials == 0 {
			r.started = clock.Now()
		}
		r.conn, r.err = p.DialContext(ctx, dst)
		if o.Mode != Simultaneous || r.redials >= cfg.Redials || classify(r.err, ReasonSocket) != ReasonReset {
			return r
		}
		if end, ok := ctx.Deadline(); ok && clock.Now().Add(max(0, cfg.RedialDelay)).Compare(end) >= 0 {
			return r
		}
		if cfg.RedialDelay > 0 {
			if err := timeshim.Sleep(ctx, clock, cfg.RedialDelay); err != nil {
				r.err = err
				return r
			}
			cfg.RedialDelay += min(cfg.RedialDelay, time.Duration(1<<63-1)-cfg.RedialDelay)
		}
		r.redials++
	}
}

func accept(ctx context.Context, l listener, dst netip.AddrPort, exact bool) opened {
	restore := life.InterruptDeadline(ctx, l.SetDeadline)
	defer func() { _ = restore() }()
	wrong := false
	for {
		c, err := l.Accept()
		if err != nil {
			err = errors.Join(err, life.Cause(ctx))
			if wrong {
				err = &Error{ReasonWrongSource, err}
			}
			return opened{err: err, accepted: true}
		}
		src := endpoint(c.RemoteAddr())
		if src == dst || !exact && src.Addr() == dst.Addr() {
			return opened{conn: c, accepted: true}
		}
		wrong = true
		_ = c.Close()
		if err := life.Cause(ctx); err != nil {
			return opened{err: &Error{ReasonWrongSource, err}, accepted: true}
		}
	}
}

// Join the losing open before authentication. A reset can leave the listener
// as the only way to receive a late SYN during backoff and a short tail.
func (o Options) open(ctx context.Context, p port, dst netip.AddrPort) opened {
	l, ok := p.(listener)
	if !ok {
		return o.dial(ctx, p, dst)
	}
	if o.Mode == Passive {
		return accept(ctx, l, dst, false)
	}
	g := life.New(ctx)
	results := make(chan opened, 2)
	g.Go("tcp.accept", func(ctx context.Context) { results <- accept(ctx, l, dst, true) })
	g.Go("tcp.dial", func(ctx context.Context) { results <- o.dial(ctx, p, dst) })
	var winner, outbound opened
	collect := func(r opened) {
		if !r.accepted {
			outbound = r
		}
		switch {
		case winner.conn != nil:
			if r.conn != nil {
				_ = r.conn.Close()
			}
		case r.conn != nil || winner.err == nil || classify(r.err, ReasonSocket) == ReasonWrongSource:
			winner = r
		}
	}
	var timer *timeshim.ChanTimer
	var tail <-chan time.Time
wait:
	for pending := 2; pending > 0; pending-- {
		select {
		case r := <-results:
			collect(r)
			if winner.conn != nil {
				break wait
			}
			if pending == 2 && !r.accepted && o.Policy.ListenTail >= 0 {
				d := o.Policy.ListenTail
				if d == 0 {
					d = 20 * time.Millisecond
				}
				timer = timeshim.NewTimer(timeshim.Or(o.Policy.Clock), d)
				tail = timer.C
			}
		case <-tail:
			break wait
		case <-g.Context().Done():
			break wait
		}
	}
	if timer != nil {
		timer.Stop()
	}
	_ = g.Close(-1)
	close(results)
	for r := range results {
		collect(r)
	}
	if winner.conn == nil {
		if classify(winner.err, ReasonSocket) != ReasonWrongSource && outbound.err != nil {
			// Do not lose an explicit refusal when a concurrent listener
			// subsequently runs out of time.
			winner.err = classified(outbound.err, classify(outbound.err, ReasonSocket))
		}
		if winner.err == nil {
			winner.err = life.Cause(g.Context())
		}
		winner.err = errors.Join(winner.err, life.Cause(ctx))
	}
	winner.redials, winner.started = outbound.redials, outbound.started
	return winner
}
