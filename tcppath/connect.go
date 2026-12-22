// Package tcppath establishes authenticated TCP paths over private signaling.
// Attempt coordinates evidence, fresh ports and measured releases with the
// coordinator. Connect runs one round with application-defined signaling.
package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/tcpsock"
	"github.com/djylb/timeshim"
)

// Mode selects how the local TCP stack opens the connection.
type Mode uint8

const (
	// Active dials a Passive peer.
	Active Mode = iota + 1
	// Passive listens before Exchange. Port zero selects a free port
	// shared by the listener and observation connections.
	Passive
	// Simultaneous aligns both dials using the signaling path.
	// Policy controls listening and redials.
	Simultaneous
)

// DialFunc opens a connection from the port assigned to this attempt.
type DialFunc = func(context.Context, netip.AddrPort) (net.Conn, error)

// Options describes one attempt. Exchange and Authenticate are required, run
// synchronously and must honor context cancellation.
type Options struct {
	// Sockets applies one policy to listening, observation and peer dials.
	Sockets tcpsock.Config
	Policy  Policy

	// Local specifies a concrete, unzoned global unicast or loopback IP.
	// Private addresses are allowed. Port zero reserves a free port before Exchange.
	// A failed bind never falls back to a different port.
	Local netip.AddrPort
	Mode  Mode

	// Exchange returns one host-authorized peer address once both peers
	// are ready. For native observation, use dial with ctx or a child
	// and an authorized observer address. The host can pass the dedicated,
	// authenticated observations to coord.Host.IntroduceTCP and signal
	// each candidate privately. Use dial only during Exchange. Like Local,
	// remote must be unicast or loopback, with a nonzero port and the
	// same address family. The host must authorize the exact destination.
	//
	// Connect keeps observations through authentication. It calls a
	// non-nil release exactly once, even on Exchange error or cancellation,
	// then closes any remaining observations. Return release for wrappers
	// and other attempt resources. It must return promptly.
	//holepunch:callback
	Exchange func(ctx context.Context, local netip.AddrPort, dial DialFunc) (remote netip.AddrPort, release func() error, err error)

	// Authenticate must verify the expected identity for this attempt
	// and return the connection or a wrapper that owns it. Passive checks
	// the source IP only, since NAT may change the observed source port.
	// Connect controls the socket deadlines during authentication.
	// Passive closes rejected streams and calls Authenticate for the next
	// matching source until success, cancellation or listener failure.
	//holepunch:callback
	Authenticate func(context.Context, net.Conn) (net.Conn, error)
}

// Connect exchanges candidates, opens one direct stream and authenticates
// it. Give ctx a deadline to bound the attempt. On success the caller owns
// the returned connection and canceling ctx no longer affects it.
// Any error, including a callback panic or failed release, aborts handoff.
func Connect(ctx context.Context, opts Options) (net.Conn, error) {
	r := connectRound(ctx, opts, opts.bind, 0)
	return r.conn, r.err
}

type binder func(context.Context) (port, error)

func validPeer(local, remote netip.AddrPort) bool {
	remote = netaddr.Unmap(remote)
	return netaddr.TCPPeerIP(remote.Addr()) && netaddr.TCPDestination(local, remote)
}

func connectRound(ctx context.Context, o Options, bind binder, budget time.Duration) (r opened) {
	defer func() {
		if r.err != nil {
			r.err = classified(r.err, classify(r.err, ReasonSocket))
		}
	}()
	if life.IsNil(ctx) || o.Exchange == nil || o.Authenticate == nil || o.Policy.Clock != nil && life.IsNil(o.Policy.Clock) {
		return opened{err: errors.New("invalid context, callbacks or clock")}
	}
	if err := life.Cause(ctx); err != nil {
		return opened{err: err}
	}
	o.Local = netaddr.Unmap(o.Local)
	if !netaddr.TCPPeerIP(o.Local.Addr()) || o.Mode < Active || o.Mode > Simultaneous {
		return opened{err: errors.New("invalid local IP or mode")}
	}
	p, err := bind(ctx)
	if err != nil {
		return opened{err: err}
	}
	o.Local = p.LocalAddr()
	observations := life.New(ctx)
	remote, release, err := o.exchange(ctx, p.DialContext, observations)
	remote = netaddr.Unmap(remote)
	if err == nil && !validPeer(o.Local, remote) {
		err = errors.New("invalid peer endpoint")
	}
	if err != nil {
		reason := classify(err, ReasonSignaling)
		if reason == ReasonReset {
			reason = ReasonObservation
		}
		r.err = classified(err, reason)
	} else if ctx.Err() == nil {
		if budget > 0 {
			var cancel context.CancelFunc
			ctx, cancel = timeshim.WithTimeout(ctx, o.Policy.Clock, budget)
			defer cancel()
		}
		r = o.openAuthenticated(ctx, p, remote)
	}
	if release != nil {
		var cleanup error
		pe := life.Safe("tcppath.release", func() { cleanup = release() })
		r.err = errors.Join(r.err, cleanup, pe)
	}
	r.err = errors.Join(r.err, observations.Close(-1), p.Close(), life.Cause(ctx))
	if r.err != nil {
		if !life.IsNil(r.conn) {
			closeStream(r.conn)
		}
		r.conn = nil
	}
	return r
}

// A valid source IP is only a filter. Another machine behind that
// address must not be able to consume the sole authenticated handoff.
func (o Options) openAuthenticated(ctx context.Context, p port, remote netip.AddrPort) opened {
	var rejected error
	for {
		r := o.open(ctx, p, remote)
		if r.err != nil {
			if rejected != nil {
				r.err = errors.Join(rejected, r.err)
			}
			return r
		}
		raw := r.conn
		if err := life.Cause(ctx); err != nil {
			closeStream(raw)
			r.conn, r.err = nil, err
			return r
		}
		conn, err := o.authenticate(ctx, raw)
		if err == nil {
			r.conn = conn
			return r
		}
		closeStream(raw)
		if !life.IsNil(conn) && conn != raw {
			closeStream(conn)
		}
		rejected = classified(err, ReasonAuthentication)
		if _, panicErr := errors.AsType[*life.PanicError](err); o.Mode != Passive || ctx.Err() != nil || panicErr {
			r.conn, r.err = nil, rejected
			return r
		}
	}
}

func closeStream(c net.Conn) { _ = life.Safe("tcppath.close", func() { _ = c.Close() }) }

func endpoint(a net.Addr) netip.AddrPort { return netaddr.Unmap(netaddr.AddrPortOf(a)) }

func (o Options) exchange(ctx context.Context, source DialFunc, observations *life.Group) (remote netip.AddrPort, release func() error, err error) {
	dial := func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if err := life.Cause(observations.Context()); err != nil {
			return nil, err
		}
		c, dialErr := source(ctx, dst)
		if dialErr != nil {
			return nil, dialErr
		}
		// Keep ownership even if Exchange panics before returning release.
		if !observations.Own("observation", c) {
			return nil, net.ErrClosed
		}
		return c, nil
	}
	pe := life.Safe("tcppath.exchange", func() {
		remote, release, err = o.Exchange(ctx, o.Local, dial)
	})
	if pe != nil {
		return netip.AddrPort{}, nil, pe
	}
	return remote, release, err
}

func (o Options) authenticate(ctx context.Context, raw net.Conn) (conn net.Conn, err error) {
	// Reject a kernel self-connect before running the handshake.
	if endpoint(raw.LocalAddr()) == endpoint(raw.RemoteAddr()) {
		return nil, errors.New("self connection")
	}
	restore := life.InterruptDeadline(ctx, raw.SetDeadline)
	pe := life.Safe("tcppath.authenticate", func() { conn, err = o.Authenticate(ctx, raw) })
	err = errors.Join(err, pe, restore())
	if err == nil && life.IsNil(conn) {
		err = errors.New("authentication returned no connection")
	}
	return conn, err
}
