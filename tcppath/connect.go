// Package tcppath makes one authenticated TCP connection using a candidate
// supplied by the application's existing signaling channel. The application
// agrees on TCP roles in advance, independently of authentication roles.
// No probes or separate discovery service are required.
package tcppath

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/tcpsock"
)

// Mode selects how the local TCP stack opens the connection.
type Mode uint8

const (
	// Active dials a Passive peer. With port zero, Exchange must supply
	// an authorized candidate without dialing an observer.
	Active Mode = iota + 1
	// Passive listens before Exchange. Port zero selects a free port
	// shared by the listener and observation connections.
	Passive
	// Simultaneous dials another Simultaneous peer without listening.
	// Both sides need explicit ports. Success depends on timing and
	// support for simultaneous open along the path.
	Simultaneous
)

// DialFunc opens a connection from the port assigned to this attempt.
type DialFunc = func(context.Context, netip.AddrPort) (net.Conn, error)

// Options describes one attempt. Both callbacks are required, run
// synchronously and must honor context cancellation.
type Options struct {
	// Local specifies a concrete, unzoned global unicast or loopback IP.
	// Private addresses are allowed. Use a dedicated nonzero
	// port for same-port observation unless Passive selects it for you.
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
	//holepunch:callback
	Authenticate func(context.Context, net.Conn) (net.Conn, error)
}

// Connect exchanges candidates, opens one direct stream and authenticates
// it. Give ctx a deadline to bound the attempt. On success the caller owns
// the returned connection and canceling ctx no longer affects it.
// Any error, including a callback panic or failed release, aborts handoff.
func Connect(ctx context.Context, opts Options) (net.Conn, error) {
	if life.IsNil(ctx) || opts.Exchange == nil || opts.Authenticate == nil {
		return nil, errors.New("tcppath: context, Exchange and Authenticate are required")
	}
	if err := life.Cause(ctx); err != nil {
		return nil, err
	}
	opts.Local = netaddr.Unmap(opts.Local)
	switch {
	case !unicast(opts.Local.Addr()):
		return nil, errors.New("tcppath: invalid local IP")
	case opts.Mode < Active || opts.Mode > Simultaneous:
		return nil, errors.New("tcppath: invalid mode")
	case opts.Mode == Simultaneous && opts.Local.Port() == 0:
		return nil, errors.New("tcppath: simultaneous open requires a nonzero local port")
	}

	observations := life.New(ctx)
	raw, release, err := open(ctx, opts, observations)
	var conn net.Conn
	if err == nil && ctx.Err() == nil {
		conn, err = opts.authenticate(ctx, raw)
	}
	if release != nil {
		var cleanup error
		pe := life.Safe("tcppath.release", func() { cleanup = release() })
		err = errors.Join(err, cleanup, pe)
	}
	err = errors.Join(err, observations.Close(0), life.Cause(ctx))
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		if !life.IsNil(conn) && conn != raw {
			_ = life.Safe("tcppath.close", func() { _ = conn.Close() })
		}
		return nil, err
	}
	return conn, nil
}

func endpoint(a net.Addr) netip.AddrPort { return netaddr.Unmap(netaddr.AddrPortOf(a)) }

func unicast(ip netip.Addr) bool {
	return ip.Zone() == "" && (ip.IsGlobalUnicast() || ip.IsLoopback())
}

func open(ctx context.Context, o Options, observations *life.Group) (raw net.Conn, release func() error, err error) {
	var ep *tcpsock.Endpoint
	var dial DialFunc
	if o.Mode == Passive {
		ep, err = tcpsock.Listen(ctx, o.Local)
		if err != nil {
			return nil, nil, err
		}
		o.Local = ep.LocalAddr()
		dial = ep.DialContext
		// Close interrupts Accept. Join the cancellation callback before
		// handing off the stream, including when Accept raced with Close.
		closed := make(chan error, 1)
		stop := context.AfterFunc(ctx, func() { closed <- ep.Close() })
		defer func() {
			if stop() {
				err = errors.Join(err, ep.Close())
			} else {
				err = errors.Join(err, <-closed)
			}
		}()
	} else if o.Local.Port() != 0 {
		// On Windows all opens from this port must share one reservation.
		d, e := tcpsock.NewDialer(ctx, o.Local)
		if e != nil {
			return nil, nil, e
		}
		defer func() { err = errors.Join(err, d.Close()) }()
		dial = d.DialContext
	}

	remote, release, err := o.exchange(ctx, dial, observations)
	if err != nil || ctx.Err() != nil {
		return nil, release, err
	}
	remote = netaddr.Unmap(remote)
	if !protocol.UsableEndpoint(protocol.FamilyOf(o.Local.Addr()), remote) || !unicast(remote.Addr()) || remote == o.Local {
		return nil, release, errors.New("tcppath: invalid peer endpoint")
	}
	if ep == nil {
		if dial == nil {
			raw, err = tcpsock.DialContext(ctx, o.Local, remote)
		} else {
			raw, err = dial(ctx, remote)
		}
		return raw, release, err
	}
	for {
		raw, err = ep.Accept()
		if err != nil || endpoint(raw.RemoteAddr()).Addr() == remote.Addr() {
			return raw, release, err
		}
		_ = raw.Close()
	}
}

func (o Options) exchange(ctx context.Context, source DialFunc, observations *life.Group) (remote netip.AddrPort, release func() error, err error) {
	dial := func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if source == nil {
			return nil, errors.New("tcppath: same-port observation requires a nonzero local port")
		}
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
	// An ephemeral source port was unknown when validating the candidate.
	if endpoint(raw.LocalAddr()) == endpoint(raw.RemoteAddr()) {
		return nil, errors.New("tcppath: self connection")
	}
	restore := life.InterruptDeadline(ctx, raw.SetDeadline)
	pe := life.Safe("tcppath.authenticate", func() { conn, err = o.Authenticate(ctx, raw) })
	err = errors.Join(err, pe, restore())
	if err == nil && life.IsNil(conn) {
		err = errors.New("tcppath: Authenticate returned no connection")
	}
	return conn, err
}
