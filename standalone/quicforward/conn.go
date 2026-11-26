package quicforward

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync/atomic"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch/quicpath"
	"github.com/djylb/holepunch/standalone/client"
)

// Conn is a forward connection: a quicpath pipe on a confirmed path of a
// session's punched socket.
type Conn struct {
	confirmed atomic.Bool // first completed application exchange on this QUIC connection
	sess      *client.Session
	pipe      *quicpath.Conn
	qc        *quic.Conn
}

// QUIC returns the QUIC connection.
func (c *Conn) QUIC() *quic.Conn { return c.qc }

// confirm records this connection's first application exchange in the punched
// session. Concurrent first streams can complete their receipts in any order.
func (c *Conn) confirm() bool {
	if !c.confirmed.CompareAndSwap(false, true) {
		return false
	}
	return c.sess.Holepunch().ConfirmTransport(c.pipe.Path())
}

// alive reports whether the QUIC connection is still up.
func (c *Conn) alive() bool { return c.pipe.Err() == nil }

// Close closes the QUIC connection, its transport and the session's
// socket, releasing a port mapping. It is idempotent.
func (c *Conn) Close() error { return c.pipe.Close() }

// tlsConfig checks that sess is a pinned QUIC session and returns this
// side's TLS configuration, which pins the peer's certificate.
func tlsConfig(sess *client.Session, id *Identity) (*tls.Config, error) {
	res := sess.Result()
	if res.TransportMode != Mode {
		return nil, fmt.Errorf("%w: transport mode %q", ErrTransport, res.TransportMode)
	}
	conf, err := id.TLSConfig(res)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTransport, err)
	}
	return conf, nil
}

// Accept waits for the dialer's QUIC connection on the host side of sess,
// for at most the session's TransportTimeout. Only a connection from the
// punched peer address whose certificate has the peer's pin is accepted;
// the listener is closed once it is. On success the Conn owns the socket.
// For a wrapped *quicpath.CleanupPendingError, Wait must return nil before
// reusing or detaching sockets. ErrCleanupFailed means the session was discarded.
// Other errors return ownership to the caller.
func Accept(ctx context.Context, sess *client.Session, id *Identity) (*Conn, error) {
	conf, err := tlsConfig(sess, id)
	if err != nil {
		return nil, err
	}
	pipe, err := quicpath.Accept(ctx, sess.Holepunch(), conf, nil)
	if err != nil {
		return nil, fmt.Errorf("quicforward: accept: %w", err)
	}
	return &Conn{sess: sess, pipe: pipe, qc: pipe.QUIC()}, nil
}

// Dial connects QUIC to the host side of sess within the session's
// TransportTimeout, trying the confirmed paths. A certificate failure ends
// the dial. On success the Conn owns the socket; on error the caller keeps
// sess with the same CleanupPendingError ownership rules as Accept.
func Dial(ctx context.Context, sess *client.Session, id *Identity) (*Conn, error) {
	conf, err := tlsConfig(sess, id)
	if err != nil {
		return nil, err
	}
	pipe, err := quicpath.Dial(ctx, sess.Holepunch(), conf, nil)
	if err != nil {
		return nil, fmt.Errorf("quicforward: %w", err)
	}
	return &Conn{sess: sess, pipe: pipe, qc: pipe.QUIC()}, nil
}
