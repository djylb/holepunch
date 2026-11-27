// Package quicpath runs QUIC (quic-go) on the sockets a holepunch Session
// hands over: one QUIC connection — a pipe — per confirmed path.
//
// # Usage
//
// Each side builds the TLS configuration of its role and connects; the
// initiator dials, the responder accepts:
//
//	id, _ := quicpath.NewIdentity("my-app")      // once; one serves any number of sessions
//	opts := holepunch.Options{TransportMode: "quic", TransportData: id.TransportData()}
//	sess, err := holepunch.Punch(ctx, ctl, opts) // ...
//	conf, err := id.TLSConfig(sess.Result())     // pins the peer's certificate
//	var conn *quicpath.Conn
//	if sess.Result().Role == protocol.RoleInitiator {
//		conn, err = quicpath.Dial(ctx, sess, conf, nil)
//	} else {
//		conn, err = quicpath.Accept(ctx, sess, conf, nil)
//	}
//	if err != nil {
//		_ = sess.Close() // on failure the session stays the caller's
//		return err
//	}
//	defer conn.Close() // the QUIC connection, its transport and the session
//
// Dial tries the primary path first, then the confirmed alternatives within a
// single timeout. Accept listens on the confirmed paths. The Conn owns the session: its
// Close closes the QUIC connection, the QUIC transport and the Session, which
// releases the port mappings. An Endpoint runs a pipe on any confirmed path,
// extra paths included, and owns the session itself.
//
// # Authentication
//
// An Identity is a self-signed certificate whose SHA-256 pin travels to the
// peer as the session's TransportData, through the coordinator's
// authenticated control connection. Its TLSConfig checks the peer's
// certificate against the pin the peer announced (Result.PeerTransportData)
// on every handshake and never resumes a TLS session, so the two sides are
// mutually authenticated without a certificate authority. A caller with its
// own trust model passes its own tls.Config instead; it must name an
// application protocol (NextProtos).
//
// # Routing application streams
//
// An application can serve traffic over an existing relay while Punch runs.
// After the authenticated QUIC handshake, complete an application request
// and verify its matching response. Record the event with
// sess.ConfirmTransport(pipe.Path()) before routing new streams to this pipe.
// Keep the relay available while active streams drain. On path loss, try
// Endpoint.DialBackup on the initiator and Endpoint.AcceptAny on the responder.
// If they fail, use a holepunch.PeerRetry per authenticated peer to coalesce
// requests for a fresh punch on the control channel. Revalidate any
// remembered family or mapping against current observations. A new remote
// address on a shared port needs a newly confirmed path.
//
// The built-in identity uses a full handshake on each connection. A warm
// punch or a redial on an existing socket still authenticates the peer.
//
// # The path
//
// QUIC takes the raw socket, without Session.FilterResidual: the peer's late
// handshake packets that may still arrive after the handover have a first
// byte with its two high bits clear, which QUIC stacks classify as non-QUIC
// and drop, and a wrapper would cost quic-go the socket's batch and ECN
// paths. The responder takes connections from the confirmed peer address of
// the path only and refuses every other before its handshake starts.
//
// The QUIC keep-alive period and idle timeout default to the path's
// keepalive advice (Path.Keepalive.Interval and Timeout), so the QUIC
// connection keeps the NAT mappings open and notices a dead path; Dial and
// Accept wait at most the session's TransportTimeout. A quic.Config passed
// in overrides the defaults field by field.
//
// # Liveness
//
// Conn.Done is closed when the pipe dies, and Conn.Err then says why:
// ErrIdleTimeout for a path that went silent, ErrPeerClosed when the peer
// closed or reset the connection, ErrClosed after a local Close or once its
// socket was closed, or
// quic-go's own error. An upper layer running over several pipes watches
// Done and replaces or drops the pipe.
//
// # Concurrency and ownership
//
// An Endpoint initializes a listener once per active responder socket.
// Package-level Dial and Accept include socket initialization and cleanup in
// their timeout. After an ordinary error the caller may reuse its sockets
// immediately. If cleanup outlasts the context, the error is a
// *CleanupPendingError. Its Wait method returns nil when sockets can be reused or detached.
// ErrCleanupFailed means the Session has been discarded. A caller discarding the Session may close it
// immediately. Every method is safe for concurrent use and Close is idempotent.
package quicpath
