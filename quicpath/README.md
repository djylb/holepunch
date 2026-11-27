# quicpath

`github.com/djylb/holepunch/quicpath` runs QUIC ([quic-go](https://github.com/quic-go/quic-go))
on the UDP sockets a `holepunch.Session` hands over: one QUIC connection — a
pipe — per confirmed path, mutually authenticated with certificate pins that
travel through the coordinator.

It is a separate module so that the holepunch module does not depend on
quic-go.

```sh
go get github.com/djylb/holepunch/quicpath
```

## Usage

```go
id, err := quicpath.NewIdentity("my-app") // one identity serves any number of sessions
if err != nil {
	return err
}

sess, err := holepunch.Punch(ctx, ctl, holepunch.Options{
	TransportMode: "quic",
	TransportData: id.TransportData(), // announces the certificate pin to the peer
})
if err != nil {
	return err
}

conf, err := id.TLSConfig(sess.Result()) // pins the certificate the peer announced
if err != nil {
	_ = sess.Close()
	return err
}
var conn *quicpath.Conn
if sess.Result().Role == protocol.RoleInitiator {
	conn, err = quicpath.Dial(ctx, sess, conf, nil)
} else {
	conn, err = quicpath.Accept(ctx, sess, conf, nil)
}
if err != nil {
	_ = sess.Close()
	return err
}
defer conn.Close() // the QUIC connection, its transport, then the session

st, err := conn.QUIC().OpenStreamSync(ctx)
if err != nil {
	return err
}
defer st.Close()
```

- `Dial` (initiator) and `Accept` (responder) use confirmed paths and wait
  at most the session's `TransportTimeout`. The responder takes connections from
  each path's confirmed peer address. The initiator tries the primary first and
  divides remaining time among the confirmed alternatives. On success the `Conn` owns the
  session. On an ordinary failure the caller can immediately reuse the session.
  When the context ends during cleanup, a `*CleanupPendingError` wraps the
  cancellation or timeout. Reuse or detach sockets only after `pending.Wait()` returns nil.
  A cleanup failure wraps `ErrCleanupFailed` and discards the session. If discarding the session, call `sess.Close()` directly.
  The cleanup worker terminates once in-flight socket methods return.
- `Identity` is a self-signed certificate; `TLSConfig` checks the peer's
  certificate against the pin in `Result.PeerTransportData` on every handshake
  and never resumes a TLS session. Any other `tls.Config` works too, as long as
  it names an application protocol (`NextProtos`).
- The QUIC keep-alive period and idle timeout default to the path's keepalive
  advice; a `quic.Config` passed in overrides them field by field.
- The raw socket needs no residual filter: holepunch's late handshake packets
  are dropped by QUIC as non-QUIC datagrams.

## Upgrading an active relay

Install the relay as the application's route for new streams before starting
the upgrade. Run the following function in the worker that owns upgrades for
one peer. The application's `roundTrip` implements each role's part of its
request/response protocol and verifies bidirectional traffic under the supplied
context. `useForNew` installs the direct
connection for future streams and assumes ownership of it. Existing streams
retain the route on which they were opened.

```go
func upgrade(ctx context.Context, ctl net.Conn, opts holepunch.Options, id *quicpath.Identity,
	roundTrip func(context.Context, protocol.Role, *quic.Conn) error, useForNew func(*quicpath.Conn),
) error {
	opts.TransportMode, opts.TransportData = "quic", id.TransportData()
	sess, err := holepunch.Punch(ctx, ctl, opts)
	if err != nil {
		return err
	}
	result := sess.Result()
	tlsConf, err := id.TLSConfig(result)
	if err != nil {
		_ = sess.Close()
		return err
	}
	connect := quicpath.Dial
	if result.Role == protocol.RoleResponder {
		connect = quicpath.Accept
	}
	direct, err := connect(ctx, sess, tlsConf, nil)
	if err != nil {
		_ = sess.Close()
		return err
	}
	if err := roundTrip(ctx, result.Role, direct.QUIC()); err != nil {
		_ = direct.Close()
		return err
	}
	sess.ConfirmTransport(direct.Path())
	useForNew(direct)
	return nil
}
```

The first accepted confirmation records its time and path in
`sess.Result().Transport`. Export this snapshot from the application,
including after the session closes. If the direct pipe dies, route new
streams to the relay and schedule an upgrade through the same per-peer
worker. Within a punched session, `Dial` tries its confirmed alternatives.
The application owns the authenticated control channel and coalesces
requests to open a fresh session for that peer.

## Liveness

`Conn.Done()` is closed when the pipe dies and `Conn.Err()` says why:
`ErrIdleTimeout` (the path went silent), `ErrPeerClosed` (the peer closed or
reset the connection), `ErrClosed` (closed on this side) — each wrapping
quic-go's own error — or quic-go's error as is. An upper layer watches `Done`
and replaces or drops the pipe.

## Several paths

With `holepunch.Options.MaxPaths` above 1 a session holds extra paths, possibly
sharing a socket with the primary one. An `Endpoint` owns the session and one
QUIC transport per socket, and runs a pipe on any path:

```go
ep, err := quicpath.NewEndpoint(sess, conf, nil)
if err != nil {
	_ = sess.Close()
	return err
}
defer ep.Close() // every pipe, the transports, the session

open := ep.Dial
if sess.Result().Role == protocol.RoleResponder {
	open = ep.Accept
}
for i := range ep.Paths() {
	pipe, err := open(ctx, i)
	if err != nil {
		return err
	}
	// Use pipe. The endpoint closes it when the session ends.
}
```

Keep this endpoint when a pipe fails. For the initial authenticated
connection the initiator can call `ep.DialAny(ctx)` and the responder
`ep.AcceptAny(ctx)`. For a replacement call `ep.DialBackup(ctx, previous)`
while the peer calls `ep.AcceptAny(ctx)`. Each operation has one total
transport timeout. The dial skips the previous socket and remote address
combination. `ErrNoBackup` means the session has no confirmed alternative.

Use the relay while checking the replacement with an application-level
request and response. If the attempt fails, open a fresh control stream
through the peer's shared `holepunch.PeerRetry`. Individual pipe closure
releases that connection. Closing the endpoint releases every socket and
mapping in the punched session.
