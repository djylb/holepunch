# quicpath

`quicpath` delivers certificate-pinned QUIC connections over confirmed UDP
paths. Install it alongside the root module when your application needs QUIC.

```sh
go get github.com/djylb/holepunch/standalone/quicpath
```

## One dedicated signal

Create a long-lived endpoint to share one local certificate and fixed-port
registry. `Connect` consumes the supplied signal and returns a `Direct`
once the local TLS handshake has verified the peer on a confirmed UDP route.
An incoming request can call the same method as an outgoing request. Use
`ExpectRole` when the application protocol requires a particular local role.

```go
direct, err := endpoint.Connect(ctx, sig, quicpath.PathOptions{
	Peer:       peerID,
	VerifyPeer: verifyKnownPin,
})
if err != nil {
	return err
}
defer direct.Close()

if err := applicationRoundTrip(ctx, direct.QUIC()); err != nil {
	direct.Reject(err)
	return err
}
direct.Confirm()
```

`Peer` is an optional identifier from the authenticated signaling carrier.
Each side supplies its own identifier for the *remote* peer. `VerifyPeer` is
optional. It receives a copy of that identifier and the SHA-256 digest of
the certificate the peer presented. A trusted out-of-band directory can bind
this digest to the expected identity. Without the callback, the application
trusts the coordinator to deliver the correct pin. An empty `Peer` also
skips the callback and uses only the signaled pin. Distribute the result of
`endpoint.LocalPin()` through the independent channel if you use one.
Each endpoint generates a self-signed certificate unless
`EndpointConfig.Certificate` supplies one, such as a long-lived device
identity whose pin the directory already knows.

The endpoint verifies the advertised pin on each full TLS handshake. A
local mismatch or `VerifyPeer` rejection ends this attempt before delivery.
The remote peer may observe a TLS alert after its local handshake completed.
`Confirm` records the first successful application round trip on a live
connection. Read the timestamp from `Confirmation()`. `Route()` describes
the selected UDP route and `Diagnostics()` returns the UDP measurements.

The QUIC connection returned by `direct.QUIC()` is borrowed. Close the
`Direct` to release its resources. Once `Connect` succeeds, the attempt's
context can be canceled. The endpoint retains the ability to close every
connection it delivered.

## Maintain a route across network changes

`Maintain` accepts a long-lived context and a factory that transfers a new
signal on every attempt. The factory may open a private signaling stream
or receive a new one from an authenticated queue. `AttemptInfo.Number`
increases with every call, and `Decided` gives the mode requested for this
attempt after local authorization. The effective mode may tighten during
protocol negotiation.

In this example, `attach` queues a connection for application admission.
After completing a request and response, its owner calls `Confirm`. If the
connection cannot serve the application, call `Reject(cause)`. `retire`
removes only the route with the indicated generation.

```go
func watch(ctx context.Context, e *quicpath.Endpoint, peer holepunch.PeerID,
	open quicpath.OpenFunc, attach func(uint64, *quicpath.Direct),
	retire func(uint64), observe func(quicpath.PathEvent),
) (err error) {
	p := e.Maintain(ctx, open, quicpath.PathOptions{Peer: peer})
	defer func() { err = errors.Join(err, p.Close()) }()
	for ev := range p.Events() {
		switch ev.Kind {
		case quicpath.Up:
			attach(ev.Attempt, ev.Direct)
		case quicpath.Down:
			retire(ev.Attempt)
		case quicpath.Retrying, quicpath.Parked, quicpath.Blocked:
			observe(ev)
		}
	}
	return p.Err()
}
```

Give `Events()` one reader. Its buffer holds two events, enough for one
per live generation. When it is full, supervision pauses at the next
event send.
Other callers may inspect `State()`, use `Current()` for the latest live
generation, or use `Wait(ctx)` to await one. These accessors borrow the
same handle delivered in `Up`. The application's owner decides when a
connection is admitted and when each generation can be closed.

Call `NetworkChanged()` after a topology change to wake a parked attempt
or obtain a replacement while an older direct connection still serves
traffic. A replacement's `Up` may arrive before the previous connection's
`Down`. Up to two generations can remain live while streams drain.
`Blocked` reports that both slots are occupied. Closing an old generation
lets a pending replacement proceed. Closing the current generation requests
a fresh one while supervision remains active. Use `Path.Close()` when the
application has finished with the whole route.

`Retrying` carries the delay that the path will observe. `Parked` carries
its next wake-up time, or a zero time when it awaits a network change.
A denial or pin failure terminates the scope. `Revoke(cause)` ends it and
waits for both generations to close, including a connection still draining.
`Err()` exposes the terminating cause once the event channel closes.

## Explicit multiple connections

Set `EndpointConfig.Sockets.MaxPaths` above one to request multiple confirmed
UDP routes. `ConnectSet` consumes the signal and returns a `TransportSet`.
`Routes()` describes the available paths. Use `Open(ctx, index)` to select
one, or `OpenAny(ctx)` to use a confirmed alternative within the shared
transport deadline. Every opened connection runs its own pinned handshake.

For replacement within a set, the initiator can use
`OpenBackup(ctx, previous)` while the responder uses `OpenAny(ctx)`.
The backup must differ in its local socket or remote address.
`ErrNoBackup` means the set has no eligible alternative. Closing a direct
connection from an explicit set releases that connection. Closing the set
releases all its connections, transports, mappings and sockets.

## Timing and errors

The default `OpenTimeout` is 15 seconds for authorization and signal
acquisition together. `AttemptTimeout` defaults to 240 seconds including
the UDP protocol and QUIC handshake. A negative value removes the
corresponding endpoint timeout. The parent context and protocol budgets
still bound each attempt. QUIC idle and keepalive defaults follow the UDP
path recommendation. Set declarative transport options in `EndpointConfig.QUIC`.

Use `errors.Is` to distinguish `quicpath.ErrPin`, `quicpath.ErrNoPin`,
`quicpath.ErrRole`, `holepunch.ErrDenied` and context cancellation. For
an established connection wait on `Direct.Done()` and inspect `Direct.Err()`.
Peer shutdown and idle expiry can match `quicpath.ErrPeerClosed` and
`quicpath.ErrIdleTimeout`. Local release matches `holepunch.ErrClosed`.
