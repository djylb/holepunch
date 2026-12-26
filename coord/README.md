# coord

Pairs two authenticated peers and coordinates their UDP or TCP hole punch. This
guide covers the server and what each peer does with the resulting path. For
TCP see [tcppath](../tcppath/README.md).

## What happens in a UDP punch

- **NAT measurement.** A built-in observer server measures each client's
  mapping, filtering and port allocation from several ports, verifies the
  reported addresses with a return-path cookie, and can add third-party STUN
  observations as a second view. When enabled, clients query up to eight
  STUN servers per address family concurrently and wait at most 150 ms.
- **One plan per NAT pair.** Cone and restricted NATs start with a direct
  round. Sequential symmetric NATs get port prediction with paired send
  orders. Random symmetric NATs get bounded birthday rounds. Pairs that cannot
  connect fail fast with a reason the caller can act on.
- **Synchronized rounds.** The coordinator aligns both clients' start times
  from their control-link round-trip times and adjusts each round from what
  the previous one observed.
- **Background mode.** When the caller is already relaying, a slow, low-rate
  birthday round raises the chance of a direct path without bursts of
  traffic.
- **Network friendliness.** Native observer and peer datagrams use session encryption,
  fresh nonces and no constant bytes. The observer routing label uses a
  public nonce-derived mask, so observers of the wire can correlate queries.
  Each token holder shares the AEAD key and can generate valid role fields.
  Bind the peer's transport identity to the authenticated control channel.
  The first datagram of a flow carries its sealed payload in a STUN Binding
  Request. A host's observers wrap replies so a new return flow can open
  even when the initial request was lost.
  Separately, `SocketOptions.ThirdPartySTUN` permits plaintext mapping queries.
  Send rate, new targets and distinct ports are capped per session.
- **Many network shapes.** IPv4 and IPv6, dual stack, same LAN, same host,
  shared upstream NAT, clients on the server's own LAN, UPnP/NAT-PMP/PCP port
  mapping, and overlay interfaces. Overlays rank last and can be excluded.
- **Several paths.** Optionally hand over more than one confirmed path, for
  example one per address family.
- **Bounded resources.** Every session has hard limits on packets, sockets,
  goroutines and time. Panics in callbacks are contained, and everything is
  released when the session ends.

## Pair two UDP peers on the server

Create one host for the lifetime of the service. Supply the application's
authorization function, which receives the identities established by the
signaling transport. A missing `PolicyFuncs.Pair` denies the pair.

```go
host, err := coord.NewHost(ctx, coord.HostConfig{
	Policy:      holepunch.PolicyFuncs{Pair: authorize},
	PublicAddrs: advertisedAddrs,
})
if err != nil {
	return err
}
defer host.Close()

// Each connection is a dedicated protected stream after the application header.
pair, err := host.Open(ctx,
	coord.Peer{ID: initiatorID, Signal: holepunch.StreamSignal(connA)},
	responderID, coord.PairOptions{},
)
if err != nil {
	return err
}

// The initiator can probe while the authenticated responder connects.
connB, addresses, err := awaitResponder(ctx, responderID, pair.Done())
if err != nil {
	pair.Abort(protocol.ReasonPeerOffline, "responder_unavailable")
	return err
}
result, err := pair.Join(holepunch.StreamSignal(connB), coord.JoinOptions{Addresses: addresses})
```

`Open` authorizes both identities before sharing probe addresses or keys and
takes ownership of the initiator's signal. Call `Join` with the expected
responder's authenticated signal before the bind deadline. `Join` takes
ownership of that signal and waits for the UDP protocol to finish. Select on
`pair.Done()` while waiting for the responder to stop waiting if the pair ends.
`Abort` sends a reason and detail to any attached peer awaiting a path.
Use `result.SessionID` to correlate the outcome and `result.Reported` to see
which peers supplied final path and packet statistics. Measure application-level
success at the endpoints.

The host binds its observers at startup. `HostConfig.BasePort` and
`PortCount` select a port range. Use `PublicAddrs` to announce addresses
for wildcard listeners, or `Groups` for a specific binding, alternate
address or optional group. `Host.Diagnose()` lists bound and announced
addresses and startup warnings. To lend a socket, provide an exclusively
readable and writable `Base` with cleared deadlines. Its owner can use it
again after `Host.Close()` returns.

To enable third-party measurements, set `HostConfig.STUN` and enable
`SocketOptions.ThirdPartySTUN` at the participating endpoints. The host
refreshes STUN addresses in the background and advertises them after resolution.
`HostConfig.Targets = coord.TargetsVerifiedOnly` restricts public targets
to verified observations. A client seen only on the server's LAN can use
that LAN with a peer on the same network. Under the default bounded target
policy a remote peer can try its self-reported public STUN or mapped
addresses with a limited packet grant. `NoObserver` explicitly selects
bounded operation without measurements and requires `TargetsBounded`.

A coordinator that must not show an address of its own, for example behind
a proxy, sets `NoObserver` together with `STUN`. Peers that permit
`ThirdPartySTUN` then learn their addresses from those servers on the socket
they punch with, and report them over the signal. The host opens no socket and
resolves the servers only when a pair opens. Nothing is verified, so only
direct attempts at the reported addresses are planned: a NAT that maps each
destination to another port is usually not passed.

## Deliver native UDP

After exchanging any application headers, give `Punch` the protected
stream. Complete the handshake first when providing a `*tls.Conn`.
An application with message-based signaling can implement `Signal`
directly. Each send and receive carries exactly one bounded control frame.
Provide confidentiality, peer authentication and ordered, exactly-once
delivery within that attempt. Closing or canceling must wake blocked I/O.

```go
sess, err := holepunch.Punch(ctx, holepunch.StreamSignal(conn), holepunch.Options{
	Sockets: holepunch.SocketOptions{MaxPaths: 2},
})
if err != nil {
	return err
}
defer sess.Close()
pc := sess.FilterResidual(sess.PacketConn())
peer := net.UDPAddrFromAddrPort(sess.Result().Path.RemoteAddr)
_, err = pc.WriteTo(payload, peer)
```

`Punch` closes the signal before returning. The session owns the confirmed
sockets and their mappings. `FilterResidual` discards late handshake
packets. `PacketConns` lists distinct sockets, which may serve more than one
path. Use `Session.Detach()` to take ownership of all sockets and mapping
releases. The bare UDP application sends its own keepalives using the
selected path's guidance.

## Deliver one QUIC connection

Create a `quicpath.Endpoint` for each local identity and pass a dedicated
signal for each connection. Set `PathOptions.Peer` to the authenticated
remote identity when the application has one.
`Connect` checks the local attempt policy, runs the UDP protocol, selects
the actual role and verifies the presented certificate before returning.

```go
ep, err := quicpath.NewEndpoint(quicpath.EndpointConfig{ALPN: appProtocol})
if err != nil {
	return err
}
defer ep.Close()

d, err := ep.Connect(ctx, sig, quicpath.PathOptions{Peer: peerID})
if err != nil {
	return err
}
defer d.Close()
if err := roundTrip(ctx, d.QUIC()); err != nil {
	d.Reject(err)
	return err
}
d.Confirm()
```

`roundTrip` is the application's request and response. Use
`PathOptions.VerifyPeer` to compare the actual peer pin against an
independently authenticated binding. Use `Endpoint.LocalPin()` to publish the
local pin through that channel. With an empty `PathOptions.Peer`, the endpoint
checks the signaled certificate pin without calling `VerifyPeer`.

`coord.HostConfig.Announce` returns explicit observer addresses for each peer.
The callback receives the initiator's `Peer.Addresses` or the responder's
`JoinOptions.Addresses`. Explicit addresses, including loopback and
link-local addresses, precede automatically discovered addresses. Only pass a
peer's reported server address when the control carrier reaches the host directly.

Set `HostConfig.Families` to `[]protocol.Family{protocol.FamilyUDP4}` for
IPv4-only punching. `PairOptions.Families` can narrow the host's selection
for one pair. Empty lists add no restriction. If the host and pair lists
have no common family, `Open` returns an error. Each client uses the families
allowed by both the host's offer and its own `SocketOptions.Families`.
The address-family settings also work with `TargetsBounded`.

`HostConfig.PortMapping` sets the switches and lease limit sent to both peers.
`PairOptions.PortMapping` can replace that policy for one pair. Each peer's
local limits can further restrict the offered methods and lease. A peer needs
a local `SocketOptions.PortMapper` to use gateway mappings.

## Keep a direct route available

Use one `Endpoint.Maintain(ctx, open, opt)` per authorization scope and
share the returned `Path` between requests for that route. Supply a
factory that opens a fresh dedicated signal or takes one from an
authenticated incoming queue. Each attempt runs `Policy.BeforeAttempt`
before the factory. The factory receives the effective local mode in
`AttemptInfo.Decided`. Background operation requires an offer from the host
and agreement from both endpoints.

Give `Path.Events()` a single reader. On `Up`, inspect the direct
connection and choose when to admit it for application traffic. On
`Down`, retire that event's generation. The path schedules retries and
reports their delay or parking deadline. Feed network changes into
`Path.NetworkChanged()`. The old generation can serve existing streams
while the replacement connects. When two generations are still in use,
`Blocked` asks the owner to release one after draining it. Other goroutines
can call `Wait(ctx)` to borrow the current direct connection. End the
authorization scope with `Revoke(cause)` or release the path with `Close()`.

The [QUIC module guide](../standalone/quicpath/README.md) includes the event loop and
explicit multi-path operations.

## Configuration and failure diagnostics

- `Env` supplies the clock, network operations and logger. Zero values use
  the system clock and network with silent logging.
- `SocketOptions` selects local addresses, interface, port, path count,
  port mapper and probe limits. `Families` limits which UDP families can
  probe or punch. An empty `Families` list follows `LocalAddrs` when set and
  allows both families otherwise. `Endpoint` shares fixed ports between
  concurrent paths. If a configured port is occupied, new attempts can
  use an ephemeral port. `Endpoint.SetLocalPort` retries a configured
  port even when called with the same value.
- `errors.As` retrieves a `*holepunch.Error` with the protocol reason and
  available diagnostics. `errors.Is` identifies cancellation,
  authorization denial, certificate failures and local port conflicts.
  `Session.Diagnostics()` and `Direct.Diagnostics()` return snapshots of
  NAT observations, rounds, counters and timing.
- `PairOptions.PreferredFamily` can favor a previously successful family
  when fresh measurements support it. Probe budgets and authorization apply
  on every attempt.
