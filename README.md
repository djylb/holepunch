# holepunch

Direct TCP and UDP connections for Go. Choose a TCP byte stream, a raw
UDP session or certificate-pinned QUIC over UDP. The TCP path works with
your existing signaling service and needs no external STUN server.

The application authenticates the peers on its signaling channels and
authorizes their pairing. The library schedules both TCP and UDP attempts.
TCP uses reachability evidence, same-port observations and synchronized
opens. UDP measures NAT behavior and chooses a plan for the pair. In both cases the application decides when to switch
traffic, drain a previous path or keep using a relay.

Requires Go 1.26.

## Install

```bash
go get github.com/djylb/holepunch
```

## TCP or UDP?

| Task | Entry point |
| --- | --- |
| Connect two peers over TCP | [TCP rendezvous](#tcp-rendezvous) |
| Bind a TCP listener and dial from its port | `tcpsock.Listen` and `Endpoint.DialContext` |
| Request a gateway lease or an IPv6 firewall opening | [`portmapper`](#open-a-port-in-the-router) |
| Keep a TCP or UDP port open to strangers through a NAT | [`portkeep`](#keep-a-port-open) |
| Observe a socket with a STUN server of your choice | `stun.QueryTCP` or `stun.Query` |
| Establish a raw UDP path | `holepunch.Punch` |
| Run QUIC over the confirmed UDP path | `standalone/quicpath` |

## UDP features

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

## Packages

| Package                                     | Contents                                                              |
|---------------------------------------------|-----------------------------------------------------------------------|
| `github.com/djylb/holepunch`                | client: `Punch`, `Options`, `Session`, `Result`, `Error`              |
| `github.com/djylb/holepunch/coord`          | `CoordinateTCP`, `Host.IntroduceTCP`, UDP pairing and observer configuration    |
| `github.com/djylb/holepunch/natprobe`       | standalone NAT observer, observer groups and address discovery        |
| `github.com/djylb/holepunch/plan`           | the planner contract: `Planner` and the values it reads and returns   |
| `github.com/djylb/holepunch/portkeep`       | TCP and UDP ports held open through a NAT, and the reachability check |
| `github.com/djylb/holepunch/portmapper`     | UPnP IGD, NAT-PMP and PCP port mapping and IPv6 firewall openings     |
| `github.com/djylb/holepunch/protocol`       | control messages, NAT traits, plans and reasons shared by both sides  |
| `github.com/djylb/holepunch/stun`           | STUN Binding messages, client queries and minimal servers             |
| `github.com/djylb/holepunch/tcppath`        | authenticated TCP attempts, round diagnostics and single opens |
| `github.com/djylb/holepunch/tcpsock`        | same-port TCP listeners and outgoing connections |
| `github.com/djylb/holepunch/udpsock`        | UDP socket helpers: ICMP error reports, TTL / hop limit, truncation   |
| `github.com/djylb/holepunch/hostaddr`       | the host's addresses classified as loopback, LAN, public or overlay   |
| `github.com/djylb/holepunch/nattest`        | in-process NAT and network simulator for tests                        |
| `github.com/djylb/holepunch/holepunchtest`  | bounded in-memory signaling and an explicit test authorization policy |
| `github.com/djylb/holepunch/standalone/quicpath`       | part of the standalone module: QUIC over the punched paths, with pinned peers       |
| `github.com/djylb/holepunch/standalone/...` | separate module: a complete server and clients built on the library   |

`stun`, `udpsock` and `hostaddr` are useful on their own; `hostaddr` and the
`portmapper` gateway lookup read the host's interfaces and routes with
`github.com/djylb/netmon`. The time source is a `timeshim.Clock` from
`github.com/djylb/timeshim`. A nil clock is the real one.

## Usage

### TCP rendezvous

Run [`tcppath.Attempt`](tcppath/example_test.go) at each endpoint and
`coord.CoordinateTCP` at the coordinator. Use one address family and two
dedicated private signaling channels per attempt. Give all three calls an
overall deadline and the same `tcppath.Limits`. Each `KindStart` includes
the coordinator's effective limits. A mismatch returns
`tcppath.ErrLimitsMismatch` before observation. Close both channels when
coordination ends and discard the signal on any protocol error. The
library supplies message values. Your callbacks
choose the encoding, cap frame sizes, handle cancellation and bind messages
to the authenticated pair and current attempt.

1. Set `Reachable` when a public address matches the observed address, a
   current gateway lease allows inbound traffic or the operator configured
   an inbound address. If either side has evidence, the coordinator tries
   one active/passive round first. The responder listens if both qualify.
   The passive endpoint filters by source IP, closes rejected streams and
   keeps accepting after failed authentication. The coordinator forwards
   the active outcome in `KindActiveResult` once both targets were issued.
   An active failure stops the passive wait immediately.
2. Otherwise, or after an unsuccessful inbound round, both peers dial.
   `Local` supplies a concrete local address per round. Port zero requests a
   fresh port. Use the supplied dial function in `Observe` to authenticate a
   dedicated TCP observation from that port. The library holds observations
   through direct authentication and releases each round's sockets.
3. On the coordinator, implement `Introduce` with
   `host.IntroduceTCP(ctx, a, b)` on both current observations. Use
   `coord.HostConfig{Policy: policy, NoObserver: true}` for TCP alone.
   The host borrows the connections and checks the pair policy. A proxy,
   an unrelated TCP stream or a UDP mapping cannot establish this source.
   Authorize exact destinations, including any explicit lease, before
   sending them. Check local routing policy in the endpoint's `Receive`.
4. The coordinator takes the minimum echo RTT on each signal and delays
   the faster side by half the difference when the setup deadline permits.
   Each new round repeats observation and sampling. Neither endpoint needs
   the other endpoint's clock.
5. `Authenticate` verifies the expected identity and returns the connection
   with a shared 32-byte binding unique to this stream, attempt and round.
   TLS roles are independent of dial direction. The coordinator compares
   both bindings and calls `Recheck` before committing. Only a committed
   stream belongs to the caller. Canceling the attempt after handoff leaves
   it open.

Zero values select three simultaneous rounds, three echoes per link and
five seconds each for setup and the socket handshake. A negative `Rounds`
or `Samples` disables that step. A negative `Budget` leaves all stage
deadlines to the calling context. Either endpoint reporting unsupported
sockets ends the attempt without another round.

`tcppath.Policy` allows five redials after reset or refusal, starting
at 2 ms and doubling. Negative `Redials` disables them. Negative
`RedialDelay` removes the wait. On supported systems the simultaneous
listener covers the dials and backoffs. After the final dial fails,
`ListenTail` allows another 20 ms by default. A negative tail leaves
the wait to the round context. Use `DisableListener` for outbound-only
opens. In the [early-reset model](e2e/tcpnat/README.md) listening added
no successes over redialing. A separate test isolates an inbound SYN
during backoff. Choosing a default for real networks still needs field data.

Inspect `Round.Failure` for local diagnostics and `Round.PeerFailure` for
the other endpoint's report. A local success can still be uncommitted.
`errors.Is` detects `tcppath.ErrExhausted`. Use `errors.As` with
`*tcppath.Error` for the cause. `ReasonObservation` identifies a refusal
or reset during observation, `ReasonReset` a direct open failure of that
kind, `ReasonPeer` a peer failure without a local failure, and
`ReasonSignaling` a signaling or protocol error.

For single rounds use [`tcppath.Connect`](tcppath/example_test.go).
For custom lifetimes use `tcpsock.Listen` or `tcpsock.NewDialer`. Both
hold the chosen port until Close and leave returned streams open. Use a
dedicated port. `Listen` accepts a wildcard. The IPv4 wildcard serves
IPv4 only and the IPv6 wildcard serves both families where supported.
Each wildcard dial uses the system route or `tcpsock.Config.Source` to
select a concrete source. `NewDialer` requires a concrete address.

`tcpsock.Config.Interface` selects the egress interface.
`Control` can apply additional socket policy. System keepalives are off
unless `KeepAlive.Enable` is set. Provide application probes as needed.

| Platform | Simultaneous open and port ownership |
| --- | --- |
| Linux, Android | A listener can accept while dialing. An outbound-only dialer holds a bound socket. Reuse is shared with cooperating sockets. |
| macOS, iOS | Concurrent listening and dialing use address and port reuse. On macOS a process running as the same user can bind the dialer's held port with `SO_REUSEPORT`. The application controls background execution. |
| Windows | Outbound only for simultaneous opens. Observations and dials share a Winsock reservation. Explicit passive opens still listen. |
| Other systems | Socket setup returns an error matching `errors.ErrUnsupported`. |

An observation is evidence of a mapping to one destination. It does not
prove that another peer can connect. For an explicit gateway lease, keep
the `portmapper.Lease` and close it before the listener.
Use separate leases for TCP and UDP even when the port numbers match.

For a standard STUN endpoint, call `stun.QueryTCP` sequentially on the same
connection. You can serve this protocol yourself with
`stun.ServerConfig.ServeTCP`. The library never selects a third-party TCP
server on its own; `stun.DefaultTCPServers` lists public ones to pass on,
and only `portkeep` queries periodically. Close the stream on a failed transaction.

### Open a port in the router

`portmapper` asks the router for the opening with PCP, NAT-PMP or UPnP,
whichever it speaks, and renews it until the lease is closed. Share one
`Mapper` in a process and open as many ports with it as you like.

```go
mapper := portmapper.New(portmapper.Config{
	Network: holepunch.SystemNetwork(),
	Watch:   true, // notice at once that the router restarted or this host moved
})
defer func() { _ = mapper.Close() }()

lease, err := mapper.Open(ctx, portmapper.Request{
	Network:      "tcp",
	Internal:     netip.MustParseAddrPort("0.0.0.0:8080"), // follows this host's address
	ExternalPort: 443,
	Exact:        true, // this port or none; otherwise it is a suggestion
	Description:  "my server",
	Claim:        stored, // of the last run, or the zero value
})
if taken, ok := errors.AsType[*portmapper.PortTakenError](err); ok {
	log.Printf("%d belongs to %v %q", taken.Port, taken.Holder.Internal, taken.Holder.Description)
}
if err != nil {
	return err
}
defer func() { _ = lease.Close() }()
for {
	info, changed := lease.Info()
	log.Println(info.External, info.Method) // External is invalid while the opening is lost
	store(lease.Claim())
	select {
	case <-changed:
	case <-ctx.Done():
		return nil
	}
}
```

- `Lease.Claim` is a small value to store as JSON. After a crash the next run
  takes the opening over with it, or removes it with `Mapper.Remove`. What
  cannot be shown to be yours stays.
- `Lease.Leave` ends a lease before a planned restart: the opening stays in
  the router for the rest of its lifetime, and the call returns the `Claim`
  to store for the next run.
- `Request.SameGateway` ends the lease when the host is in another network,
  for programs that ask their user before they open a port there. By default
  a lease follows the host.
- `Mapper.Probe` opens nothing and tells which methods the router answers,
  its external address and why a method does not work. `GatewayID` tells one
  router from another at the same address.
- `Mapper.List` returns the mappings a UPnP router shows, whoever made them.
  PCP and NAT-PMP cannot list: the error then matches `ErrNoList`.
- A renewal that fails is tried again, and a lost opening comes back by
  itself. Time this machine spent asleep counts, and setting its clock does
  not.

An opening is what the router agreed to. Whether strangers get in, past
another NAT or a firewall, is for `portkeep` to find out.

### Keep a port open

`portkeep` binds one local port, listens on it and keeps connections or
flows from the same port to STUN servers alive, so that the NAT keeps the
port mapped. Two observers are in use at a time and failed ones are replaced.

```go
port, err := portkeep.ListenTCP(ctx, portkeep.Config{
	Network:   holepunch.SystemNetwork(),
	Observers: stun.DefaultTCPServers(),
	Checkers:  []string{checkerAddr}, // runs a portkeep.Checker
})
if err != nil {
	return err
}
defer func() { _ = port.Close() }()
go serve(port) // a net.Listener
for {
	state, changed := port.State()
	log.Println(state.Outside, state.Reachable)
	select {
	case <-changed:
	case <-ctx.Done():
		return nil
	}
}
```

`State.Reachable` is true only after a `portkeep.Checker`, at an address the
port never contacted, got in and arrived at this very port. Many NATs map
the port and still admit nobody else: it is then false. Without a checker it
is unknown. `ListenUDP` does the same for a `net.PacketConn`, and
`Config.Mapper` adds a mapping in the router. A `portkeep.Asker` does the same
check for a listener or socket of your own.

### Pair two UDP peers on the server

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

### Deliver one QUIC connection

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

### Keep a direct route available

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

The [QUIC module guide](standalone/quicpath/README.md) includes the event loop and
explicit multi-path operations.

### Deliver native UDP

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

### Configuration and failure diagnostics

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

## Tools

The building blocks are packages of their own:

```go
// The public address of a UDP socket, from a STUN server.
mapped, err := stun.Query(ctx, conn, stunServer)

// Windows reports ICMP errors on unconnected UDP sockets; switch them off,
// and read past them when a socket keeps them on.
_ = udpsock.DisableICMPReports(conn)
if udpsock.IsICMPReport(err) { /* an earlier datagram's fate: read on */ }

// The host's addresses, and which ones are on an overlay network.
addrs, err := hostaddr.List()
for _, a := range addrs {
	fmt.Println(a.Addr(), a.Interface, a.Kind) // lan, public, overlay or loopback
}

// A network change: the usable addresses differ from the last read.
go hostaddr.Watch(ctx, 0, func(now []hostaddr.Addr) { /* find new paths */ })
```

## Standalone server and clients

The `standalone` module builds three commands:

- `holepunchd`: TLS control server with coordinator and NAT observer;
- `holepunch`: TCP forwarding over QUIC on the punched path;
- `holepunch-diag`: connectivity diagnostics, among them `keep` and
  `checker` to try whether a NAT lets strangers in.

```bash
git clone https://github.com/djylb/holepunch
cd holepunch/standalone
go install ./cmd/...

# Set PROBE_IP to the server address and AUTH_TOKEN to the shared token.
# The server prints its certificate pin at start.
holepunchd -listen :4343 -probe-ip "$PROBE_IP" -auth-token "$AUTH_TOKEN"

# Set SERVER to the control address including port, and PIN to the printed pin.
# TARGET and LISTEN are the service and local forwarding addresses including ports.
holepunch host    -server "$SERVER" -pin "$PIN" -auth-token "$AUTH_TOKEN" -id "$HOST_ID" -target "$TARGET"
holepunch connect -server "$SERVER" -pin "$PIN" -auth-token "$AUTH_TOKEN" -id "$HOST_ID" -listen "$LISTEN"
```

Pass `-ipv4-only` to `holepunchd` to restrict punching to IPv4.

The server needs TCP 4343 and UDP 3478-3480 (`-probe-port`, `-probe-ports`)
open. For optional third-party measurements set `-stun HOST:PORT` on the server
and `-third-party-stun` on participating clients. Run
any command with `-h` for all flags.

Set `-accept-background` on both `holepunch host` and `holepunch connect` to
accept extended background reconnect attempts. Both default to foreground operation.

Upgrade the root module, QUIC module and standalone programs together. The
standalone request ID correlates registration, matchmaking and transport
reports. Each attempt receives its own internal UDP session identifier.

## Testing

`nattest` simulates NATs, routers and links in process: a test runs real
clients, a coordinator and natprobe across it, and with a `timeshim.Fake`
(`nattest.WithClock` and the same `Env.Clock` on hosts and endpoints)
tests can advance protocol time explicitly. QUIC uses its own transport
clock. `holepunchtest.SignalPair()` provides a bounded, full-duplex message
channel for one client–host link. Use a separate pair for each side.
`holepunchtest.AllowAll()` supplies an explicit test host policy.

```bash
make static                                   # pinned linters, field alignment and 32-bit checks
make ci                                       # fmt, build, vet, lintcheck, static and race tests
go test ./e2e/                                # end-to-end matrix on simulated NATs
HOLEPUNCH_E2E_LEVEL=nightly go test ./e2e/    # full matrix, ablation and fault runs
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
