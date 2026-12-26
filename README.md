# holepunch

**Connect two machines behind NATs directly, over UDP, QUIC or TCP, without
sending their traffic through a server.**

Most devices sit behind a router that lets nobody in from outside. holepunch
gets two of them connected anyway: a small server you run measures both NATs,
tells both sides when and where to send, and steps out of the way. You get a
`net.PacketConn`, a QUIC connection or a `net.Conn`, and carry on with your own
protocol.

Use it to add direct connections to a tunnel, VPN, file transfer, game or
remote access tool that today sends everything through a relay.

```text
   peer A ── NAT ──┐                    ┌── NAT ── peer B
      │            │   your server      │            │
      ├── signal ──┴──► coordinator ◄───┴── signal ──┤     a few small messages
      │                                              │
      └────────────────── direct path ───────────────┘     all the traffic
```

## Why this one

Sending a packet from both sides at once is easy, and works for easy NATs. The
library is about the rest:

| | Simple hole punching | holepunch |
| --- | --- | --- |
| Symmetric NAT, ports handed out in order | Fails | Predicts the next port |
| Symmetric NAT with random ports on one side | Fails | Searches many ports at once, within a fixed packet budget |
| Pair that cannot connect | Runs into a timeout | Ends early, with a reason your program can act on |
| Timing | Both sides start when the message arrives | The server aligns both starts by their measured delay and adjusts every round |
| TCP | Rarely covered | Simultaneous open from the observed port, with your own signaling |
| Router with UPnP, NAT-PMP or PCP | A separate library | Built in, for UDP and TCP, IPv4 and IPv6 |
| Public STUN servers | Usually needed | Optional: your server does the measuring |
| Who may connect to whom | Up to you | Your policy function is asked before any address is shared |

It is also easy to live with:

- **No third-party dependencies** in the core module. QUIC is a module of its own.
- **Bounded.** Packets, sockets, goroutines and time have hard limits per session,
  and everything is released when it ends.
- **Testable.** A NAT simulator runs whole deployments inside `go test`, with no
  root rights and no network.
- **Modular.** Port mapping, STUN, keeping a port open and address discovery work
  without the rest.

It is not a relay. Two NATs that both use random ports usually cannot be
connected directly, and some networks block UDP. Keep a fallback for them;
holepunch tells you early when it is needed.

## Which NATs work

| Peer A | Peer B | Method |
| --- | --- | --- |
| Public address, or a port open in the router | Any | Direct |
| Cone or restricted NAT | Cone or restricted NAT | One synchronized round |
| Symmetric, ports in order | Cone, restricted or symmetric in order | Port prediction |
| Symmetric, random ports | Cone, restricted or symmetric in order | Bounded search; can run slowly in the background while you relay |
| Symmetric, random ports | Symmetric, random ports | Not attempted: reported as `hard_symmetric_random` |

IPv4 and IPv6, two peers in the same LAN, on the same host or behind the same
provider NAT are covered too. The [end-to-end tests](e2e) run these pairs, with
loss, delay and misbehaving routers.

## Try it

A ready-made server and client forward a TCP port over a direct path. The server
needs a public address with TCP 4343 and UDP 3478-3480 open.

```bash
git clone https://github.com/djylb/holepunch
cd holepunch/standalone
go install ./cmd/...

# On the server. It prints its certificate pin.
holepunchd -listen :4343 -probe-ip "$SERVER_IP" -auth-token "$TOKEN"

# On the machine with the service, for example SSH.
holepunch host -server "$SERVER_IP:4343" -pin "$PIN" -auth-token "$TOKEN" -id home -target 127.0.0.1:22

# On the other machine. Then: ssh -p 2222 127.0.0.1
holepunch connect -server "$SERVER_IP:4343" -pin "$PIN" -auth-token "$TOKEN" -id home -listen 127.0.0.1:2222
```

`holepunch-diag` shows what kind of NAT a machine is behind. More options are
[below](#standalone-server-and-clients).

## Use the library

```bash
go get github.com/djylb/holepunch
```

Requires Go 1.26.

**On each peer**, hand over a protected stream to your server. `Punch` returns
the direct path:

```go
sess, err := holepunch.Punch(ctx, holepunch.StreamSignal(conn), holepunch.Options{})
if err != nil {
	return err // a *holepunch.Error with the reason: time for your relay
}
defer sess.Close()

pc := sess.FilterResidual(sess.PacketConn()) // an ordinary net.PacketConn
peer := net.UDPAddrFromAddrPort(sess.Result().Path.RemoteAddr)
_, err = pc.WriteTo(payload, peer)
```

**On the server**, keep one host and pair the two streams:

```go
host, err := coord.NewHost(ctx, coord.HostConfig{
	Policy:      holepunch.PolicyFuncs{Pair: authorize}, // who may connect to whom
	PublicAddrs: advertisedAddrs,
})
if err != nil {
	return err
}
defer host.Close()

pair, err := host.Open(ctx,
	coord.Peer{ID: idA, Signal: holepunch.StreamSignal(connA)}, idB, coord.PairOptions{})
if err != nil {
	return err
}
result, err := pair.Join(holepunch.StreamSignal(connB), coord.JoinOptions{})
```

Your application authenticates the peers and carries the signal. The library
does the rest. A [complete example](example_test.go) runs server, NATs and both
peers in one process.

| You want | Start here |
| --- | --- |
| A UDP path for your own protocol | [`holepunch.Punch`](coord/README.md#deliver-native-udp) |
| A QUIC connection with a verified peer | [`quicpath`](standalone/quicpath/README.md) |
| A TCP connection | [`tcppath`](tcppath/README.md) |
| A direct path that reconnects by itself | [`Endpoint.Maintain`](coord/README.md#keep-a-direct-route-available) |
| A port opened in the router | [`portmapper`](portmapper/README.md) |
| A port strangers can reach through a NAT | [`portkeep`](portkeep/README.md) |
| All server settings and failure diagnostics | [`coord`](coord/README.md) |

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

[Try it](#try-it) shows the shortest setup. The module builds three commands:

- `holepunchd`: TLS control server with coordinator and NAT observer;
- `holepunch`: TCP forwarding over QUIC on the punched path;
- `holepunch-diag`: connectivity diagnostics, among them `keep` and
  `checker` to try whether a NAT lets strangers in.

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
