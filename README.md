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
in the [guide to the programs](standalone/README.md).

## Use the library

```bash
go get github.com/djylb/holepunch
```

Requires Go 1.26.2.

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

The session owns its sockets and port mappings. `Close` releases them once.
If you call `Detach`, your program takes over both cleanup tasks.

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
| A listener that also dials from its own port | [`tcpsock`](https://pkg.go.dev/github.com/djylb/holepunch/tcpsock) |
| The public address of a socket, or a small STUN server | [`stun`](https://pkg.go.dev/github.com/djylb/holepunch/stun) |
| The addresses of this machine: LAN, public or overlay | [`hostaddr`](https://pkg.go.dev/github.com/djylb/holepunch/hostaddr) |
| UDP sockets that survive ICMP errors on Windows, TTL and hop limit | [`udpsock`](https://pkg.go.dev/github.com/djylb/holepunch/udpsock) |
| A NAT measured from your own server, without the rest | [`natprobe`](https://pkg.go.dev/github.com/djylb/holepunch/natprobe) |
| Your own choice of punching method | [`plan`](https://pkg.go.dev/github.com/djylb/holepunch/plan) |
| Tests across simulated NATs, on a virtual clock | [`nattest`](https://pkg.go.dev/github.com/djylb/holepunch/nattest), [`holepunchtest`](https://pkg.go.dev/github.com/djylb/holepunch/holepunchtest) |

## Good to know

- `Punch` uses the signal up and closes it. Send your own headers before, and give each attempt a fresh stream.
- The signal must be protected, with TLS for example: whoever can change it decides where the packets go.
- The confirmed path is a bare UDP path. Encrypt what you send over it, or use QUIC.
- Keep the path alive. NATs forget quiet mappings; `Result().Keepalive` says how often.
- Upgrade the root module, `quicpath` and the standalone programs together.

See the [API reference](https://pkg.go.dev/github.com/djylb/holepunch) for the rest.

## License

[Apache-2.0](LICENSE)
