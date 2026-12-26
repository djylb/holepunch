# tcppath

Direct TCP connections between two peers behind NATs, coordinated over your
own signaling service.

Run [`tcppath.Attempt`](example_test.go) at each endpoint and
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
opens. In the [early-reset model](../e2e/tcpnat/README.md) listening added
no successes over redialing. A separate test isolates an inbound SYN
during backoff. Choosing a default for real networks still needs field data.

Inspect `Round.Failure` for local diagnostics and `Round.PeerFailure` for
the other endpoint's report. A local success can still be uncommitted.
`errors.Is` detects `tcppath.ErrExhausted`. Use `errors.As` with
`*tcppath.Error` for the cause. `ReasonObservation` identifies a refusal
or reset during observation, `ReasonReset` a direct open failure of that
kind, `ReasonPeer` a peer failure without a local failure, and
`ReasonSignaling` a signaling or protocol error.

For single rounds use [`tcppath.Connect`](example_test.go).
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
