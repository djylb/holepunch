# holepunch programs

**Reach a TCP service on a machine behind a NAT, over a direct connection, with three small programs.**

`holepunchd` runs on a server with a public address and introduces the two machines. `holepunch` runs on both of them and forwards a TCP port over QUIC. `holepunch-diag` shows what kind of NAT a machine is behind and whether two machines can be connected.

Use them when:

- you want SSH or a web interface at home without opening a port in the router;
- you want to know whether hole punching works between two places before you build on the library;
- you need a complete server and client to read, or packages to start your own from.

They have no relay: if two NATs cannot be connected, there is no connection.

## Set it up

Requires Go 1.26.2. The server needs TCP 4343 and UDP 3478 to 3480 open.

```sh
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

If the two do not connect, look at each side:

```sh
holepunch-diag echo -server "$SERVER_IP:4343" -pin "$PIN" -auth-token "$TOKEN" -id test
holepunch-diag probe -server "$SERVER_IP:4343" -pin "$PIN" -auth-token "$TOKEN" -id test
```

## Packages

| You want | Package |
| --- | --- |
| QUIC over a punched path, with a verified peer | [`quicpath`](quicpath/README.md) |
| the TLS control server | [`server`](https://pkg.go.dev/github.com/djylb/holepunch/standalone/server) |
| the registry of hosts and the pairing | [`broker`](https://pkg.go.dev/github.com/djylb/holepunch/standalone/broker) |
| a client for that server | [`client`](https://pkg.go.dev/github.com/djylb/holepunch/standalone/client) |
| TCP forwarding over QUIC | [`quicforward`](https://pkg.go.dev/github.com/djylb/holepunch/standalone/quicforward) |

## Good to know

- Without `-cert` and `-key` the server makes a new certificate at each start, and the pin changes. Use a certificate of your own for a lasting setup.
- Behind a 1:1 NAT give `-probe-ip` both addresses: `BIND=ADVERTISE`.
- `-accept-background` on both `host` and `connect` allows long, slow attempts for difficult NATs.
- The host decides which targets can be reached: only those named with `-target`.
- `-h` lists all options of a command.

## License

[Apache-2.0](../LICENSE)
