// Command holepunchd is the standalone holepunch server: the TLS control
// listener (package server), the host registry and matchmaker with its
// coordinator (package broker), and the natprobe observers the clients probe
// their NATs against, all in one process, since the coordinator and natprobe
// share the session registry in memory.
//
// Usage:
//
//	holepunchd -probe-ip BIND [-probe-ip BIND=ADVERTISE] [-listen :4343]
//	           [-cert cert.pem -key key.pem] [-auth-token SECRET] [-debug]
//
// -probe-ip binds a natprobe observer group to a public address; behind a
// 1:1 NAT write BIND=ADVERTISE to supply the address clients can reach.
// -probe-alt-ip adds a second public IP for change-IP replies. Without
// -cert/-key the server makes a self-signed certificate at every start and
// logs its pin for the clients' -pin; a certificate of your own keeps the pin
// stable.
//
// The observers listen on -probe-ports UDP ports from -probe-port on, three from
// 3478 if not set. -stun names a public STUN server that clients with
// -third-party-stun ask as well. -ipv4-only restricts punching to IPv4.
//
// SIGINT or SIGTERM shuts the server down.
package main
