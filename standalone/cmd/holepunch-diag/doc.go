// Command holepunch-diag diagnoses direct connectivity through a holepunchd
// server: one side registers as an echo host, the other punches a session to
// it and measures the punched UDP path.
//
// Usage:
//
//	holepunch-diag echo  -server ADDR -pin PIN -id ID
//	holepunch-diag probe -server ADDR -pin PIN -id ID [-count 5] [-interval 500ms]
//	holepunch-diag keep  [-network tcp|udp] [-local ADDR:PORT] [-observer HOST:PORT]... [-checker HOST:PORT]... [-router]
//	holepunch-diag checker [-listen ADDR:PORT] [-public IP]
//
// echo and probe print, for every session, how the punch went: the NAT traits the
// server measured for each side and family, the winning strategy and round,
// the time spent in each phase and the keepalive advice. probe then sends
// -count datagrams over the path and prints each round-trip time; echo
// returns every datagram from the punched peer until the path has been idle
// for 30 s. The datagrams go through the punched session's residual
// UDP filter (Session.FilterResidual). Both take the client flags of holepunch
// (-auth-token, -ca, -server-name, -local-ip, -local-interface, -portmap,
// -debug).
//
// keep and checker need no server. keep holds a port open through the NAT
// with package portkeep, prints a line at every change of its state and
// answers visitors with one line. checker, on another host with a public
// address, is what keep asks whether strangers get in; without -checker that
// stays unknown. -router asks the router for a mapping as well.
package main
