// Package natprobe may hold netimpl functions.
package natprobe

import "net"

// Listen exercises an allowed network call in the default listener.
//
//holepunch:netimpl
//goland:noinspection GoUnusedExportedFunction
func Listen(addr *net.UDPAddr) (*net.UDPConn, error) {
	return net.ListenUDP("udp", addr)
}
