package portmapper

import (
	"net/netip"
	"syscall"
)

const netRTFlags = 2 // NET_RT_FLAGS: the entries that have some flags

// neighbor reads the entries of the routing table that stand for neighbors.
func neighbor(index int, addr netip.Addr) []byte {
	b, err := syscall.RouteRIB(netRTFlags, syscall.RTF_LLINFO)
	if err != nil {
		return nil
	}
	return findRouteNeighbor(b, index, addr)
}
