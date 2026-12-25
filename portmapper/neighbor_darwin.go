package portmapper

import (
	"net/netip"
	"syscall"
)

const netRTFlags = 2 // NET_RT_FLAGS: the entries that have some flags

// neighbor reads the entries of the routing table that stand for neighbors.
func neighbor(index int, addr netip.Addr) []byte {
	//nolint:staticcheck // SA1019: the module depends on the standard library only.
	b, err := syscall.RouteRIB(netRTFlags, syscall.RTF_LLINFO)
	if err != nil {
		return nil
	}
	return findRouteNeighbor(b, index, addr)
}
