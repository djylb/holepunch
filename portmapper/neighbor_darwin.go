package portmapper

import (
	"net/netip"
	"syscall"
)

const netRTFlags = 2 // NET_RT_FLAGS: the entries that have some flags

// neighbor reads the entries of the routing table that stand for neighbors.
func neighbor(index int, addr netip.Addr) []byte {
	//goland:noinspection GoDeprecation -- no standard-library replacement; golang.org/x/net/route would add a dependency
	b, err := syscall.RouteRIB(netRTFlags, syscall.RTF_LLINFO) //nolint:staticcheck // SA1019: the module depends on the standard library only.
	if err != nil {
		return nil
	}
	return findRouteNeighbor(b, index, addr)
}
