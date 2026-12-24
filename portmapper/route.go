package portmapper

import (
	"net/netip"

	"github.com/djylb/netmon"
)

// SystemGateway returns the default gateway of the host's routing table for
// the interface and the address family of local; an invalid or unspecified
// local selects the preferred IPv4 default route. A link-local IPv6 gateway
// has the interface as its zone.
func SystemGateway(local netip.Addr) (netip.Addr, error) {
	routes, err := netmon.DefaultRoutes()
	if err != nil {
		return netip.Addr{}, err
	}
	index, ipv6 := 0, false
	if local = local.Unmap(); local.IsValid() && !local.IsUnspecified() {
		ipv6 = local.Is6()
		if index, err = interfaceOf(local); err != nil {
			return netip.Addr{}, err
		}
	}
	return pickGateway(routes, index, ipv6)
}

// interfaceOf returns the index of the interface that has an address of this
// host.
func interfaceOf(local netip.Addr) (int, error) {
	addrs, err := netmon.Addresses(nil)
	if err != nil {
		return 0, err
	}
	for _, a := range addrs {
		if a.Prefix.Addr().WithZone("") == local.WithZone("") {
			return a.InterfaceIndex, nil
		}
	}
	return 0, errGatewayInterface
}

// pickGateway returns the gateway of the first default route of a family through
// a gateway in routes (netmon.DefaultRoutes order: by preference), on
// interface index unless index is 0.
func pickGateway(routes []netmon.DefaultRoute, index int, ipv6 bool) (netip.Addr, error) {
	other := false
	for _, r := range routes {
		gw := r.Gateway.Unmap()
		if r.IPv6 != ipv6 || !gw.IsValid() || gw.Is6() != ipv6 || gw.IsUnspecified() {
			continue
		}
		if index != 0 && r.InterfaceIndex != index {
			other = true
			continue
		}
		return gw, nil
	}
	if other {
		return netip.Addr{}, errGatewayInterface
	}
	return netip.Addr{}, errNoDefaultRoute
}
