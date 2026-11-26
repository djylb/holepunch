//go:build linux

package hostaddr

import (
	"io"
	"net"
	"net/netip"
	"os"
)

// systemGateway reads the IPv4 default route from /proc/net/route.
func systemGateway(iface net.Interface) (netip.Addr, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxRouteTableBytes+1))
	if err != nil {
		return netip.Addr{}, err
	}
	if len(b) > maxRouteTableBytes {
		return netip.Addr{}, ErrRouteTableTooLarge
	}
	return parseProcNetRoute(b, iface.Name)
}
