//go:build !(linux || darwin || dragonfly || freebsd || netbsd || openbsd || windows)

package hostaddr

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// systemGateway has no implementation on this platform; the host lacks a supported route lookup.
func systemGateway(iface net.Interface) (netip.Addr, error) {
	return netip.Addr{}, fmt.Errorf("default gateway lookup: %w", errors.ErrUnsupported)
}
