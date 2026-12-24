//go:build !(linux || darwin || windows)

package portmapper

import "net/netip"

// neighbor would read the system's neighbor table.
func neighbor(int, netip.Addr) []byte { return nil }
