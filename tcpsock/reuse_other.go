//go:build !linux && !darwin && !windows

package tcpsock

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
)

func prepare(_ netip.AddrPort, _ bool) (binding, error) {
	return binding{}, fmt.Errorf("tcpsock: TCP port sharing on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}

func (*binding) hold() error { return nil }
