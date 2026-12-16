//go:build !linux && !darwin && !windows

package tcpsock

import (
	"errors"
	"net/netip"
	"testing"
)

func TestUnsupported(t *testing.T) {
	local := loopback()
	if _, err := Listen(t.Context(), local); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("Listen: %v", err)
	}
	remote := netip.AddrPortFrom(local.Addr(), 1)
	if _, err := NewDialer(t.Context(), remote); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("NewDialer: %v", err)
	}
	if _, err := DialContext(t.Context(), local, remote); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("DialContext: %v", err)
	}
}
