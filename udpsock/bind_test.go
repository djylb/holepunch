package udpsock

import (
	"syscall"
	"testing"
)

func TestBindErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		err                syscall.Errno
		unavailable, inUse bool
	}{
		{syscall.EADDRINUSE, true, true},
		{syscall.EACCES, true, false},
		{syscall.EADDRNOTAVAIL, false, false},
	} {
		err := wrapped(tc.err)
		if IsPortInUse(err) != tc.inUse || IsPortUnavailable(err) != tc.unavailable {
			t.Errorf("%v: in use %t, unavailable %t", tc.err, IsPortInUse(err), IsPortUnavailable(err))
		}
	}
}
