//go:build linux || darwin

package tcppath_test

import (
	"testing"

	"github.com/djylb/holepunch/tcppath"
)

func TestSimultaneous(t *testing.T) {
	testPair(t, [2]tcppath.Mode{tcppath.Simultaneous, tcppath.Simultaneous})
}
