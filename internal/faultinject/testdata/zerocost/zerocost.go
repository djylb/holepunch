// Package zerocost is compiled with go tool compile -S by TestPointCompilesAway to
// show that an injection point, written the way the package documentation
// recommends, costs nothing in the default build.
package zerocost

import (
	"errors"
	"io"

	"github.com/djylb/holepunch/internal/faultinject"
)

// Hot is a hot path guarded by an injection point.
// TestPointCompilesAway inspects its compiled instructions without calling it.
func Hot(c io.Closer) error {
	if err := faultinject.Point("readloop.packet"); err != nil {
		if errors.Is(err, faultinject.ErrCloseConn) {
			_ = c.Close()
		}
		return err
	}
	return nil
}

// Baseline is the same hot path with no injection point.
func Baseline(_ io.Closer) error { return nil }

var _ = [...]func(io.Closer) error{Hot, Baseline}
