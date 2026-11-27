//go:build !holepunch_faultinject

package mod

import "time"

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func inert() {
	time.Sleep(1) // want "nosleep"
}
