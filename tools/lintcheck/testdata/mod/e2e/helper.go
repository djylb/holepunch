// Package e2e is tests, not library: never reported.
package e2e

import "time"

var state int

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func helper() {
	state++
	go helper()
	time.Sleep(1)
}
