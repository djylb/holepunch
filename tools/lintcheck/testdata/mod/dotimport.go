package mod

import (
	. "time" // want "nosleep"
)

// The checker parses this fixture function without calling it.
// A dot import would hide Sleep from nosleep.
//
//goland:noinspection GoUnusedFunction
func dotted(addr string) error {
	Sleep(Millisecond)
	return dialAndClose(addr)
}

// The checker parses this fixture function without calling it.
// holepunch:callback // want "directive"
//
//goland:noinspection GoUnusedFunction
func spacedCallback() {}

// The checker parses this fixture function without calling it.
// holepunch: prose that happens to start like a directive is left alone.
//
//goland:noinspection GoUnusedFunction
func prose() {}

// The checker parses this fixture function without calling it.
// holepunch:callback marks user code; a sentence that starts with it is
// prose too.
//
//goland:noinspection GoUnusedFunction
func proseCallback() {}
