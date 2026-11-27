// Package life stands in for the real internal/life.
package life

import "context"

// Group runs goroutines.
type Group struct{ ctx context.Context }

// Go is the one place allowed to start goroutines.
func (g *Group) Go(_ string, fn func(ctx context.Context)) bool {
	go fn(g.ctx)
	return true
}

// Close must not start goroutines.
func (g *Group) Close() {
	go func() {}() // want "nobarego"
}

// Go exercises the checker's distinction between a function and a method.
//
//goland:noinspection GoUnusedExportedFunction
func Go(fn func()) {
	go fn() // want "nobarego"
}

// Safe calls user code.
//
//holepunch:callback
func Safe(_ string, fn func()) error {
	fn()
	return nil
}
