package mod

import (
	"errors"
	"sync"
	"sync/atomic"
)

// ErrStopped exercises the checker's exception for sentinel errors.
//
//goland:noinspection GoUnusedGlobalVariable
var ErrStopped = errors.New("stopped")
var errTimeout = &timeoutError{}
var phases = map[string]int{"a": 1}
var table = [3]int{1, 2, 3}
var initOnly = map[string]bool{}
var bufPool = sync.Pool{New: func() any { return new([64]byte) }}
var ptrPool = &sync.Pool{}
var _ = phases

var counter int                 // want "noglobalstate"
var registry = map[string]int{} // want "noglobalstate"
var mu sync.Mutex               // want "noglobalstate"
var once = &sync.Once{}         // want "noglobalstate"
var hits atomic.Int64           // want "noglobalstate"
var events = make(chan int, 1)  // want "noglobalstate"
var defaults = &Options{}       // want "noglobalstate"
var boxed = new(int)            // want "noglobalstate"
var aliased = &table            // want "noglobalstate"
var escaped int                 // want "noglobalstate"
var appended []int              // want "noglobalstate"

// A write-only global exercises multiple assignment in the checker.
//
//goland:noinspection GoUnusedGlobalVariable
var swapped = 1 // want "noglobalstate"

var removed = map[int]bool{} // want "noglobalstate"

// A write-only global exercises assignment in a range clause.
//
//goland:noinspection GoUnusedGlobalVariable
var ranged int // want "noglobalstate"

var hook = func() {} // want "noglobalstate"

// Exported exercises a write from an external test package.
//
//goland:noinspection GoUnusedGlobalVariable
var Exported = 1 // want "noglobalstate"

var lazyHits int   // want "noglobalstate"
var registered int // want "noglobalstate"
var initRan int
var handlers []func()

// The literal runs whenever lazy is called, at run time; the one called on
// the spot runs during initialisation.
var lazy = func() { lazyHits++ }
var _ = func() int { initRan++; return 0 }()

type timeoutError struct{}

func (*timeoutError) Error() string { return "timeout" }

func init() {
	initOnly["x"] = true
	initRan++
	handlers = append(handlers, func() { registered++ })
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func bump() { counter++ }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func register(k string) { registry[k] = phases[k] }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func shadow() {
	table := []int{0}
	table[0] = 1
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func paramShadow(counter int) int {
	counter++
	return counter
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func readAll() int {
	return table[0] + len(initOnly) + int(hits.Load()) + *boxed + len(events) + aliased[0]
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func escape() *int { return &escaped }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func grow() []int { return append(appended, 1) }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func swap() { swapped, _ = 2, 3 }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func drop() { delete(removed, 1) }

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func rangeInto(xs []int) {
	for _, ranged = range xs {
	}
}

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func usePools() {
	b := bufPool.Get()
	bufPool.Put(b)
	ptrPool.Put(b)
	mu.Lock()
	mu.Unlock()
	once.Do(func() {})
	_, _ = defaults, errTimeout
	hook()
	lazy()
	_ = initRan + len(handlers)
}
