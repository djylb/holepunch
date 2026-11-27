package holepunchtest

import (
	"testing"

	"github.com/djylb/holepunch/internal/goroutines"
)

// VerifyTestMain runs the package tests and checks for leaked goroutines
// after their cleanup. Call it from TestMain.
func VerifyTestMain(m *testing.M) { goroutines.VerifyTestMain(m) }
