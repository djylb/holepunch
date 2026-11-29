// Package errs copies structured library failures for diagnostic snapshots.
package errs

import (
	"errors"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/standalone/internal/life"
)

// Snapshot detaches the diagnostics returned by errors.As, including when an
// application or cleanup error wraps the protocol failure. Other application
// causes retain their identity and are treated as immutable.
func Snapshot(err error) error {
	if err == nil {
		return nil
	}
	var failure *hp.Error
	// An application's error can implement As and Unwrap itself.
	if pe := life.Safe("error.snapshot", func() { errors.As(err, &failure) }); pe != nil || failure == nil {
		return err
	}
	return &snapshot{source: err, failure: clone(failure)}
}

func clone(e *hp.Error) *hp.Error {
	c := *e
	if e.Diagnostics != nil {
		d := e.Diagnostics.Clone()
		c.Diagnostics = &d
	}
	return &c
}

type snapshot struct {
	source  error
	failure *hp.Error
}

func (s *snapshot) Error() string        { return s.source.Error() }
func (s *snapshot) Is(target error) bool { return errors.Is(s.source, target) }

func (s *snapshot) As(target any) bool {
	if dst, ok := target.(**hp.Error); ok {
		*dst = clone(s.failure)
		return true
	}
	// The enclosing errors.As call has already validated target.
	//goland:noinspection GoErrorsAs
	return errors.As(s.source, target)
}
