//go:build !windows && !linux && !darwin

package main

import "errors"

func lowerPriority() error { return errors.ErrUnsupported }
