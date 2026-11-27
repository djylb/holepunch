package msgframe

import "errors"

// ErrRole means the role in the coordinator's start does not match the
// role the application authorized for this attempt.
var ErrRole = errors.New("holepunch: unexpected peer role")
