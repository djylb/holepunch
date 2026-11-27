package coord

import (
	"errors"
	"fmt"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
)

var (
	errBusy            error = &holepunch.Error{Reason: protocol.ReasonServerBusy}
	errAlreadyAttached       = errors.New("coord: role already attached")
	errSessionDone           = errors.New("coord: session done")
	errInvalidRole           = errors.New("coord: invalid role")
	errInvalidConn           = errors.New("coord: invalid signal")
)

func argumentError(detail, format string, args ...any) error {
	return &holepunch.Error{Reason: protocol.ReasonInvalidArgument, Detail: protocol.Detail(detail), Err: fmt.Errorf(format, args...)}
}
