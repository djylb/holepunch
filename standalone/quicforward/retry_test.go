package quicforward

import (
	"errors"
	"testing"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/proto"
)

func TestOpenError(t *testing.T) {
	for _, code := range []proto.Code{proto.CodeUnauthorized, proto.CodeInvalidRequest, proto.CodeHostNotFound, proto.CodeBusy} {
		fail := &proto.Fail{Code: code}
		err := openError(fail)
		if !errors.Is(err, fail) || errors.Is(err, holepunch.ErrDenied) != (code == proto.CodeUnauthorized) {
			t.Errorf("refusal %v: %v", code, err)
		}
		hp, classified := errors.AsType[*holepunch.Error](err)
		if classified != (code == proto.CodeInvalidRequest) || classified && hp.Reason != protocol.ReasonInvalidArgument {
			t.Errorf("unexpected classification for %v: %v", code, err)
		}
	}
}
