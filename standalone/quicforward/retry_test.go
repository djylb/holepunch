package quicforward

import (
	"errors"
	"testing"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/quicpath"
	"github.com/djylb/holepunch/standalone/proto"
)

func TestRetryRefusal(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want holepunch.Action
	}{
		{quicpath.ErrPin, holepunch.ActionGiveUp},
		{ErrTransport, holepunch.ActionGiveUp},
		{&proto.Fail{Code: proto.CodeUnauthorized}, holepunch.ActionGiveUp},
		{&proto.Fail{Code: proto.CodeBusy}, holepunch.ActionRetry},
	} {
		got := retryError(tc.err)
		if !errors.Is(got, tc.err) || holepunch.NextAttempt(got, 1).Action != tc.want {
			t.Errorf("refusal %v: got %v, want %v", tc.err, got, tc.want)
		}
	}
}
