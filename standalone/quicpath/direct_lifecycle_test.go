package quicpath_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/quicpath"
)

func TestRejectRacingPeerClose(t *testing.T) {
	r := newRig(t, false, nil)
	d := r.mustConnect(t)
	exchange(t, r.ctx, d[0], d[1])

	rejection := errors.New("application did not accept the peer")
	start := make(chan struct{})
	var workers sync.WaitGroup
	workers.Go(func() { <-start; d[0].Reject(rejection) })
	workers.Go(func() {
		<-start
		if err := d[1].Close(); err != nil {
			t.Error(err)
		}
	})
	close(start)
	err := waitDead(t, r.ctx, d[0])
	if !errors.Is(err, rejection) && !errors.Is(err, quicpath.ErrPeerClosed) {
		t.Fatalf("neither terminal reason won: %v", err)
	}
	workers.Wait()
	if cleanup := d[0].Close(); cleanup != nil || !errors.Is(d[0].Err(), err) || d[0].Confirm() {
		t.Fatalf("unstable terminal result: reason %v, cleanup %v", d[0].Err(), cleanup)
	}
	if !d[0].Route().Remote.IsValid() || r.hosts[0].OpenSockets() != 0 {
		t.Fatal("finished Direct lost its route or retained its sockets")
	}
}

func TestUninitializedDirect(t *testing.T) {
	for _, d := range []*quicpath.Direct{nil, {}} {
		stamp, confirmed := d.Confirmation()
		if d.QUIC() != nil || d.Confirm() || confirmed || !stamp.IsZero() || d.Role() != "" {
			t.Fatal("zero Direct appears ready")
		}
		select {
		case <-d.Done():
		default:
			t.Fatal("zero Direct has an outstanding operation")
		}
		var e *holepunch.Error
		if !errors.As(d.Err(), &e) || e.Reason != protocol.ReasonInvalidArgument {
			t.Fatalf("zero Direct.Err(): %v", d.Err())
		}
		d.Reject(nil)
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
