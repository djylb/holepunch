package quicpath_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/standalone/quicpath"
)

// A pin refusal on a subsequent connection closes the entire set, including
// an already verified connection on which the application exchanged data.
func TestSetIdentityFailureRetiresExistingConnections(t *testing.T) {
	r := newRig(t, false, nil)
	var revoked atomic.Bool
	reason := errors.New("peer removed from trusted identities")
	r.opt[1].VerifyPeer = func(holepunch.PeerID, [32]byte) error {
		if revoked.Load() {
			return reason
		}
		return nil
	}
	sets := r.sets(t)
	open := func() ([2]*quicpath.Direct, [2]error) {
		var ds [2]*quicpath.Direct
		var errs [2]error
		var workers sync.WaitGroup
		for i := range ds {
			workers.Go(func() { ds[i], errs[i] = sets[i].OpenAny(r.ctx) })
		}
		workers.Wait()
		return ds, errs
	}
	established, errs := open()
	if err := errors.Join(errs[:]...); err != nil {
		t.Fatal(err)
	}
	exchange(t, r.ctx, established[0], established[1])
	revoked.Store(true)
	replacement, errs := open()
	if replacement[1] != nil || !errors.Is(errs[1], quicpath.ErrPin) || !errors.Is(errs[1], reason) {
		t.Fatalf("local rejection should close the set: Direct %v, error %v", replacement[1], errs[1])
	}
	select {
	case <-established[1].Done():
	default:
		t.Fatal("existing connection survived terminal identity error")
	}
	if d, err := sets[1].Open(r.ctx, 0); d != nil || !errors.Is(err, errs[1]) {
		t.Fatalf("terminal set forgot its first identity error: Direct %v, error %v", d, err)
	}
	if r.hosts[1].OpenSockets() != 0 {
		t.Fatal("failed set retained UDP sockets")
	}
}

type failRestoreNetwork struct {
	holepunch.Network
	armed *atomic.Bool
	cause error
}

func (n failRestoreNetwork) ListenPacket(ctx context.Context, family string, local netip.AddrPort, iface string) (net.PacketConn, error) {
	pc, err := n.Network.ListenPacket(ctx, family, local, iface)
	if err != nil {
		return nil, err
	}
	return failRestoreSocket{pc, n.armed, n.cause}, nil
}

type failRestoreSocket struct {
	net.PacketConn
	armed *atomic.Bool
	cause error
}

func (c failRestoreSocket) SetReadDeadline(at time.Time) error {
	err := c.PacketConn.SetReadDeadline(at)
	if at.IsZero() && c.armed.Load() {
		return errors.Join(err, c.cause)
	}
	return err
}

func TestSetReturnsTransportCleanupFailure(t *testing.T) {
	var armed atomic.Bool
	cause := errors.New("socket deadline restore failed")
	r := newRig(t, false, func(i int, cfg *quicpath.EndpointConfig) {
		if i == 0 {
			cfg.Env.Net = failRestoreNetwork{cfg.Env.Net, &armed, cause}
		}
	})
	ds := r.mustConnect(t)
	exchange(t, r.ctx, ds[0], ds[1])
	armed.Store(true)
	for range 2 {
		if err := ds[0].Close(); !errors.Is(err, cause) {
			t.Fatalf("lost transport cleanup error: %v", err)
		}
	}
	if r.hosts[0].OpenSockets() != 0 {
		t.Fatal("cleanup failure interrupted socket release")
	}
}
