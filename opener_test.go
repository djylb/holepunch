package holepunch

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
)

// openerRig is a gate rig whose packets land on a listening public host of
// the same simulated network, where the test reads them as they left.
type openerRig struct {
	*gateRig
	dst  []netip.AddrPort
	conn []net.PacketConn
}

func newOpenerRig(t *testing.T, peers int) *openerRig {
	t.Helper()
	r := &openerRig{gateRig: gateRigWithOptions(t, bigBudget(), bigSide(), 1000, Options{})}
	for range peers {
		ph := r.net.PublicHost(netip.IPv4Unspecified())
		c, err := ph.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(ph.Addrs()[0], 4000), "test")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		r.conn = append(r.conn, c)
		r.dst = append(r.dst, netip.AddrPortFrom(ph.Addrs()[0], 4000))
	}
	return r
}

// next reads the next datagram peer i received and reports whether it came
// as an opener; the packet inside must open with the session codec either
// way.
func (r *openerRig) next(i int) bool {
	r.t.Helper()
	pkt, wrapped := r.read(i), false
	if udpwire.Wrapped(pkt) {
		inner, e := udpwire.Unwrap(pkt)
		if e != udpwire.OK {
			r.t.Fatalf("peer %d: STUN-range datagram is no opener: %v", i, e)
		}
		pkt, wrapped = inner, true
	}
	if e := r.rt.codec.Open(pkt, nil, nil, nil); e != udpwire.OK {
		r.t.Fatalf("peer %d: packet does not open: %v", i, e)
	}
	return wrapped
}

func (r *openerRig) read(i int) []byte {
	r.t.Helper()
	buf := make([]byte, 2048)
	_ = r.conn[i].SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := r.conn[i].ReadFrom(buf)
	if err != nil {
		r.t.Fatalf("peer %d: %v", i, err)
	}
	return buf[:n]
}

func (r *openerRig) punch(i, hops int) {
	r.t.Helper()
	h := udpwire.Header{Type: udpwire.TPunch, Round: 1}
	err := r.rt.sender.Send(context.Background(), r.sock, r.dst[i], &h, nil,
		sendOpt{class: classInitiate, stage: txDirect, round: r.m, quota: quotaPlan, hops: hops})
	if err != nil {
		r.t.Fatal(err)
	}
}

// TestOpenerReceived checks the receiving side: a peer packet that comes as
// an opener is unwrapped and handled like a plain one; a STUN message that
// is no opener is the prober's (none here: dropped uncounted), and any other
// datagram in the STUN range is foreign.
func TestOpenerReceived(t *testing.T) {
	fc := fakeClock(t)
	_, h := simHost(t)
	rt := newTestRuntime(t, fc, h)
	s := openPrimary(t, rt)
	peer, err := udpwire.NewCodec(rt.start.Token, rt.start.Wire.RouteID, udpwire.RoleResponder, udpwire.PadPolicy{Min: 60, Max: 160}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ph := udpwire.Header{Type: udpwire.TPunch, Role: udpwire.RoleResponder, Seq: peer.NextSeq(), Cand: udpwire.NoCand}
	pkt, err := peer.Seal(nil, &ph, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	from := netipAP("198.51.100.9", 7000)
	wrapped := peer.Wrap(nil, pkt)
	rt.dispatch(s, wrapped, from, nil)
	if !rt.peerWin.accept(ph.Seq) {
		t.Fatal("default receive path authenticated a STUN envelope")
	}
	rt.opts.Sockets.AcceptSTUNEnvelope = true
	ph.Seq = peer.NextSeq()
	pkt, err = peer.Seal(nil, &ph, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	rt.dispatch(s, peer.Wrap(nil, pkt), from, nil)
	if rt.peerWin.accept(ph.Seq) {
		t.Fatal("opted-in receive path did not authenticate a STUN envelope")
	}
	fs := rt.fam(protocol.FamilyUDP4)
	if got := fs.cnt.drops[dropRole].Load() + fs.cnt.drops[dropForeign].Load() + fs.cnt.drops[dropAuth].Load(); got != 0 {
		t.Fatalf("opener dropped (%d)", got)
	}
	verified := fs.cnt.verified.Load()
	bad := peer.Wrap(nil, pkt)
	bad[len(bad)-1] ^= 1
	rt.dispatch(s, bad, from, nil)
	if fs.cnt.drops[dropForeign].Load() != 0 || fs.cnt.verified.Load() != verified {
		t.Fatal("a STUN message that is no opener reached the pipeline")
	}
	junk := append([]byte{0x01}, make([]byte, 99)...)
	rt.dispatch(s, junk, from, nil)
	if fs.cnt.drops[dropForeign].Load() != 1 {
		t.Fatal("a STUN-range datagram that is no STUN message is not foreign")
	}
}

func TestDefaultPeerWire(t *testing.T) {
	r := newOpenerRig(t, 2)
	for _, i := range []int{0, 0, 1} {
		r.punch(i, 0)
		if r.next(i) {
			t.Fatal("default peer packet has a plaintext STUN envelope")
		}
	}
}

func TestDefaultProbeAndReplyWire(t *testing.T) {
	r := newOpenerRig(t, 2)
	for _, i := range []int{0, 0, 1} {
		h := udpwire.Header{Type: udpwire.TProbe, Role: r.rt.codec.Role(), Sock: r.sock.id, Cand: udpwire.NoCand, Seq: r.rt.codec.NextSeq()}
		b, err := r.rt.codec.Seal(nil, &h, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.rt.sender.SendRaw(t.Context(), r.sock, r.dst[i], b); err != nil {
			t.Fatal(err)
		}
		if got := r.rt.codec.OpenProbe(r.read(i), nil, nil, nil); got != udpwire.OK {
			t.Fatalf("observer received non-native probe: %v", got)
		}
	}
	peer := r.dst[1]
	h := udpwire.Header{Type: udpwire.TSuccess, EchoSeq: 1}
	tl := udpwire.TLVs{Observed: peer}
	if err := r.rt.sender.Send(t.Context(), r.sock, peer, &h, &tl, sendOpt{class: classReply, stage: txReply}); err != nil {
		t.Fatal(err)
	}
	if r.next(1) {
		t.Fatal("reply used a plaintext envelope")
	}
}

func TestEncryptedFlowStart(t *testing.T) {
	r := newOpenerRig(t, 1)
	r.punch(0, 0)
	if d := r.rt.codec.Open(r.read(0), nil, nil, nil); d != udpwire.OK {
		t.Fatalf("first datagram: %v", d)
	}
}
