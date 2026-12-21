package holepunch

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
)

// Every round's sandwich helper is a new socket — a new internal
// endpoint, so that both of its probes map anew on any NAT — which holds a
// place in the socket budget until the round releases it; release closes
// it and ends its read loop.
func TestSandwichHelperPerRound(t *testing.T) {
	_, h := simHost(t)
	rt := newTestRuntime(t, fakeClock(t), h)
	ctx := context.Background()
	primary, err := rt.socks.open(ctx, protocol.FamilyUDP4, netipAP("0.0.0.0", 0), PurposeProbe, nat.IndexPrimary, primaryRecvBuffer)
	if err != nil {
		t.Fatal(err)
	}
	rt.socks.setLimit(2)
	a := rt.socks.sandwichHelper(ctx, primary)
	if a == nil || a.id != nat.SocketID(protocol.FamilyUDP4, nat.IndexSandwich) || a.local.Addr() != primary.local.Addr() {
		t.Fatalf("helper %+v", a)
	}
	if b := rt.socks.sandwichHelper(ctx, primary); b != nil {
		t.Fatal("a second helper past the socket budget")
	}
	rt.socks.release(a)
	select {
	case <-a.readDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the released helper's read loop still runs")
	}
	b := rt.socks.sandwichHelper(ctx, primary)
	if b == nil || b.local == a.local {
		t.Fatalf("next round's helper %+v, the last one %+v", b, a)
	}
	if rt.socks.byAddr(a.local) != nil || rt.socks.byAddr(b.local) != b {
		t.Fatal("the pool still holds the released helper")
	}
	rt.socks.release(b)
}

// A datagram larger than any holepunch packet is not this session's, and
// anyone can send one: the read loop drops it and reads on. Windows fails
// the read with WSAEMSGSIZE where Unix truncates the datagram.
func TestReadLoopSurvivesOversizedDatagram(t *testing.T) {
	rt := newTestRuntime(t, nil, SystemNetwork())
	s, err := rt.socks.open(context.Background(), protocol.FamilyUDP4, netipAP("127.0.0.1", 0), PurposeProbe, nat.IndexPrimary, primaryRecvBuffer)
	if err != nil {
		t.Skip("no IPv4 loopback:", err)
	}
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netipAP("127.0.0.1", 0)))
	if err != nil {
		t.Skip("no IPv4 loopback:", err)
	}
	defer func() { _ = peer.Close() }()
	for _, n := range []int{3 * readBufferSize, 200} {
		if _, err := peer.WriteToUDPAddrPort(bytes.Repeat([]byte{0xFF}, n), s.local); err != nil {
			t.Fatal(err)
		}
	}
	foreign := &rt.fam(protocol.FamilyUDP4).cnt.drops[dropForeign]
	testkit.WaitFor(t, "2 datagrams dropped as foreign", func() bool {
		select {
		case <-s.readDone:
			t.Fatal("the read loop ended")
		default:
		}
		return foreign.Load() >= 2
	})
}

// A paced socket the session's socket budget refuses counts in
// bind_failed but is no bind failure of the host: however many come in a
// row, they never halt a background round, whose open sockets keep
// sending. haltBindRun binds the host refuses in a row do.
func TestPacedSocketRefusals(t *testing.T) {
	_, h := simHost(t)
	slots := 2*haltBindRun + 1
	for _, c := range []struct {
		name string
		netw Network
		halt bool
	}{
		{"socket budget", h, false},
		{"host", refuseBinds{Network: h, purpose: pacedPurpose}, true},
	} {
		rt := newTestRuntime(t, fakeClock(t), c.netw)
		primary, err := rt.socks.open(context.Background(), protocol.FamilyUDP4, netipAP("0.0.0.0", 0), PurposeProbe, nat.IndexPrimary, primaryRecvBuffer)
		if err != nil {
			t.Fatal(err)
		}
		if !c.halt {
			rt.socks.setLimit(1)
		}
		fr := &familyRound{rt: rt, run: &roundRun{plan: protocol.RoundPlan{Budget: protocol.BudgetBackground}},
			w:     &worker{fam: protocol.FamilyUDP4, fs: rt.fam(protocol.FamilyUDP4), primary: primary},
			paced: make([]*udpSock, slots), tried: make([]bool, slots)}
		for slot := 1; slot < slots; slot++ {
			if s := fr.pacedSocket(context.Background(), slot); s != nil {
				t.Fatalf("%s: slot %d bound %v", c.name, slot, s.local)
			}
		}
		want := slots - 1
		if c.halt {
			want = haltBindRun
		}
		if fr.halted.Load() != c.halt || int(fr.lateFailed.Load()) != want {
			t.Fatalf("%s: halted %v, %d bind failures", c.name, fr.halted.Load(), fr.lateFailed.Load())
		}
	}
}

// refuseBinds is a Network that refuses every bind of one purpose, as a
// host out of ports would.
type refuseBinds struct {
	Network
	purpose string
}

func (r refuseBinds) ListenPacket(ctx context.Context, network string, laddr netip.AddrPort, purpose string) (net.PacketConn, error) {
	if purpose == r.purpose {
		return nil, syscall.EADDRINUSE
	}
	return r.Network.ListenPacket(ctx, network, laddr, purpose)
}

func TestFitRoundSocketLimits(t *testing.T) {
	// Two slots are free. IPv4 can reuse one ordinary extra socket and
	// has only one new wire index. IPv6 can use the remaining slot.
	p := &socketPool{limit: 5, all: make([]*udpSock, 3),
		nextIndex: [2]uint8{nat.IndexLastExtra, nat.IndexFirstExtra}}
	p.extras[0] = make([]*udpSock, 1)
	rp := protocol.RoundPlan{Sides: []protocol.FamilySide{
		{Family: protocol.FamilyUDP4, Sockets: 4, Stages: []protocol.Stage{{Kind: protocol.StageFresh, Count: 1}}},
		{Family: protocol.FamilyUDP6, Sockets: 3, OpenPerSec: 1},
	}}
	why := p.fitRound(&rp)
	if rp.Sides[0].Sockets != 3 || rp.Sides[0].FreshSockets() != 0 || rp.Sides[1].Sockets != 2 ||
		why != [2]protocol.SocketLimit{protocol.SocketLimitIndex | protocol.SocketLimitBudget, protocol.SocketLimitBudget} {
		t.Fatalf("sockets %v, reasons %v", rp.Sides, why)
	}
}

// Simulate stopRead setting its interrupt between the timeout check and
// the connection applying the read loop's zero deadline.
type handoffDeadlineConn struct {
	resetErr error
	net.PacketConn
	stop  func()
	reads int
}

func (c *handoffDeadlineConn) SetReadDeadline(d time.Time) error {
	if d.IsZero() {
		c.stop()
		return c.resetErr
	}
	return nil
}

func (c *handoffDeadlineConn) ReadFrom([]byte) (int, net.Addr, error) {
	c.reads++
	if c.reads == 1 {
		return 0, nil, context.DeadlineExceeded
	}
	return 0, nil, net.ErrClosed
}

func TestStopDuringReadDeadlineReset(t *testing.T) {
	c := new(handoffDeadlineConn)
	s := &udpSock{conn: c, readDone: make(chan struct{})}
	c.stop = s.stopRead
	s.readLoop(nil, nil)
	if c.reads != 1 {
		t.Fatalf("started another read after stopRead, reads=%d", c.reads)
	}
}

// An expired deadline remains effective if the connection refuses to
// reset it. A second read would just time out again.
func TestFailedReadDeadlineReset(t *testing.T) {
	rt, s := readFailureRuntime(t)
	c := &handoffDeadlineConn{stop: func() {}, resetErr: net.ErrClosed}
	s.conn = c
	s.readLoop(rt, new(famCounters))
	if c.reads != 1 || len(rt.nom.events) != 1 {
		t.Errorf("dedicated socket: reads=%d, reported failures=%d", c.reads, len(rt.nom.events))
	}
	c.reads = 0
	sh := &portShare{conn: c}
	if err := sh.readDatagrams(); err == nil || c.reads != 1 {
		t.Errorf("shared socket: reads=%d, err=%v", c.reads, err)
	}
}
