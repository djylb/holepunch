package holepunch

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/holepunch/internal/candidate"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

type drainHost struct {
	nominationHost
	packet    func()
	handshake func(candidate.Action)
}

func (h *drainHost) pathKind(protocol.Family, netip.AddrPort, candidate.Kind) protocol.PathKind {
	h.packet()
	return protocol.PathPublic
}

func (h *drainHost) sendHandshake(_ context.Context, a candidate.Action, _ *announced) {
	h.handshake(a)
}

func nominationPacket(at time.Time) candEvent {
	return candEvent{kind: evPacket, local: netip.AddrPortFrom(netip.IPv4Unspecified().Next(), 40000),
		remote: netip.AddrPortFrom(netip.IPv4Unspecified().Next().Next(), 40001), fam: protocol.FamilyUDP4, at: at}
}

func TestNominationDrainCancellation(t *testing.T) {
	clk := timeshim.NewFake(time.Unix(10, 0))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	host := new(drainHost)
	n := newNominator(clk, host)
	ev := nominationPacket(clk.Now())
	handled := 0
	host.packet = func() {
		handled++
		cancel()
		if handled < 16 {
			n.post(ev)
		}
	}
	n.post(ev)
	n.run(ctx, candidate.Config{Role: protocol.RoleInitiator})
	if handled != 1 {
		t.Fatalf("handled %d events, want one", handled)
	}
}

func TestNominationDeadlineDuringPacketDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(10, 0))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		host := new(drainHost)
		n := newNominator(clk, host)
		var deadline time.Time
		handled, nominatedAt := 0, 0
		host.packet = func() {
			handled++
			if handled == 2 {
				// Expire the armed timer while the packet handler runs.
				clk.AdvanceTo(deadline)
			}
			if handled >= 2 && handled < 2*nominationEvents+1 {
				n.post(nominationPacket(clk.Now()))
			}
		}
		host.handshake = func(a candidate.Action) {
			if a.Kind == candidate.SendNominate && nominatedAt == 0 {
				nominatedAt = handled
				cancel()
			}
		}
		done := make(chan struct{})
		n.post(nominationPacket(clk.Now()))
		go func() {
			n.run(ctx, candidate.Config{Role: protocol.RoleInitiator})
			close(done)
		}()
		synctest.Wait()
		var ok bool
		deadline, ok = n.mgr.NextDeadline()
		if !ok || !deadline.After(clk.Now()) || handled != 1 {
			cancel()
			<-done
			t.Fatal("collection timer not armed after first packet")
		}
		n.post(nominationPacket(clk.Now()))
		<-done
		if nominatedAt == 0 || nominatedAt > nominationEvents+1 {
			t.Fatalf("deadline serviced after %d events, want at most %d", nominatedAt, nominationEvents+1)
		}
	})
}

type closedPacketConn struct{ net.PacketConn }

func (closedPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, net.ErrClosed
}

func readFailureRuntime(t *testing.T) (*runtime, *udpSock) {
	t.Helper()
	clk := timeshim.NewFake(time.Unix(10, 0))
	rt := &runtime{clk: clk, g: life.New(t.Context()), punch: newPunchState()}
	rt.pg = life.New(rt.g.Context())
	rt.nom = newNominator(clk, nil)
	rt.punch.activate()
	t.Cleanup(func() {
		_ = rt.pg.Close(-1)
		_ = rt.g.Close(-1)
	})
	s := &udpSock{conn: closedPacketConn{}, local: nominationPacket(clk.Now()).local,
		fam: protocol.FamilyUDP4, readDone: make(chan struct{})}
	return rt, s
}

func TestUnexpectedSocketCloseInvalidatesCandidates(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		rt, s := readFailureRuntime(t)
		s.stopping.Store(stopping)
		m := candidate.NewManager(candidate.Config{Role: protocol.RoleInitiator})
		rt.nom.mgr = m
		m.Success(rt.clk.Now(), s.local, nominationPacket(rt.clk.Now()).remote, s.fam, 0)
		c := m.Table().Best(rt.clk.Now())
		if c == nil {
			t.Fatal("no responsive candidate")
		}
		s.readLoop(rt, new(famCounters))
		select {
		case ev := <-rt.nom.events:
			if stopping || ev.kind != evReadFailed || ev.local != s.local {
				t.Fatalf("unexpected event %+v", ev)
			}
			rt.nom.handle(rt.pg.Context(), ev)
		default:
			if !stopping {
				t.Fatal("unexpected close did not notify nomination")
			}
		}
		if (c.State == candidate.StateClosed) == stopping {
			t.Fatalf("stopping=%v state=%v", stopping, c.State)
		}
	}
}

func TestReadFailureFullQueue(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			rt, s := readFailureRuntime(t)
			for range cap(rt.nom.events) {
				rt.nom.post(candEvent{kind: evPacket})
			}
			done := make(chan struct{})
			go func() { rt.readFailed(s); close(done) }()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("lost read failure on full queue")
			default:
			}
			if cancel {
				rt.pg.Fail(context.Canceled)
			} else {
				<-rt.nom.events
			}
			<-done
			if rt.g.Context().Err() != nil || len(rt.nom.events) != cap(rt.nom.events) {
				t.Fatal("unexpected queue or session state")
			}
			found := 0
			for len(rt.nom.events) > 0 {
				if ev := <-rt.nom.events; ev.kind == evReadFailed && ev.local == s.local && ev.fam == s.fam {
					found++
				}
			}
			if cancel && found != 0 || !cancel && found != 1 {
				t.Fatalf("cancel=%v failures=%d", cancel, found)
			}
		})
	}
}
