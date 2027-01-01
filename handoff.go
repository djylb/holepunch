package holepunch

import (
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/candidate"
	"github.com/djylb/holepunch/protocol"
)

// handoff is what finish hands to the Session: the sockets of the confirmed
// paths, each once — the primary path's first — with their port mappings,
// and the paths on them. Only finish uses it, on the caller's goroutine.
type handoff struct {
	socks   []*handSock
	primary handPath   // on socks[0]
	extra   []handPath // the extra paths
}

// handSock is one socket to hand over.
type handSock struct {
	index   int // index in Session.PacketConns after failed extra sockets are removed
	sock    *udpSock
	mapping *releaseCloser
	info    *protocol.PortMappingInfo
	owned   bool // disowned from the session group: finish closes it unless handed over
	lost    bool // an extra path's socket that failed a cleanup step: closed, its paths dropped
}

// handPath is a confirmed path — its pair as the handover decision left
// it — and its socket.
type handPath struct {
	c candidate.Candidate
	s *handSock
}

// handoffOf collects the sockets of the primary path win and of the
// committed extra paths; nil when the primary path's socket is gone. An
// extra path whose socket is gone is left out.
func (rt *runtime) handoffOf(win *candidate.Action) *handoff {
	primary := rt.socks.byAddr(win.Local)
	if primary == nil {
		return nil
	}
	winner, extras := rt.punch.handedPaths()
	hs := &handSock{sock: primary}
	ho := &handoff{socks: []*handSock{hs}, primary: handPath{c: winner, s: hs}}
	for _, c := range extras {
		s := rt.socks.byAddr(c.Local)
		if s == nil {
			continue
		}
		hs := ho.sockFor(s)
		if hs == nil {
			hs = &handSock{sock: s}
			ho.socks = append(ho.socks, hs)
		}
		ho.extra = append(ho.extra, handPath{c: c, s: hs})
	}
	return ho
}

// remotesOn lists the remotes of the confirmed paths on hs: what a shared
// socket's member claims at the handover.
func (ho *handoff) remotesOn(hs *handSock) []netip.AddrPort {
	var out []netip.AddrPort
	if ho.primary.s == hs {
		out = append(out, ho.primary.c.Remote)
	}
	for _, p := range ho.extra {
		if p.s == hs {
			out = append(out, p.c.Remote)
		}
	}
	return out
}

func (ho *handoff) sockFor(s *udpSock) *handSock {
	for _, hs := range ho.socks {
		if hs.sock == s {
			return hs
		}
	}
	return nil
}

// disown moves every socket and its port mapping out of the session group
// and detaches it from the sender (finish step 1). A member of a shared
// socket claims its paths' remotes there. A socket the group does
// not give up would be closed with it, under the caller. The primary path's
// socket failing to leave the group or to detach fails the session; an extra
// path's is lost.
func (rt *runtime) disown(ho *handoff) *failure {
	for i, hs := range ho.socks {
		if !rt.g.Disown(hs.sock.owner) {
			if i == 0 {
				return fail(protocol.ReasonInternal, "disown", nil)
			}
			rt.lose(hs)
			continue
		}
		hs.owned = true
		if sc, ok := hs.sock.conn.(*sharedConn); ok && !sc.claim(ho.remotesOn(hs)) {
			if i == 0 {
				return fail(protocol.ReasonLocalPortBindFailed, "local_port_path", ErrLocalPathInUse)
			}
			rt.lose(hs)
			continue
		}
		if fs := rt.fam(hs.sock.fam); fs.primary == hs.sock && fs.mapping != nil {
			if info, rc, ok := fs.mapping.result(); ok {
				if rc != nil {
					rt.g.Disown(rc)
				}
				hs.mapping, hs.info = rc, &info
			}
		}
		if !hs.sock.detach() {
			if i == 0 {
				return fail(protocol.ReasonInternal, "write_stuck", nil)
			}
			rt.lose(hs)
		}
	}
	return nil
}

// stopReads interrupts the read loops of the sockets (finish step 2).
func (ho *handoff) stopReads(rt *runtime, f **failure) {
	for _, hs := range ho.socks {
		if !hs.lost {
			rt.step("finish.stopread", hs.sock.stopRead, f)
		}
	}
}

// joinReads waits for the sockets' read loops, all within winnerReadJoin
// (finish step 3). The library never hands out a socket it still
// reads: the primary path's stuck loop fails the session, an extra path's
// loses that socket.
func (rt *runtime) joinReads(ho *handoff) *failure {
	t := time.NewTimer(winnerReadJoin)
	defer t.Stop()
	expired := false
	for i, hs := range ho.socks {
		if hs.lost {
			continue
		}
		done := false
		if !expired {
			select {
			case <-hs.sock.readDone:
				done = true
			case <-t.C:
				expired = true
			}
		}
		if !done {
			select {
			case <-hs.sock.readDone:
				done = true
			default:
			}
		}
		switch {
		case done:
		case i == 0:
			return fail(protocol.ReasonInternal, "readloop_stuck", nil)
		default:
			rt.lose(hs)
		}
	}
	return nil
}

// restore clears the sockets' deadlines and restores their TTL: the
// library's last touch of each (finish step 4).
func (ho *handoff) restore(rt *runtime, f **failure) {
	for i, hs := range ho.socks {
		if hs.lost {
			continue
		}
		s := hs.sock
		var failureHere *failure
		rt.step("finish.restore", func() {
			if err := s.restore(); err != nil {
				failureHere = fail(protocol.ReasonInternal, "restore_"+protocol.Detail(s.fam), err)
			}
		}, &failureHere)
		if failureHere != nil {
			if i == 0 {
				*f = failureHere
				return
			}
			rt.log(slog.LevelWarn, "holepunch: dropped extra path socket", "family", s.fam, "err", failureHere.err)
			rt.lose(hs)
		}
	}
}

func (s *udpSock) restore() error {
	if err := s.conn.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("%s clear read deadline: %w", s.fam, err)
	}
	if err := s.conn.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("%s clear write deadline: %w", s.fam, err)
	}
	if s.curHop != 0 {
		if err := s.hop.set(0); err != nil {
			return fmt.Errorf("%s restore hop limit: %w", s.fam, err)
		}
	}
	return nil
}

// lose closes an extra path's socket that cannot be handed over, and its
// port mapping; the paths on it are dropped.
func (rt *runtime) lose(hs *handSock) {
	hs.lost = true
	rt.closeHanded(hs)
}

// closeAll closes every socket finish took out of the session group: the
// session failed after step 1, and nothing else would ever close them.
func (rt *runtime) closeAll(ho *handoff) {
	for _, hs := range ho.socks {
		if hs.owned && !hs.lost {
			hs.lost = true
			rt.closeHanded(hs)
		}
	}
}

func (rt *runtime) closeHanded(hs *handSock) {
	var f *failure
	if hs.mapping != nil {
		rt.step("finish.releasemapping", func() { _ = hs.mapping.Close() }, &f)
	}
	rt.step("finish.closewinner", func() { _ = hs.sock.conn.Close() }, &f)
}

// paths returns the extra paths whose sockets are handed over.
func (ho *handoff) paths() []handPath {
	var out []handPath
	for _, p := range ho.extra {
		if !p.s.lost {
			out = append(out, p)
		}
	}
	return out
}
