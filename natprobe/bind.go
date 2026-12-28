package natprobe

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
)

// errServerClosed is the error of a bind that Close interrupted.
var errServerClosed = fmt.Errorf("natprobe: server closed: %w", net.ErrClosed)

// extraReadBuffer is the receive buffer of the extra-reply sockets, which are
// never read: the kernel need not keep much for them.
const extraReadBuffer = 1024

// listener is one observer socket. It serves one observer per address slot
// of its group: ids (og+k)*8 + pi for k < slots.
type listener struct {
	local netip.AddrPort
	raw   net.PacketConn
	conn  packetConn
	// msg is set on a wildcard socket that reports each datagram's
	// destination: replies leave from it.
	msg   msgConn
	fam   protocol.Family
	advs  []netip.Addr // the group's Advertise, by slot
	pool  *pool        // the group's extra-reply pool
	dead  atomic.Bool  // stopped after a reader-loop panic
	port  uint16
	id    uint8 // the observer id of its first slot, for names and logs
	og    uint8 // the observer group of its first slot
	slots uint8 // its group's address slots
	pi    uint8 // its port index in the group
	group uint8 // its config group
	alt   bool
	flags uint8 // slotAlt, slotPrivate, slotPublic
}

// serves reports whether aux, a probe's observer id, is one of l's.
func (l *listener) serves(aux uint16) bool {
	og := aux / portsPerGroup
	return aux%portsPerGroup == uint16(l.pi) && og >= uint16(l.og) && og < uint16(l.og)+uint16(l.slots)
}

// msgConn is the control-data interface of *net.UDPConn: the destination of
// a datagram read, the source of one written (udpsock).
type msgConn interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
	WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error)
}

// pool is a fixed set of extra-reply sockets of one group. They are only
// written to, and in turn, so the extra's source port varies.
type pool struct {
	conns []packetConn
	msgs  []msgConn // the same sockets, when they can name their source; nil otherwise
	ports []uint16
	next  atomic.Uint32
}

func (p *pool) usable() bool { return p != nil && len(p.conns) > 0 }

// pick returns the next socket in turn. The index is reduced in uint32: an
// int conversion first would turn negative on 32-bit platforms once the
// counter passes 2^31.
func (p *pool) pick() (packetConn, msgConn, uint16) {
	i := p.next.Add(1) % uint32(len(p.conns))
	var m msgConn
	if p.msgs != nil {
		m = p.msgs[i]
	}
	return p.conns[i], m, p.ports[i]
}

// bind opens the listeners and the pools of every group and hands each
// socket to g, so that a failure half way, or Close, closes what was opened.
// An optional group that cannot be bound is closed and skipped: live[gi]
// tells which groups started. It fails when no non-alt group started.
func (s *Server) bind(g *life.Group) (ls []*listener, alt [2]*pool, live []bool, err error) {
	live = make([]bool, len(s.cfg.Groups))
	var skipped []error
	main, og := false, 0
	for gi, grp := range s.cfg.Groups {
		group, p, opened, gerr := s.bindGroup(g, gi, og, grp)
		og += grp.Slots
		if gerr != nil {
			if !grp.Optional || errors.Is(gerr, errServerClosed) {
				return nil, alt, nil, gerr
			}
			for _, pc := range opened {
				if g.Disown(pc) {
					_ = life.Safe("natprobe/close-skipped", func() { _ = pc.Close() })
				}
			}
			skipped = append(skipped, gerr)
			s.log(slog.LevelWarn, "natprobe: optional group skipped", "group", gi, "bind", grp.Bind.String(), "err", gerr.Error())
			continue
		}
		live[gi] = true
		main = main || !grp.Alt
		if grp.Alt {
			alt[protocol.FamilyOf(grp.Bind).Index()] = p
		}
		ls = append(ls, group...)
	}
	if !main {
		return nil, alt, nil, fmt.Errorf("natprobe: no non-alt group started: %w", errors.Join(skipped...))
	}
	return ls, alt, live, nil
}

// bindGroup opens the listeners and the extra-reply pool of group gi, whose
// first observer group is og. It returns every socket it opened, on failure
// too.
func (s *Server) bindGroup(g *life.Group, gi, og int, grp ObserverGroup) (group []*listener, p *pool, opened []net.PacketConn, err error) {
	fam := protocol.FamilyOf(grp.Bind)
	wildcard := grp.Bind.IsUnspecified()
	n := s.cfg.PortCount
	var flags uint8
	if grp.Alt {
		n, flags = 1, slotAlt
	}
	switch grp.Scope {
	case ScopeAuto: // each announced address's own (handle.Announce)
	case ScopePrivate:
		flags |= slotPrivate
	case ScopePublic:
		flags |= slotPublic
	}
	for pi := range n {
		port := 0
		if s.cfg.BasePort > 0 {
			port = s.cfg.BasePort + pi
		}
		index := pi
		if s.cfg.SharedPort && !grp.Alt {
			index++
		}
		id := uint8(og*portsPerGroup + index)
		ap := netip.AddrPortFrom(grp.Bind, uint16(port))
		name := fmt.Sprintf("natprobe/listener[%d]", id)
		borrow := gi == s.baseGroup && pi == 0 && s.cfg.Base != nil
		pc, err := s.open(g, name, string(fam), ap, 0, borrow)
		if err != nil {
			return nil, nil, opened, err
		}
		opened = append(opened, pc)
		local := pc.local
		lp := local.Port()
		if lp == 0 {
			if port == 0 {
				// The kernel chose a port the conn does not tell: the
				// observer could not be advertised.
				return nil, nil, opened, fmt.Errorf("natprobe: listen %s %v: unknown local port", fam, grp.Bind)
			}
			lp = uint16(port)
			local = ap
		}
		l := &listener{id: id, og: uint8(og), slots: uint8(grp.Slots), pi: uint8(index), group: uint8(gi), fam: fam,
			alt: grp.Alt, flags: flags, local: local, raw: pc, conn: adaptConn(pc.PacketConn), port: lp, advs: grp.Advertise}
		if wildcard {
			if borrow {
				// Preconfigured ancillary data is usable without enabling an
				// option on the borrowed socket.
				l.msg, _ = pc.PacketConn.(msgConn)
			} else {
				l.msg = dstConn(pc.PacketConn)
			}
		}
		group = append(group, l)
	}
	// The alt pool also serves change-IP replies. An ordinary group with
	// extra replies disabled needs only the announced listener sockets.
	if s.cfg.NoExtraReply && !grp.Alt {
		return group, nil, opened, nil
	}
	p = &pool{}
	for k := range s.cfg.ExtraSockets {
		pc, err := s.open(g, fmt.Sprintf("natprobe/extra[%d/%d]", gi, k), string(fam), netip.AddrPortFrom(grp.Bind, 0), extraReadBuffer, false)
		if err != nil {
			return nil, nil, opened, err
		}
		opened = append(opened, pc)
		if port := pc.local.Port(); port != 0 {
			p.conns = append(p.conns, adaptConn(pc.PacketConn))
			p.ports = append(p.ports, port)
			if m, ok := pc.PacketConn.(msgConn); ok && wildcard {
				p.msgs = append(p.msgs, m)
			}
		}
	}
	if len(p.msgs) != len(p.conns) {
		p.msgs = nil
	}
	for _, l := range group {
		l.pool = p
	}
	return group, p, opened, nil
}

// dstConn switches on the destination reports of a wildcard socket and
// returns it as a msgConn, or nil when it cannot report them: an injected
// conn without control data, or a system without the option. The conn's
// methods are its Listen's code, called inside a recover boundary.
func dstConn(pc net.PacketConn) msgConn {
	m, ok := pc.(msgConn)
	if !ok {
		return nil
	}
	var err error
	if life.Safe("natprobe/dstaddr", func() { err = udpsock.EnableDstAddr(pc) }) != nil || err != nil {
		return nil
	}
	return m
}

// boundSocket is the group's comparable, idempotent resource handle. It
// preserves the underlying conn's optional I/O operations independently of
// the shutdown operation (closing an owned socket or interrupting Base).
type boundSocket struct {
	net.PacketConn
	stop  func() error
	local netip.AddrPort
}

func (b *boundSocket) Close() error { return b.stop() }

func (s *Server) open(g *life.Group, name, network string, ap netip.AddrPort, readBuffer int, borrow bool) (*boundSocket, error) {
	var pc net.PacketConn
	if borrow {
		pc = s.cfg.Base
		// Some wrappers accept clearing a deadline even though they cannot
		// interrupt I/O. Exercise the shutdown operation before any reads.
		if err := errors.Join(baseDeadline(pc, time.Unix(1, 0)), baseDeadline(pc, time.Time{})); err != nil {
			return nil, errors.Join(&protocol.ValidationError{Reason: protocol.ReasonInvalidArgument, Detail: "base_deadline", Msg: "Base must support read and write interruption"}, err)
		}
	} else {
		listen := s.cfg.Listen
		if listen == nil {
			listen = defaultListen
		}
		var err error
		if pe := life.Safe("natprobe/listen", func() { pc, err = listen(network, ap) }); pe != nil {
			err = pe
		}
		if err != nil {
			if !life.IsNil(pc) {
				_ = life.Safe("natprobe/close-failed", func() { _ = pc.Close() })
			}
			return nil, fmt.Errorf("natprobe: listen %s %v: %w", network, ap, err)
		}
	}
	if life.IsNil(pc) {
		return nil, fmt.Errorf("natprobe: listen %s %v: nil conn", network, ap)
	}
	stop := pc.Close
	if borrow {
		stop = func() error { return baseDeadline(pc, time.Unix(1, 0)) }
	}
	b := &boundSocket{PacketConn: pc, stop: sync.OnceValue(stop)}
	if !g.Own(name, b) {
		return nil, errServerClosed
	}
	pe := life.Safe("natprobe/listen", func() {
		if readBuffer > 0 {
			if rb, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
				_ = rb.SetReadBuffer(readBuffer)
			}
		}
		b.local = netaddr.Unmap(netaddr.AddrPortOf(pc.LocalAddr()))
	})
	if pe != nil {
		if g.Disown(b) {
			_ = life.Safe("natprobe/close-failed", func() { _ = b.Close() })
		}
		return nil, fmt.Errorf("natprobe: listen %s %v: %w", network, ap, pe)
	}
	return b, nil
}

// wildcardFamilies returns the families of the wildcard groups on a host
// with at least two global addresses of that family: replies of a
// wildcard socket leave from the address the kernel routes by, which may not
// be the one the client probed.
func wildcardFamilies(groups []ObserverGroup, prefixes []netip.Prefix) []protocol.Family {
	var global [2]int
	for _, p := range prefixes {
		if a := p.Addr().Unmap(); netaddr.Public(a) {
			global[protocol.FamilyOf(a).Index()]++
		}
	}
	var out []protocol.Family
	for _, grp := range groups {
		fam := protocol.FamilyOf(grp.Bind)
		if grp.Bind.IsUnspecified() && global[fam.Index()] >= 2 && !slices.Contains(out, fam) {
			out = append(out, fam)
		}
	}
	return out
}

func baseDeadline(pc net.PacketConn, at time.Time) (err error) {
	if pe := life.Safe("natprobe/base.SetDeadline", func() { err = pc.SetDeadline(at) }); pe != nil {
		return pe
	}
	return err
}
