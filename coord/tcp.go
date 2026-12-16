package coord

import (
	"bytes"
	"context"
	"net"
	"net/netip"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/protocol"
)

// TCPPeer binds an authenticated identity and transport offer to a dedicated
// TCP observation connection accepted by the application. The endpoint must
// dial it from the local TCP port it intends to punch. TLS is fine if
// RemoteAddr preserves the socket's *net.TCPAddr. Never pass a proxy,
// a peer-supplied address wrapper or an unrelated control connection.
type TCPPeer struct {
	ID        holepunch.PeerID
	Conn      net.Conn
	Transport protocol.Transport
}

// TCPIntroduction gives one endpoint the other endpoint's observed TCP
// source and a detached copy of its transport data. The endpoint decides
// whether and when to try this candidate. NAT may change the source port
// for a different destination.
type TCPIntroduction struct {
	Remote    netip.AddrPort
	Transport protocol.TransportPick
}

// IntroduceTCP authorizes a pair and returns one candidate per endpoint.
// The application must bind each connection to its authenticated ID, check
// that both belong to the same unexpired attempt, and send each result only
// to its recipient over existing private signaling. The host retains no
// observations by identity and cannot detect a proxy or a stale connection.
// It borrows the connections only for RemoteAddr and never closes them.
//
// The sources must be distinct and share an IP family allowed by
// [HostConfig.Families]. Public sources pair only
// with public sources, loopback only with loopback. Private sources (including
// shared address space) must share a /24 for IPv4 or a /64 for IPv6. Use
// these only within a known common network, since overlapping prefixes
// cannot prove reachability. Link-local addresses are excluded.
//
// NoObserver is sufficient. This operation uses no UDP probes, NAT traits
// or STUN. Close cancels authorization and waits for the call to finish.
// On error both results are zero.
func (h *Host) IntroduceTCP(ctx context.Context, initiator, responder TCPPeer) (forInitiator, forResponder TCPIntroduction, err error) {
	if h == nil || h.engine == nil || life.IsNil(ctx) {
		return TCPIntroduction{}, TCPIntroduction{}, argumentError("tcp", "an initialized host and context are required")
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return TCPIntroduction{}, TCPIntroduction{}, holepunch.ErrClosed
	}
	h.pairs.Add(1)
	h.mu.Unlock()
	defer h.pairs.Done()

	pe := life.Safe("coord.introduce_tcp", func() {
		run, cancel := context.WithCancelCause(ctx)
		defer cancel(nil)
		stop := context.AfterFunc(h.group.Context(), func() { cancel(holepunch.ErrClosed) })
		defer stop()
		forInitiator, forResponder, err = h.introduceTCP(run, initiator, responder)
	})
	if pe != nil {
		return TCPIntroduction{}, TCPIntroduction{}, pe
	}
	return forInitiator, forResponder, err
}

func (h *Host) introduceTCP(ctx context.Context, a, b TCPPeer) (TCPIntroduction, TCPIntroduction, error) {
	for _, p := range [...]TCPPeer{a, b} {
		if len(p.ID) == 0 || len(p.ID) > h.maxID || life.IsNil(p.Conn) {
			return TCPIntroduction{}, TCPIntroduction{}, argumentError("tcp_peer", "invalid peer identity or connection")
		}
		if protocol.CheckTransportMode(p.Transport.Mode) != nil || len(p.Transport.Data) > protocol.MaxTransportData {
			return TCPIntroduction{}, TCPIntroduction{}, argumentError("transport", "invalid transport offer")
		}
	}
	pending, err := h.engine.limiter.beginAdmission()
	if err != nil {
		return TCPIntroduction{}, TCPIntroduction{}, err
	}
	defer h.engine.limiter.leavePending(&pending)
	if err := h.allow(ctx, a.ID, b.ID); err != nil {
		return TCPIntroduction{}, TCPIntroduction{}, err
	}
	mode, ok := pickTransport(a.Transport.Mode, b.Transport.Mode, h.engine.cfg.TransportFallback)
	if !ok {
		return TCPIntroduction{}, TCPIntroduction{}, &holepunch.Error{Reason: protocol.ReasonTransportMismatch}
	}

	var sources [2]netip.AddrPort
	for i, conn := range [...]net.Conn{a.Conn, b.Conn} {
		sources[i] = tcpSource(conn.RemoteAddr())
		if err := life.Cause(ctx); err != nil {
			return TCPIntroduction{}, TCPIntroduction{}, err
		}
		if !sources[i].IsValid() {
			return TCPIntroduction{}, TCPIntroduction{}, argumentError("tcp_source", "invalid TCP source")
		}
	}
	left, right := sources[0].Addr(), sources[1].Addr()
	family := protocol.FamilyOf(left)
	if !family.Matches(right) || !socketconfig.AllowsFamily(family, h.families) {
		return TCPIntroduction{}, TCPIntroduction{}, &holepunch.Error{Reason: protocol.ReasonNoCommonFamily}
	}
	if sources[0] == sources[1] || !sameTCPScope(left, right) {
		return TCPIntroduction{}, TCPIntroduction{}, argumentError("tcp_source", "incompatible TCP sources")
	}
	// Close may have started before its AfterFunc has run.
	h.mu.Lock()
	closed := h.closed
	h.mu.Unlock()
	if closed {
		return TCPIntroduction{}, TCPIntroduction{}, holepunch.ErrClosed
	}
	intro := func(remote netip.AddrPort, data []byte) TCPIntroduction {
		return TCPIntroduction{
			Remote:    remote,
			Transport: protocol.TransportPick{Mode: mode, PeerData: bytes.Clone(data)},
		}
	}
	return intro(sources[1], b.Transport.Data), intro(sources[0], a.Transport.Data), nil
}

func tcpSource(addr net.Addr) netip.AddrPort {
	// TCPAddr.AddrPort narrows the port and may discard a zone on IPv4.
	a, ok := addr.(*net.TCPAddr)
	if !ok || a == nil || a.Port < 1 || a.Port > 65535 || a.Zone != "" {
		return netip.AddrPort{}
	}
	ap := netaddr.Unmap(a.AddrPort())
	if !ap.Addr().IsGlobalUnicast() && !ap.Addr().IsLoopback() {
		return netip.AddrPort{}
	}
	return ap
}

func sameTCPScope(a, b netip.Addr) bool {
	if a.IsLoopback() || b.IsLoopback() {
		return a.IsLoopback() && b.IsLoopback()
	}
	if publicA, publicB := netaddr.Public(a), netaddr.Public(b); publicA || publicB {
		return publicA && publicB
	}
	return lanPrefix(a).Contains(b)
}
