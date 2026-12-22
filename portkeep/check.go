package portkeep

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
)

// The check protocol. The asker, which keeps the port, connects to a Checker
// from another local port and says what to try; the checker names the address
// it will come from, so that the asker can tell its probe from a visitor;
// only when the asker is ready does the probe set out:
//
//	asker   -> checker  request: magic, transport, address, port, token A
//	checker -> asker    offer: status, address and port of the probe, token C
//	asker   -> checker  one byte, ready
//	checker -> port     probe: magic, token C   (over TCP or UDP)
//	port    -> checker  reply: magic, token A
//	checker -> asker    result
//
// Integers are big-endian and IPv4 addresses IPv4-mapped. The tokens are
// random: an answer proves that the probe arrived at the port of the asker
// and nowhere else.
const (
	requestMagic = "hpkeep1\n"
	probeMagic   = "hpprobe1"
	replyMagic   = "hpreply1"

	addrLen    = 16 + 2
	requestLen = len(requestMagic) + 1 + addrLen + tokenLen
	offerLen   = 1 + addrLen + tokenLen
	probeLen   = len(probeMagic) + tokenLen
	tokenLen   = 16

	protoTCP = 6
	protoUDP = 17

	readyByte = 1
)

// Offer states.
const (
	offerReady   = 0
	offerRefused = 1 // the checker does not try such an address
	offerFailed  = 2 // the checker cannot try now
)

// Results.
const (
	resultFailed      = 0 // the checker could not try
	resultReached     = 1 // the port answered
	resultUnreachable = 2 // nothing answered, or a refusal
	resultOther       = 3 // something else answered
)

const (
	probeTimeout = 5 * time.Second  // the checker's attempt
	checkTimeout = 15 * time.Second // a whole check, either side
	checkRetry   = time.Minute      // after a check that established nothing; doubles up to Recheck

	// probeMemory is longer than NATs should remember what the port sent in
	// answer to a probe (RFC 4787: 5 min; RFC 5382: 4 min once closed).
	probeMemory = 10 * time.Minute
)

type token [tokenLen]byte

func newToken() (t token) {
	_, _ = rand.Read(t[:]) // crypto/rand.Read never fails
	return t
}

func appendAddr(b []byte, ap netip.AddrPort) []byte {
	ip := netip.IPv6Unspecified()
	if ap.Addr().IsValid() {
		ip = ap.Addr()
	}
	a := ip.As16()
	return binary.BigEndian.AppendUint16(append(b, a[:]...), ap.Port())
}

func parseAddr(b []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[:16])).Unmap(), binary.BigEndian.Uint16(b[16:]))
}

func appendProbe(b []byte, magic string, t token) []byte { return append(append(b, magic...), t[:]...) }

// probe is one the port waits for.
type probe struct {
	from    netip.AddrPort // announced
	outside netip.AddrPort // where it is sent to
	ours    token          // sent back
	theirs  token          // expected
	arrived chan netip.AddrPort
}

// matches reports whether b is the probe, and tells the check about it.
func (p *probe) matches(b []byte, from netip.AddrPort) bool {
	if len(b) != probeLen || string(b[:len(probeMagic)]) != probeMagic || token(b[len(probeMagic):]) != p.theirs {
		return false
	}
	select {
	case p.arrived <- from:
	default:
	}
	return true
}

// answerTCP handles a connection from the checker's announced address, and
// closes it: it is no visitor's.
func (k *keeper) answerTCP(ctx context.Context, c net.Conn, p *probe, from netip.AddrPort) {
	stop := life.OnDone(ctx, func() { _ = c.Close() })
	defer func() {
		stop()
		_ = c.Close()
	}()
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	b := make([]byte, probeLen)
	if _, err := io.ReadFull(c, b); err != nil || !p.matches(b, from) {
		return
	}
	k.answered(p, from)
	if _, err := c.Write(appendProbe(b[:0], replyMagic, p.ours)); err == nil {
		_, _ = c.Read(b[:1]) // until the checker has read it and hangs up
	}
}

// expected returns the check in progress when from is the address its
// checker announced.
func (k *keeper) expected(from netip.AddrPort) *probe {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pending == nil || k.pending.from != from {
		return nil
	}
	return k.pending
}

func (k *keeper) expect(p *probe) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pending, k.past = p, nil
}

// finished ends the wait for the probe, whose repetitions may still come.
func (k *keeper) finished() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.pending, k.past = nil, k.pending
}

// reply is what the kept port sent to a checker.
type reply struct {
	outside netip.AddrPort
	at      time.Time
}

// answered notes that the port sends a reply to from: for a while the NAT
// may let that address in at the same outside address, stranger or not.
func (k *keeper) answered(p *probe, from netip.AddrPort) {
	now := time.Now()
	k.mu.Lock()
	defer k.mu.Unlock()
	maps.DeleteFunc(k.replies, func(_ netip.Addr, r reply) bool { return now.Sub(r.at) >= probeMemory })
	k.replies[from.Addr()] = reply{p.outside, now}
}

// remembered reports whether the NAT may still know ip from the last check.
func (k *keeper) remembered(ip netip.Addr, outside netip.AddrPort) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, ok := k.replies[ip]
	return ok && r.outside == outside && time.Since(r.at) < probeMemory
}

// keepChecked checks every new outside address at once and an unchanged one
// from time to time.
func (k *keeper) keepChecked(ctx context.Context, local netip.Addr) {
	for retry := checkRetry; ; {
		k.mu.Lock()
		state, epoch := k.state, k.epoch
		k.mu.Unlock()
		wait := k.cfg.Recheck
		if state.Outside.IsValid() {
			got, err := k.checkAll(ctx, state.Outside, local)
			if got == protocol.TriFalse && !k.confirm(ctx, epoch) {
				got, err = protocol.TriUnknown, errors.New("portkeep: no observer confirmed the address after the check")
			}
			if ctx.Err() != nil {
				return
			}
			k.update(func(s *State) {
				if k.epoch != epoch {
					return // about another address or opening
				}
				s.CheckErr = err
				if got != protocol.TriUnknown {
					s.Reachable, s.Checked = got, time.Now()
				}
			})
			if got != protocol.TriUnknown {
				retry = checkRetry
			} else {
				wait = min(retry, wait)
				retry = min(2*retry, k.cfg.Recheck)
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-k.check:
			retry = checkRetry
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
		if ctx.Err() != nil {
			return
		}
	}
}

// checkAll asks the checkers in turn until one gets in. One that does not is
// believed only when no other does.
func (k *keeper) checkAll(ctx context.Context, outside netip.AddrPort, local netip.Addr) (protocol.Tri, error) {
	result := protocol.TriUnknown
	var errs []error
	for _, checker := range k.cfg.Checkers {
		cctx, cancel := context.WithTimeout(ctx, checkTimeout)
		got, err := k.checkWith(cctx, checker, outside, local)
		cancel()
		switch got {
		case protocol.TriTrue:
			return got, nil
		case protocol.TriFalse:
			result = got
		case protocol.TriUnknown:
			errs = append(errs, fmt.Errorf("portkeep: checker %s: %w", checker, err))
		}
	}
	if result == protocol.TriFalse {
		return result, nil
	}
	return result, errors.Join(errs...)
}

// checkWith has one checker try outside. An error comes with an unknown
// result.
func (k *keeper) checkWith(ctx context.Context, checker string, outside netip.AddrPort, local netip.Addr) (protocol.Tri, error) {
	conn, err := k.dialChecker(ctx, checker, local)
	if err != nil {
		return protocol.TriUnknown, err
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return protocol.TriUnknown, err
	}
	stop := life.OnDone(ctx, func() { _ = conn.Close() })
	defer stop()

	p := &probe{outside: outside, ours: newToken(), arrived: make(chan netip.AddrPort, 1)}
	proto := byte(protoTCP)
	if k.network == "udp" {
		proto = protoUDP
	}
	req := append(append(make([]byte, 0, requestLen), requestMagic...), proto)
	req = append(appendAddr(req, outside), p.ours[:]...)
	if _, err := conn.Write(req); err != nil {
		return protocol.TriUnknown, err
	}
	var offer [offerLen]byte
	if _, err := io.ReadFull(conn, offer[:]); err != nil {
		return protocol.TriUnknown, err
	}
	switch offer[0] {
	case offerReady:
	case offerRefused:
		return protocol.TriUnknown, errors.New("it does not try this address")
	default:
		return protocol.TriUnknown, errors.New("it cannot try now")
	}
	p.from, p.theirs = parseAddr(offer[1:]), token(offer[1+addrLen:])
	if p.from.Addr().IsUnspecified() {
		p.from = netip.AddrPortFrom(netaddr.Canon(netaddr.AddrPortOf(conn.RemoteAddr())).Addr(), p.from.Port())
	}
	if err := k.uninvolved(p.from.Addr(), outside.Addr()); err != nil {
		return protocol.TriUnknown, err
	}
	if k.remembered(p.from.Addr(), outside) {
		return protocol.TriUnknown, fmt.Errorf("the port answered %v less than %v ago", p.from.Addr(), probeMemory)
	}
	k.expect(p)
	defer k.finished()
	if _, err := conn.Write([]byte{readyByte}); err != nil {
		return protocol.TriUnknown, err
	}
	result := offer[:1]
	_, err = io.ReadFull(conn, result)
	select {
	case from := <-p.arrived:
		if from.Addr() != p.from.Addr() {
			return protocol.TriUnknown, fmt.Errorf("the probe came from %v and not from %v (Checker.Public)", from.Addr(), p.from.Addr())
		}
		if err := k.uninvolved(from.Addr(), outside.Addr()); err != nil {
			return protocol.TriUnknown, err
		}
		return protocol.TriTrue, nil // seen here, whatever the checker says
	default:
	}
	if err != nil {
		return protocol.TriUnknown, err
	}
	switch result[0] {
	case resultUnreachable:
		return protocol.TriFalse, nil
	case resultReached, resultOther:
		return protocol.TriUnknown, fmt.Errorf("something other than this port answers at %v", outside)
	default:
		return protocol.TriUnknown, errors.New("it could not try")
	}
}

// uninvolved says why a probe from ip would prove nothing about strangers.
func (k *keeper) uninvolved(ip, outside netip.Addr) error {
	switch {
	case ip == outside:
		return errors.New("it is behind the same outside address")
	case netaddr.ScopeOf(ip) != netaddr.ScopeOf(outside):
		return fmt.Errorf("its address %v is not in the same network as %v", ip, outside)
	case !k.contacts.stranger(ip):
		return fmt.Errorf("the port has been in contact with %v", ip)
	}
	return nil
}

func (k *keeper) dialChecker(ctx context.Context, checker string, local netip.Addr) (conn net.Conn, err error) {
	if dial := k.cfg.DialChecker; dial != nil {
		perr := life.Safe("portkeep.DialChecker", func() { conn, err = dial(ctx, checker) })
		if err = cmp.Or(perr, err); err == nil && life.IsNil(conn) {
			err = errors.New("DialChecker returned no connection")
		}
		return conn, err
	}
	remote, err := k.cfg.resolve(ctx, checker, local)
	if err != nil {
		return nil, err
	}
	e, err := k.cfg.listenTCP(ctx, netip.AddrPortFrom(local, 0))
	if err != nil {
		return nil, err
	}
	defer func() { _ = e.Close() }() // the connection stays
	return e.DialContext(ctx, remote)
}
