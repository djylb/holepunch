package portkeep

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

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

// keepChecked checks every new outside address at once and an unchanged one
// from time to time.
func (k *keeper) keepChecked(ctx context.Context, local netip.Addr) {
	for retry := checkRetry; ; {
		k.mu.Lock()
		state, epoch := k.state, k.epoch
		k.mu.Unlock()
		wait := k.cfg.Recheck
		if state.Outside.IsValid() {
			got, err := k.asker.Check(ctx, k.network, state.Outside, local)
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
