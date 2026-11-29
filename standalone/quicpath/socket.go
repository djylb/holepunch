package quicpath

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/quic-go/quic-go"
)

// socket owns the QUIC transport shared by the routes on one UDP socket.
type socket struct {
	pc        net.PacketConn
	tr        *quic.Transport
	ln        *quic.Listener
	opening   *listenAttempt
	parked    map[netip.AddrPort]*quic.Conn
	changed   chan struct{}
	mu        sync.Mutex
	accepting bool
}

type listenAttempt struct {
	ln   *quic.Listener
	err  error
	done chan struct{}
}

// accept returns the next connection from peer: one parked for it, or the
// next one ln accepts. One Accept at a time reads ln; a connection it gets
// for another path of the socket is parked for that path, and the waiting
// Accepts look again.
func (s *socket) accept(ctx context.Context, ln *quic.Listener, peer netip.AddrPort, known func(netip.AddrPort) bool) (*quic.Conn, error) {
	for {
		s.mu.Lock()
		if qc := s.parked[peer]; qc != nil {
			delete(s.parked, peer)
			s.mu.Unlock()
			if qc.Context().Err() != nil {
				continue // it died while parked: wait for the next one
			}
			return qc, nil
		}
		if s.accepting {
			wait := s.changed
			s.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		s.accepting = true
		s.mu.Unlock()

		qc, err := ln.Accept(ctx)
		var (
			got     *quic.Conn
			discard *quic.Conn
			code    quic.ApplicationErrorCode
			from    netip.AddrPort
		)
		if err == nil {
			from, _ = addrPort(qc.RemoteAddr())
		}
		s.mu.Lock()
		s.accepting = false
		if err == nil {
			switch {
			case from == peer:
				got = qc
			case known(from):
				if s.parked == nil {
					s.parked = make(map[netip.AddrPort]*quic.Conn)
				}
				discard, code = s.parked[from], codeSuperseded
				s.parked[from] = qc
			default:
				discard, code = qc, codeUnexpectedPeer
			}
		}
		close(s.changed)
		s.changed = make(chan struct{})
		s.mu.Unlock()
		if discard != nil {
			_ = discard.CloseWithError(code, "")
		}
		if err != nil {
			return nil, err
		}
		if got != nil {
			return got, nil
		}
	}
}

// close closes the parked connections, the listener and the transport; the
// socket itself stays open.
func (s *socket) close() error {
	var err error
	s.mu.Lock()
	parked := s.parked
	s.parked = nil
	s.mu.Unlock()
	for _, qc := range parked {
		err = errors.Join(err, closeResource(func() error { return qc.CloseWithError(codeClosed, "closed") }))
	}
	if s.ln != nil {
		err = errors.Join(err, closeResource(s.ln.Close))
	}
	if s.tr != nil {
		err = errors.Join(err, closeResource(s.tr.Close))
	}
	if pc, ok := s.pc.(*packetConn); ok {
		pc.mu.Lock()
		err = errors.Join(err, pc.deadlineErr)
		pc.mu.Unlock()
	}
	return err
}

// pathConfig completes base (nil for none) with the path's defaults: the
// keepalive advice as keep-alive period and idle timeout, the transport
// timeout as handshake idle timeout. Fields base sets are kept.
func pathConfig(base *quic.Config, p holepunch.Path, transport time.Duration) *quic.Config {
	c := &quic.Config{}
	if base != nil {
		c = base.Clone()
	}
	c.GetConfigForClient = nil
	if c.HandshakeIdleTimeout <= 0 {
		c.HandshakeIdleTimeout = transport
	}
	if c.MaxIdleTimeout <= 0 {
		c.MaxIdleTimeout = p.Keepalive.Timeout
		if c.MaxIdleTimeout <= 0 {
			c.MaxIdleTimeout = defaultIdleTimeout
		}
	}
	if c.KeepAlivePeriod <= 0 {
		c.KeepAlivePeriod = p.Keepalive.Interval
		if c.KeepAlivePeriod <= 0 || c.KeepAlivePeriod >= c.MaxIdleTimeout {
			c.KeepAlivePeriod = c.MaxIdleTimeout / 3
		}
	}
	return c
}

// Only an explicit remote refusal may clear up on the next attempt.
func final(err error) bool {
	var te *quic.TransportError
	return !errors.As(err, &te) || !te.Remote || te.ErrorCode != quic.ConnectionRefused
}

// addrPort returns a socket address as an AddrPort, IPv4-mapped addresses
// unmapped.
func addrPort(a net.Addr) (netip.AddrPort, bool) {
	switch a := a.(type) {
	case nil:
		return netip.AddrPort{}, false
	case *net.UDPAddr:
		if a == nil || a.Port < 0 || a.Port > 65535 {
			return netip.AddrPort{}, false
		}
		ap := a.AddrPort()
		return unmap(ap), ap.IsValid()
	}
	var address string
	if pe := life.Safe("quic.peerAddress", func() { address = a.String() }); pe != nil {
		return netip.AddrPort{}, false
	}
	// The textual fallback only serves injected net.Addr implementations.
	// Even a complete UDP datagram bounds the amount of text we inspect.
	if len(address) > netaddr.MaxUDPPayload {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return unmap(ap), true
}

func unmap(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
