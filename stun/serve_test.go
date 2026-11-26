package stun

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
)

type requestBurst struct {
	net.PacketConn
	src                 netip.Addr
	requests, sent, got int
}

func (b *requestBurst) ReadFrom(p []byte) (int, net.Addr, error) {
	if b.requests == 0 {
		return 0, nil, net.ErrClosed
	}
	b.requests--
	req := AppendBindingRequest(p[:0], TransactionID{})
	b.got += len(req)
	src := b.src
	if !src.IsValid() {
		var ip [4]byte
		binary.BigEndian.PutUint32(ip[:], uint32(b.requests+1))
		src = netip.AddrFrom4(ip)
	}
	return len(req), net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, uint16(b.requests+1))), nil
}

func (b *requestBurst) WriteTo(p []byte, _ net.Addr) (int, error) {
	b.sent += len(p)
	return len(p), nil
}

func TestServeReplyBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, v := range []struct {
			ip    netip.Addr
			reply int
		}{{netip.IPv4Unspecified(), 32}, {netip.IPv6Loopback(), 44}} {
			b := &requestBurst{src: v.ip, requests: 64}
			if err := Serve(b); !errors.Is(err, net.ErrClosed) || b.got != 64*HeaderSize || b.sent != 32*v.reply {
				t.Fatalf("received %d, wrote %d, err %v", b.got, b.sent, err)
			}
		}
		// A new IPv4 source per request leaves the per-socket burst as the cap.
		b := &requestBurst{requests: 2048}
		if err := Serve(b); !errors.Is(err, net.ErrClosed) || b.got != 2048*HeaderSize || b.sent != 1024*32 {
			t.Fatalf("socket burst: received %d, wrote %d, err %v", b.got, b.sent, err)
		}
		b = &requestBurst{requests: 4}
		cfg := ServerConfig{Total: Rate{PerSec: 1, Burst: 2}}
		if err := cfg.Serve(b); !errors.Is(err, net.ErrClosed) || b.sent != 2*32 {
			t.Fatalf("configured burst: wrote %d, err %v", b.sent, err)
		}
	})
}
