package quicpath

import (
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/djylb/holepunch"
)

// A real UDP socket keeps its kernel-specific batch and ECN support. For an
// injected PacketConn, quic-go's background readers and writers enter via
// this boundary: no unchecked length, address method or panic reaches them.
type packetConn struct {
	net.PacketConn
	local       *net.UDPAddr
	mu          sync.Mutex
	deadlineErr error
}

func transportConn(pc net.PacketConn) (net.PacketConn, error) {
	if udp, ok := pc.(*net.UDPConn); ok && udp != nil {
		return pc, nil
	}
	c := &packetConn{PacketConn: pc}
	pe := holepunch.RecoverCallback("quic.localAddr", func() {
		if ap, ok := addrPort(pc.LocalAddr()); ok && ap.IsValid() {
			c.local = net.UDPAddrFromAddrPort(ap)
		}
	})
	if pe != nil {
		return nil, pe
	}
	if c.local == nil {
		return nil, invalid("invalid local socket address")
	}
	return c, nil
}

func (c *packetConn) LocalAddr() net.Addr { return c.local }

func (c *packetConn) ReadFrom(buf []byte) (n int, addr net.Addr, err error) {
	pe := holepunch.RecoverCallback("quic.read", func() {
		n, addr, err = c.PacketConn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 0 || n > len(buf) {
			err = io.ErrUnexpectedEOF
			return
		}
		ap, ok := addrPort(addr)
		if !ok {
			err = errUnexpectedPeer
			return
		}
		if _, udp := addr.(*net.UDPAddr); !udp {
			addr = net.UDPAddrFromAddrPort(ap)
		}
	})
	if pe != nil {
		return 0, nil, pe
	}
	if err != nil {
		return 0, nil, err
	}
	return n, addr, nil
}

func (c *packetConn) WriteTo(buf []byte, addr net.Addr) (n int, err error) {
	pe := holepunch.RecoverCallback("quic.write", func() {
		n, err = c.PacketConn.WriteTo(buf, addr)
		if n < 0 || n > len(buf) {
			n = 0
			err = io.ErrShortWrite
		} else if n != len(buf) && err == nil {
			err = io.ErrShortWrite
		}
	})
	if pe != nil {
		return 0, pe
	}
	return n, err
}

func (c *packetConn) SetReadDeadline(at time.Time) error {
	var closed bool
	err := closeResource(func() error {
		err := c.PacketConn.SetReadDeadline(at)
		closed = errors.Is(err, net.ErrClosed)
		return err
	})
	if err == nil || closed {
		return err
	}
	// Transport.Close suppresses read deadline errors. Retain the first
	// cause for the set owner, and interrupt a blocked reader through the
	// combined deadline when just the read-specific operation failed. If
	// neither deadline works, Close must wake ReadFrom so the transport can
	// join its reader. The session still owns the mapping releases.
	if !at.IsZero() {
		if fallback := c.SetDeadline(at); fallback != nil {
			err = errors.Join(err, fallback, c.Close())
		}
	}
	c.mu.Lock()
	if c.deadlineErr == nil {
		c.deadlineErr = err
	}
	c.mu.Unlock()
	return err
}
func (c *packetConn) SetWriteDeadline(at time.Time) error {
	return closeResource(func() error { return c.PacketConn.SetWriteDeadline(at) })
}
func (c *packetConn) SetDeadline(at time.Time) error {
	return closeResource(func() error { return c.PacketConn.SetDeadline(at) })
}
func (c *packetConn) Close() error { return closeResource(c.PacketConn.Close) }
