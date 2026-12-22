package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"

	"github.com/djylb/holepunch/internal/life"
)

// QueryTCP sends one Binding Request on an established TCP connection and
// returns the address and port the server sees for this connection. It reads
// exactly one STUN frame (at most 1500 bytes), without a length prefix.
// A mismatched transaction ID is an error. There are no retransmissions.
// To keep the mapping alive, repeat successful queries sequentially.
//
// Give ctx a deadline to bound the wait. QueryTCP takes exclusive use of
// conn's I/O and deadlines, clears both deadlines on return and leaves Close
// to the caller. After any error, close conn instead of reusing it: a partial
// frame or an outstanding reply may remain on the stream.
func QueryTCP(ctx context.Context, conn net.Conn) (netip.AddrPort, error) {
	var mapped netip.AddrPort
	err := withTCPDeadline(ctx, conn, func() error {
		id := NewTransactionID()
		var buf [maxMessage]byte
		if err := writeFrame(conn, AppendBindingRequest(buf[:0], id)); err != nil {
			return err
		}
		frame, err := readFrame(conn, buf[:])
		if err != nil {
			return err
		}
		got, addr, ok := ParseBindingResponse(frame)
		if !ok {
			return errors.New("stun: invalid Binding response")
		}
		if got != id {
			return errors.New("stun: mismatched transaction ID")
		}
		mapped = addr
		return nil
	})
	if err != nil {
		return netip.AddrPort{}, err
	}
	return mapped, nil
}

// ServeTCPConn answers successive Binding Requests on one established TCP
// connection using conn.RemoteAddr as the mapped address. It returns nil on
// EOF between requests and an error for truncated, invalid or oversized
// frames (over 1500 bytes), I/O failures or cancellation.
//
// The caller provides exclusive access to conn's I/O and deadlines and
// closes conn on return. ServeTCPConn clears both deadlines before returning.
// Use ctx to limit the connection lifetime. The caller controls admission
// and rate limits.
func ServeTCPConn(ctx context.Context, conn net.Conn) error {
	return serveTCP(ctx, conn, func(netip.Addr) error { return nil }, func() error { return nil })
}

// serveTCP is ServeTCPConn with a check of every request and a step before
// each wait for one.
func serveTCP(ctx context.Context, conn net.Conn, admit func(netip.Addr) error, wait func() error) error {
	return withTCPDeadline(ctx, conn, func() error {
		peer, ok := addrPort(conn.RemoteAddr())
		if !ok || peer.Port() == 0 || peer.Addr().Unmap().IsUnspecified() {
			return errors.New("stun: invalid TCP peer address")
		}
		var buf [maxMessage]byte
		for {
			if err := context.Cause(ctx); err != nil {
				return err
			}
			if err := wait(); err != nil {
				return err
			}
			frame, err := readFrame(conn, buf[:])
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			id, ok := ParseBindingRequest(frame)
			if !ok {
				return errors.New("stun: invalid Binding request")
			}
			if err := admit(peer.Addr()); err != nil {
				return err
			}
			if err := writeFrame(conn, AppendBindingResponse(buf[:0], id, peer)); err != nil {
				return err
			}
		}
	})
}

func withTCPDeadline(ctx context.Context, conn net.Conn, run func() error) (err error) {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	d, _ := ctx.Deadline()
	if err := conn.SetDeadline(d); err != nil {
		return err
	}
	restore := life.InterruptDeadline(ctx, conn.SetDeadline)
	defer func() {
		if cleanup := restore(); cleanup != nil {
			err = errors.Join(err, cleanup)
		}
	}()
	err = run()
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return deadlineError(ctx, err)
	}
	return err
}

func readFrame(r io.Reader, buf []byte) ([]byte, error) {
	if n, err := io.ReadFull(r, buf[:HeaderSize]); err != nil {
		if n != 0 && errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	end := HeaderSize + int(binary.BigEndian.Uint16(buf[2:]))
	// IsMessage only inspects the header and the length of the slice.
	if end > len(buf) || !IsMessage(buf[:end]) {
		return nil, errors.New("stun: invalid frame header")
	}
	_, err := io.ReadFull(r, buf[HeaderSize:end])
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return buf[:end], err
}

func writeFrame(w io.Writer, frame []byte) error {
	for len(frame) > 0 {
		n, err := w.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(frame) {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
