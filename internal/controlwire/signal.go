package controlwire

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"

	"github.com/djylb/holepunch/internal/life"
)

// Signal transports individual control frames and takes ownership of received
// buffers. It supports one sender, one receiver and concurrent shutdown.
type Signal interface {
	Send(context.Context, []byte) error
	Recv(context.Context) ([]byte, error)
	Close() error
}

// ParseMessage checks that the complete message is exactly one bounded frame.
func ParseMessage(msg []byte, capFor func(Type) int) (Frame, error) {
	if len(msg) > HeaderSize+MaxPayload {
		return Frame{}, ErrFrameTooLarge
	}
	if len(msg) < HeaderSize {
		return Frame{}, ErrFrameLength
	}
	t, n, err := ParseHeader([HeaderSize]byte(msg), capFor)
	if err != nil {
		return Frame{}, err
	}
	if n != len(msg)-HeaderSize {
		return Frame{}, ErrFrameLength
	}
	return Frame{Type: t, Payload: msg[HeaderSize:]}, nil
}

type stream struct {
	c               net.Conn
	invalidArgument func(error) error
	writeFailed     atomic.Pointer[error]
	done            chan struct{}
	err             error
	stopped         atomic.Pointer[error]
	closed          atomic.Bool
	rejected        bool
}

// Stream frames an owned stream. Close must interrupt the underlying Read and
// Write. Cancellation of in-flight I/O closes the stream, because its position
// after a partial read or write cannot be recovered.
func Stream(c net.Conn, invalidArgument func(error) error) Signal {
	if life.IsNil(c) {
		return nil
	}
	tc, tlsStream := c.(*tls.Conn)
	return &stream{c: c, done: make(chan struct{}), invalidArgument: invalidArgument,
		rejected: tlsStream && !tc.ConnectionState().HandshakeComplete}
}

func (s *stream) invalid(cause error) error {
	if s.invalidArgument != nil {
		return s.invalidArgument(cause)
	}
	return cause
}

func (s *stream) Close() error {
	s.closed.Store(true)
	_ = s.stop(net.ErrClosed)
	return s.err
}

// stop publishes the first I/O fault before interrupting the other direction.
// A secondary "closed pipe" error cannot mask a malformed frame or timeout.
func (s *stream) stop(cause error) error {
	if s.stopped.CompareAndSwap(nil, &cause) {
		defer close(s.done)
		if pe := life.Safe("stream:close", func() { s.err = s.c.Close() }); pe != nil {
			s.err = pe
		}
	} else {
		<-s.done
	}
	return *s.stopped.Load()
}

func (s *stream) operation(ctx context.Context, label string, op func() error) error {
	if s.closed.Load() {
		return net.ErrClosed
	}
	if cause := s.stopped.Load(); cause != nil {
		return *cause
	}
	if s.rejected {
		return s.stop(s.invalid(ErrHandshake))
	}
	if life.IsNil(ctx) {
		return s.invalid(ErrNilContext)
	}
	if ctx.Err() != nil {
		return life.Cause(ctx)
	}
	stop := context.AfterFunc(ctx, func() { _ = s.stop(life.Cause(ctx)) })
	var err error
	if pe := life.Safe(label, func() { err = op() }); pe != nil {
		err = pe
	}
	if !stop() {
		return s.stop(life.Cause(ctx))
	}
	if err != nil {
		return s.stop(err)
	}
	return nil
}

func (s *stream) Send(ctx context.Context, msg []byte) error {
	var unwritten error
	err := s.operation(ctx, "ctl-write:write", func() error {
		if err := s.writeFailed.Load(); err != nil {
			unwritten = *err
			return nil
		}
		if _, err := ParseMessage(msg, nil); err != nil {
			return err
		}
		n, err := s.c.Write(msg)
		if n < 0 || n > len(msg) {
			return fmt.Errorf("controlwire: Write returned invalid count %d", n)
		}
		if err == nil && n != len(msg) {
			err = io.ErrShortWrite
		}
		if n == 0 && err != nil {
			// The reader can still drain an in-flight abort.
			unwritten, err = err, nil
			s.writeFailed.Store(&unwritten)
		}
		return err
	})
	if err != nil {
		return err
	}
	// If shutdown interrupted a zero-byte write, preserve the cause that
	// triggered it instead of reporting the resulting write error.
	if unwritten != nil {
		if cause := s.stopped.Load(); cause != nil {
			return *cause
		}
	}
	return unwritten
}

func (s *stream) Recv(ctx context.Context) ([]byte, error) {
	msg, _, err := s.read(ctx, nil)
	return msg, err
}

func (s *stream) readFrame(ctx context.Context, capFor func(Type) int) (Frame, error) {
	msg, t, err := s.read(ctx, capFor)
	if err != nil {
		return Frame{}, err
	}
	return Frame{Type: t, Payload: msg[HeaderSize:]}, nil
}

func (s *stream) read(ctx context.Context, capFor func(Type) int) (msg []byte, t Type, err error) {
	err = s.operation(ctx, "ctl-read:read", func() error {
		var hdr [HeaderSize]byte
		if err := s.fill(hdr[:], true); err != nil {
			return err
		}
		var n int
		var err error
		t, n, err = ParseHeader(hdr, capFor)
		if err != nil {
			return err
		}
		msg = make([]byte, HeaderSize+n)
		copy(msg, hdr[:])
		return s.fill(msg[HeaderSize:], false)
	})
	if err != nil {
		return nil, 0, err
	}
	return msg, t, nil
}

func (s *stream) fill(buf []byte, first bool) error {
	for off, empty := 0, 0; off < len(buf); {
		n, err := s.c.Read(buf[off:])
		if n < 0 || n > len(buf)-off {
			return fmt.Errorf("controlwire: Read returned invalid count %d", n)
		}
		off += n
		switch {
		case off == len(buf):
			return nil
		case err != nil:
			if errors.Is(err, io.EOF) && (off > 0 || !first) {
				return io.ErrUnexpectedEOF
			}
			return err
		case n == 0:
			empty++
			if empty >= 100 {
				return io.ErrNoProgress
			}
		default:
			empty = 0
		}
	}
	return nil
}
