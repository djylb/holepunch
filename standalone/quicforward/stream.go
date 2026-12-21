package quicforward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/quicpath"
)

const (
	// maxStreamFrame bounds a stream's request and answer.
	maxStreamFrame = 1024
	// streamSetupTimeout bounds a stream's request, the target dial and the
	// answer, when the caller's context does not bound them sooner.
	streamSetupTimeout = 15 * time.Second
	// streamCanceled is the stream error code of an aborted relay.
	streamCanceled quic.StreamErrorCode = 1
)

// streamRequest opens a forward stream (dialer → host).
type streamRequest struct {
	Target string `json:"target,omitempty"` // "" means the host's default target
}

// streamAnswer reports the target dial. The dialer echoes a challenge, when
// present, before writing application data.
type streamAnswer struct {
	Connected bool   `json:"connected,omitempty"`
	Challenge string `json:"challenge,omitempty"` // echoed by the dialer before application bytes
	Error     string `json:"error,omitempty"`
}

// ErrRefused is the error of a stream the host refused; the host's reason
// follows it.
var ErrRefused = errors.New("quicforward: host refused the stream")

// writeFrame writes v as a 2-byte big-endian length and its JSON
// (proto.WriteJSON).
func writeFrame(w io.Writer, v any) error { return proto.WriteJSON(w, v, maxStreamFrame) }

// readFrame reads one frame into v (proto.ReadJSON).
func readFrame(r io.Reader, v any) error { return proto.ReadJSON(r, v, maxStreamFrame) }

// OpenStream opens a forward stream to target ("" for the host's default
// target) and returns it once the host has connected the target. A refusal
// wraps ErrRefused. ctx bounds the whole setup, within streamSetupTimeout.
func OpenStream(ctx context.Context, d *quicpath.Direct, target string) (net.Conn, error) {
	if ctx == nil || d.QUIC() == nil {
		return nil, errors.New("quicforward: a context and a direct connection are required")
	}
	sc, _, err := openStream(ctx, d, target)
	return sc, err
}

// openStream is OpenStream. unanswered reports a failure after the stream
// was opened and before the host answered, which a connection that still
// works does not produce; waiting for a stream that the peer's stream limit
// does not grant yet is no such failure.
func openStream(ctx context.Context, d *quicpath.Direct, target string) (_ net.Conn, unanswered bool, _ error) {
	ctx, cancel := context.WithTimeout(ctx, streamSetupTimeout)
	defer cancel()
	st, err := d.QUIC().OpenStreamSync(ctx)
	if err != nil {
		return nil, false, err
	}
	sc := newStreamConn(st, d.QUIC())
	ans, err := request(ctx, st, target)
	if err != nil {
		_ = sc.Close()
		return nil, true, err
	}
	if ans.Error != "" {
		_ = sc.Close()
		return nil, false, fmt.Errorf("%w: %s", ErrRefused, ans.Error)
	}
	d.Confirm()
	return sc, false, nil
}

// request writes a stream's request and reads the host's answer within ctx,
// whose end interrupts the wait; the stream is left without deadlines.
func request(ctx context.Context, st *quic.Stream, target string) (ans streamAnswer, err error) {
	// The context owns the setup deadline. Its interrupt runs after Done closes,
	// so a QUIC timeout cannot win a race with publication of the context error.
	restore := life.Interrupt(ctx, st.SetDeadline)
	defer func() {
		rerr := restore()
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if err == nil {
			err = rerr
		}
	}()
	if err := writeFrame(st, streamRequest{Target: target}); err != nil {
		return ans, err
	}
	if err = readFrame(st, &ans); err != nil || ans.Error != "" {
		return ans, err
	}
	if !ans.Connected {
		return ans, errors.New("quicforward: missing target confirmation")
	}
	if ans.Challenge == "" {
		return ans, nil
	}
	return ans, writeFrame(st, ans.Challenge)
}

// streamConn presents a QUIC stream as a net.Conn with half-closes.
type streamConn struct {
	*quic.Stream
	qc *quic.Conn

	finSent, eofRead atomic.Bool
	closeOnce        sync.Once
}

func newStreamConn(st *quic.Stream, qc *quic.Conn) *streamConn {
	return &streamConn{Stream: st, qc: qc}
}

// Read reads the stream and notes its clean end.
func (s *streamConn) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if errors.Is(err, io.EOF) {
		s.eofRead.Store(true)
	}
	return n, err
}

// CloseWrite ends the sending direction cleanly (FIN).
func (s *streamConn) CloseWrite() error {
	s.finSent.Store(true)
	return s.Stream.Close()
}

// Close releases a stream that ended cleanly both ways and resets every
// other: a reset after the FIN would discard data the peer has not read.
func (s *streamConn) Close() error {
	s.closeOnce.Do(func() {
		if s.finSent.Load() && s.eofRead.Load() {
			return
		}
		resetStream(s.Stream)
	})
	return nil
}

// resetStream aborts both directions of st.
func resetStream(st *quic.Stream) {
	st.CancelRead(streamCanceled)
	st.CancelWrite(streamCanceled)
}

// LocalAddr returns the QUIC connection's local address.
func (s *streamConn) LocalAddr() net.Addr { return s.qc.LocalAddr() }

// RemoteAddr returns the QUIC connection's remote address.
func (s *streamConn) RemoteAddr() net.Addr { return s.qc.RemoteAddr() }

// relayEnd gives shutdown and both copy directions a single close owner.
// Keep the original connection for io.Copy and optional half-close methods.
type relayEnd struct {
	conn   net.Conn
	closed atomic.Bool
}

func (e *relayEnd) Close() error {
	if !e.closed.CompareAndSwap(false, true) {
		return nil
	}
	var err error
	if pe := life.Safe("quicforward.close", func() { err = e.conn.Close() }); pe != nil {
		return pe
	}
	return err
}

func (e *relayEnd) release(g *life.Group) {
	_ = e.Close()
	g.Disown(e)
}

// relay half-closes each destination on EOF and aborts both directions
// on error, including a panic from an application connection.
func relay(g *life.Group, local *relayEnd, stream net.Conn) {
	remote := &relayEnd{conn: stream}
	abort := func() {
		_ = local.Close()
		_ = remote.Close()
	}
	defer abort()
	done := make(chan struct{})
	if !g.Go("quicforward.relay", func(context.Context) {
		defer close(done)
		pipe(local.conn, stream, abort)
	}) {
		return
	}
	pipe(stream, local.conn, abort)
	<-done
}

func pipe(dst, src net.Conn, abort func()) {
	clean := false
	pe := life.Safe("quicforward.copy", func() {
		if _, err := io.Copy(dst, src); err != nil {
			return
		}
		cw, ok := dst.(interface{ CloseWrite() error })
		clean = ok && cw.CloseWrite() == nil
	})
	if pe != nil || !clean {
		abort()
	}
}
