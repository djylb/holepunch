package holepunch

import (
	"context"
	"errors"
	"net"

	"github.com/djylb/holepunch/internal/controlwire"
)

// Signal is a private, authenticated, confidential and ordered channel dedicated
// to one attempt. Each message is exactly one control frame. Send borrows msg
// until it returns. Recv transfers its buffer to the caller. One send and one
// receive may run concurrently. Close is idempotent and wakes both directions.
// Context cancellation must also wake blocked I/O.
type Signal interface {
	Send(ctx context.Context, msg []byte) error
	Recv(ctx context.Context) ([]byte, error)
	Close() error
}

// MaxSignalMessage is the maximum number of bytes in one signal message,
// including the frame header. Individual frame types have tighter bounds.
const MaxSignalMessage = controlwire.HeaderSize + controlwire.MaxPayload

// StreamSignal takes ownership of the stream at its current position. The
// caller supplies an authenticated, confidential stream with integrity. A
// directly supplied TLS connection must have completed its handshake.
func StreamSignal(c net.Conn) Signal {
	return controlwire.Stream(c, func(cause error) error {
		if errors.Is(cause, controlwire.ErrHandshake) {
			return argError("tls_handshake", cause)
		}
		return argError("nil_context", cause)
	})
}
