package controlwire

import (
	"context"
	"fmt"
	"net"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/wiretype"
)

// readLoop contains all external calls made by the reader, including the
// methods of a caller-provided error. Publish readErr before waking waiters.
func (c *Conn) readLoop(ctx context.Context) {
	defer close(c.readDone)
	if pe := life.Safe("ctl-read", func() { c.readErr = c.readFrames(ctx) }); pe != nil {
		c.readErr = pe
	}
	if c.closing.Load() {
		c.readErr = net.ErrClosed
	}
	c.fail(c.readErr)
}

func (c *Conn) readFrames(ctx context.Context) error {
	for {
		if ctx.Err() != nil {
			return life.Cause(ctx)
		}
		if err := faultinject.Point("ctl.read"); err != nil {
			return err
		}
		f, err := c.receive(ctx)
		if err != nil {
			return err
		}
		if n := c.framesIn.Add(1); c.maxFrames > 0 && n > uint64(c.maxFrames) {
			return fmt.Errorf("%w: more than %d frames", ErrFlood, c.maxFrames)
		}
		if !c.side.Receives(f.Type) {
			if discarded := c.discarded.Add(1); discarded > MaxDiscarded {
				return fmt.Errorf("%w: %d frames, last %v", ErrTooManyUnknown, discarded, f.Type)
			}
			continue
		}
		if perr := life.Safe("ctl-read:now", func() { f.At = c.clock.Now() }); perr != nil {
			return perr
		}
		if c.intercept != nil {
			var consumed bool
			if perr := life.Safe("ctl-read:intercept", func() { consumed = c.intercept(c, f) }); perr != nil {
				return perr
			}
			if consumed {
				continue
			}
		}
		select {
		case c.inbox <- f:
		case <-ctx.Done():
			return life.Cause(ctx)
		}
	}
}

// The stream can apply the receiving side's cap before reading the payload.
// All message transports validate the exact frame boundary before decoding.
func (c *Conn) receive(ctx context.Context) (Frame, error) {
	if stream, ok := c.sig.(*stream); ok {
		return stream.readFrame(ctx, c.capFor)
	}
	b, err := c.sig.Recv(ctx)
	if err != nil {
		return Frame{}, err
	}
	return ParseMessage(b, c.capFor)
}

// capFor applies the type's cap to accepted frames and DiscardCap to frames
// that will be dropped.
func (c *Conn) capFor(t Type) int {
	if c.side.Receives(t) {
		return t.Cap()
	}
	return min(t.Cap(), wiretype.DiscardCap)
}
