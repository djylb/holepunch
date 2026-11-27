// Package holepunchtest provides in-memory signaling and explicit authorization
// for tests of holepunch consumers.
package holepunchtest

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// SignalPair creates two ends of a private, full-duplex in-memory link. Each
// direction buffers one whole frame, applying backpressure until it is read.
func SignalPair() (holepunch.Signal, holepunch.Signal) {
	l := &link{changed: make(chan struct{})}
	return &port{link: l}, &port{link: l, side: 1}
}

// AllowAll explicitly authorizes all pairs in a test and accepts the suggested
// attempt mode.
func AllowAll() holepunch.Policy {
	return holepunch.PolicyFuncs{Pair: func(context.Context, holepunch.PeerID, holepunch.PeerID) error { return nil }}
}

type link struct {
	in      [2][]byte
	changed chan struct{}
	mu      sync.Mutex
	closed  [2]bool
}

func (l *link) notify() {
	close(l.changed)
	l.changed = make(chan struct{})
}

func invalidContext() error {
	return &holepunch.Error{Reason: protocol.ReasonInvalidArgument, Phase: protocol.PhaseCreated, Detail: "nil_context", Err: controlwire.ErrNilContext}
}

type port struct {
	*link
	side int
}

func (p *port) Send(ctx context.Context, msg []byte) error {
	if life.IsNil(ctx) {
		return invalidContext()
	}
	p.mu.Lock()
	closed := p.closed[p.side] || p.closed[1-p.side]
	p.mu.Unlock()
	if closed {
		return net.ErrClosed
	}
	if ctx.Err() != nil {
		return life.Cause(ctx)
	}
	if _, err := controlwire.ParseMessage(msg, nil); err != nil {
		_ = p.Close()
		return err
	}
	other := 1 - p.side
	for {
		if ctx.Err() != nil {
			return life.Cause(ctx)
		}
		p.mu.Lock()
		if p.closed[p.side] || p.closed[other] {
			p.mu.Unlock()
			return net.ErrClosed
		}
		if p.in[other] == nil {
			p.in[other] = bytes.Clone(msg)
			p.notify()
			p.mu.Unlock()
			return nil
		}
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return life.Cause(ctx)
		case <-changed:
		}
	}
}

func (p *port) Recv(ctx context.Context) ([]byte, error) {
	if life.IsNil(ctx) {
		return nil, invalidContext()
	}
	for {
		if ctx.Err() != nil {
			return nil, life.Cause(ctx)
		}
		p.mu.Lock()
		if p.closed[p.side] {
			p.mu.Unlock()
			return nil, net.ErrClosed
		}
		if msg := p.in[p.side]; msg != nil {
			p.in[p.side] = nil
			p.notify()
			p.mu.Unlock()
			return msg, nil
		}
		if p.closed[1-p.side] {
			p.mu.Unlock()
			return nil, io.EOF
		}
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, life.Cause(ctx)
		case <-changed:
		}
	}
}

func (p *port) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed[p.side] {
		p.closed[p.side] = true
		p.in[p.side] = nil
		p.notify()
	}
	return nil
}
