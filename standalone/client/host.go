package client

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/standalone/internal/errs"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/lifecycle/backoff"
)

// Backoff of Serve's re-registration: from retryFirst doubling to retryMax,
// back to retryFirst after a link that lived retryReset.
const (
	retryFirst = time.Second
	retryMax   = 30 * time.Second
	retryReset = time.Minute
)

func registrationRetries() *backoff.Backoff {
	return backoff.New(backoff.Config{Initial: retryFirst, Max: retryMax, Factor: 2}, nil)
}

// Registration registers this client as a host.
type Registration struct {
	HostID   string
	Metadata map[string]string // shown to the dialers
}

// Handler receives one dedicated signal after the server authorizes the
// request. The client closes the signal on return or shutdown. ctx spans
// the registration lifetime and is suitable for a forwarding connection.
type Handler func(ctx context.Context, ch *Channel)

// link is a registration link.
type link struct {
	conn    net.Conn
	timeout time.Duration // write bound: one heartbeat interval
	done    chan struct{}

	mu sync.Mutex // serialises writes: heartbeats and transport reports
}

func (l *link) write(m proto.Message) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return proto.Write(l.conn, m, l.timeout)
}

// Serve registers reg.HostID and serves every session dialers open with it,
// each on its own goroutine through h, until ctx ends or the Client is
// closed; it then returns nil. A lost link is re-registered with a backoff,
// presenting the last credential. A refusal that retrying cannot cure
// (unauthorized, invalid request, an ID held by someone else) is returned as
// the server's *proto.Fail. Only one Serve may run at a time (ErrServing).
func (c *Client) Serve(ctx context.Context, reg Registration, h Handler) (retErr error) {
	if ctx == nil {
		return fmt.Errorf("%w: nil context", proto.ErrInvalid)
	}
	if h == nil || !proto.ValidName(reg.HostID) {
		return fmt.Errorf("client: Serve needs a handler and a valid host ID: %w", proto.ErrInvalid)
	}
	g, err := c.beginServe(ctx)
	if err != nil {
		return err
	}
	defer func() {
		joinErr := closeRegistration(g)
		c.mu.Lock()
		c.active = nil
		closing := c.ctx.Err() != nil
		c.mu.Unlock()
		// Close reports its own join error to the caller closing the client.
		if !closing && joinErr != nil {
			retErr = errors.Join(retErr, joinErr)
		}
	}()
	sctx := g.Context()
	var credential string
	retry := registrationRetries()
	for {
		start := time.Now()
		l, regd, err := c.register(sctx, reg, credential)
		if err == nil {
			credential = regd.Credential
			err = c.runLink(g, l, regd, reg, h)
			if time.Since(start) >= retryReset {
				retry.Reset()
			}
		}
		if sctx.Err() != nil {
			return nil
		}
		if permanent(err) {
			return err
		}
		delay := retry.Next()
		c.logEvent(slog.LevelInfo, "registration link lost", "host", reg.HostID, "err", err, "retry_in", delay)
		if !pause(sctx, delay) {
			return nil
		}
	}
}

func (c *Client) beginServe(ctx context.Context) (*life.Group, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.ctx.Err() != nil:
		return nil, ErrClosed
	case c.active != nil:
		return nil, ErrServing
	}
	c.active = life.New(ctx)
	return c.active, nil
}

func closeRegistration(g *life.Group) error {
	err := g.Close(closeJoin)
	if n := g.Leaked(); n > 0 {
		return errors.Join(err, fmt.Errorf("%w: %d left", ErrCloseTimeout, n))
	}
	return err
}

// register opens a registration link.
func (c *Client) register(ctx context.Context, reg Registration, credential string) (*link, *proto.Registered, error) {
	hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	defer cancel()
	m := &proto.Register{HostID: reg.HostID, AuthToken: c.cfg.AuthToken, Credential: credential, Metadata: reg.Metadata}
	conn, err := c.dial(hctx, m)
	if err != nil {
		return nil, nil, err
	}
	if err := writeRequest(hctx, conn, m); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	regd, err := proto.Expect[*proto.Registered](hctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	hb := time.Duration(regd.HeartbeatMs) * time.Millisecond
	return &link{conn: conn, timeout: hb, done: make(chan struct{})}, regd, nil
}

// runLink serves a registration link until it fails or ctx ends. The link
// is read with a deadline of three heartbeat intervals; a heartbeat
// goroutine writes one every interval, and a watcher closes the link when
// ctx or the Client ends.
func (c *Client) runLink(g *life.Group, l *link, regd *proto.Registered, reg Registration, h Handler) error {
	defer close(l.done)
	defer func() { _ = l.conn.Close() }()
	if !c.setLink(l) {
		return ErrClosed
	}
	defer c.clearLink(l)
	hb := time.Duration(regd.HeartbeatMs) * time.Millisecond
	watch := func(gctx context.Context) {
		select {
		case <-gctx.Done():
		case <-l.done:
		}
		_ = l.conn.Close()
	}
	beat := func(gctx context.Context) {
		t := time.NewTicker(hb)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if l.write(&proto.Heartbeat{}) != nil {
					_ = l.conn.Close()
					return
				}
			case <-l.done:
				return
			case <-gctx.Done():
				return
			}
		}
	}
	if !g.Go("client.link-watch", watch) || !g.Go("client.heartbeat", beat) {
		return ErrClosed
	}
	c.logEvent(slog.LevelDebug, "host registered", "host", reg.HostID)
	for {
		if err := l.conn.SetReadDeadline(time.Now().Add(3 * hb)); err != nil {
			return err
		}
		m, err := proto.Decode(l.conn)
		if err != nil {
			return err
		}
		switch m := m.(type) {
		case *proto.Heartbeat:
		case *proto.Incoming:
			c.incoming(g, *m, reg, h)
		default:
			return fmt.Errorf("%w: %v on the registration link", proto.ErrUnexpected, m.Type())
		}
	}
}

func (c *Client) setLink(l *link) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return false
	}
	c.link = l
	return true
}

func (c *Client) clearLink(l *link) {
	c.mu.Lock()
	if c.link == l {
		c.link = nil
	}
	c.mu.Unlock()
}

// report uses the current link of the registration that accepted the request.
func (c *Client) report(g *life.Group, t proto.Transport) error {
	c.mu.Lock()
	l := c.link
	active := c.active == g
	c.mu.Unlock()
	if !active || l == nil || g.Context().Err() != nil {
		return ErrNoLink
	}
	return l.write(&t)
}

// incoming joins and serves one session on a goroutine of its own.
func (c *Client) incoming(g *life.Group, in proto.Incoming, reg Registration, h Handler) {
	g.Go("client.session", func(context.Context) {
		if perr := life.Safe("client.session", func() { c.serveIncoming(g, in, reg, h) }); perr != nil {
			c.logEvent(slog.LevelWarn, "incoming session panicked", "session", in.SessionID, "err", perr)
		}
	})
}

// A transport such as net.Pipe can return a bare io.ErrClosedPipe. Keep
// the operation so TLS Close can distinguish a failed alert from a failed
// underlying Close.
type incomingWire struct{ net.Conn }

func (c incomingWire) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		if _, ok := errors.AsType[*net.OpError](err); !ok {
			err = &net.OpError{Op: "write", Err: err}
		}
	}
	return n, err
}

// The coordinator can close its end as soon as punching finishes, while
// the handler keeps serving the direct connection. Only registration
// shutdown tolerates a failed closeNotify to that peer. The handler still
// sees the original signal close result.
type incomingCloser struct {
	sig     holepunch.Signal
	started atomic.Bool
}

func (c *incomingCloser) Close() error {
	started := c.started.Load()
	err := c.sig.Close()
	if !started || err == nil {
		return err
	}
	if op, ok := errors.AsType[*net.OpError](err); ok && op.Op == "write" && errs.IsPeerClosed(err) {
		return nil
	}
	return err
}

func (c *Client) serveIncoming(g *life.Group, in proto.Incoming, reg Registration, h Handler) {
	ctx := g.Context()
	conn, info, err := c.request(ctx, &proto.Join{SessionID: in.SessionID, Ticket: in.Ticket})
	if err != nil {
		c.logEvent(slog.LevelInfo, "join failed", "session", in.SessionID, "err", err)
		return
	}
	if info.SessionID != in.SessionID || info.HostID != reg.HostID {
		_ = conn.Close()
		c.logEvent(slog.LevelWarn, "unexpected request in join response")
		return
	}
	sig := holepunch.StreamSignal(conn)
	closer := &incomingCloser{sig: sig}
	if !g.Own("incoming signal", closer) {
		return
	}
	defer func() {
		g.Disown(closer)
		_ = sig.Close()
	}()
	ch := &Channel{Signal: sig, info: *info, report: func(t proto.Transport) error {
		return c.report(g, t)
	}}
	perr := life.Safe("client.Handler", func() {
		closer.started.Store(true)
		h(ctx, ch)
	})
	if perr != nil {
		c.logEvent(slog.LevelWarn, "handler panicked", "session", info.SessionID, "err", perr)
	}
}

// permanent reports whether err is a refusal of the server that retrying
// cannot cure. err may come from Config.Dial or from its connection, whose
// methods are the caller's code: it is inspected inside a recover boundary,
// and an error that panics there counts as transient.
func permanent(err error) bool {
	var fatal bool
	_ = life.Safe("client.retryable", func() {
		var f *proto.Fail
		fatal = errors.As(err, &f) && !f.Code.Retryable()
	})
	return fatal
}

// pause waits d unless ctx ends first; it reports whether the wait
// completed.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}
