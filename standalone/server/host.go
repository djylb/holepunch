package server

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/djylb/holepunch/standalone/broker"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
)

// hostLink is a host's registration link, the broker.Signal of its Host.
type hostLink struct {
	s    *Server
	conn net.Conn // the TLS stream
	raw  net.Conn // closing it fails a blocked write at once, unlike a TLS close

	// ready opens after the registration response. An early notice waits
	// in its already admitted request, subject to that request's deadline.
	ready chan struct{}
	turn  chan struct{} // exclusive writer for complete frames
}

func newHostLink(s *Server, conn, raw net.Conn) *hostLink {
	return &hostLink{s: s, conn: conn, raw: raw, ready: make(chan struct{}), turn: make(chan struct{}, 1)}
}

// errLinkLost is all the dialer learns about a failed registration link.
var errLinkLost = errors.New("server: registration link lost")

// Notify waits for Registered and delivers the notice while its request
// remains live. Waiting senders hold their broker admission.
func (l *hostLink) Notify(ctx context.Context, in proto.Incoming) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-l.ready:
	}
	if err := l.write(ctx, &in); err != nil {
		l.s.log.Debug("incoming write failed", "request", in.SessionID, "err", err)
		return errLinkLost
	}
	return nil
}

func (l *hostLink) welcome(m *proto.Registered) error {
	err := l.write(l.s.group.Context(), m)
	if err == nil {
		close(l.ready)
	}
	return err
}

// Revoke interrupts the reader and any writer on this registration.
func (l *hostLink) Revoke() { _ = l.raw.Close() }

// write serializes complete frames. A partial write makes the stream
// unusable; close it before granting the next writer its turn.
func (l *hostLink) write(ctx context.Context, m proto.Message) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case l.turn <- struct{}{}:
	}
	defer func() { <-l.turn }()
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	complete := false
	defer func() {
		if !complete {
			_ = l.raw.Close()
		}
	}()
	err := proto.Write(l.conn, m, l.s.cfg.WriteTimeout)
	complete = err == nil
	return err
}

// serveHost registers the host and serves its link until it ends: the link
// is read with a deadline of three heartbeat intervals, every Heartbeat is
// answered and every Transport report passed to Config.OnTransport.
func (s *Server) serveHost(st *stream, m *proto.Register) {
	if err := s.authorize(st, AuthRequest{Scope: ScopeRegister, HostID: m.HostID, Token: m.AuthToken, Metadata: m.Metadata}); err != nil {
		s.refuse(st, proto.CodeUnauthorized, "")
		return
	}
	link := newHostLink(s, st.conn, st.raw)
	h, err := s.cfg.Broker.Register(broker.Registration{HostID: m.HostID, Credential: m.Credential, Metadata: m.Metadata}, link)
	if err != nil {
		s.refuseErr(st, err)
		return
	}
	defer h.Close()
	if err := link.welcome(&proto.Registered{Credential: h.Credential(), HeartbeatMs: uint32(s.cfg.Heartbeat / time.Millisecond)}); err != nil {
		return
	}
	s.registered.Add(1)
	s.hostLinks(1)
	defer s.hostLinks(-1)
	s.log.Debug("host registered", "host", h.ID(), "remote", st.remote)
	for {
		if err := st.conn.SetReadDeadline(time.Now().Add(3 * s.cfg.Heartbeat)); err != nil {
			return
		}
		m, err := proto.Decode(st.conn)
		if err != nil {
			s.log.Debug("host link ended", "host", h.ID(), "err", err)
			return
		}
		switch m := m.(type) {
		case *proto.Heartbeat:
			if link.write(s.group.Context(), &proto.Heartbeat{}) != nil {
				return
			}
		case *proto.Transport:
			s.onTransport(TransportReport{HostID: h.ID(), SessionID: m.SessionID, State: m.State, Detail: m.Detail})
		default:
			s.log.Debug("host link protocol error", "host", h.ID(), "type", m.Type())
			return
		}
	}
}

func (s *Server) onTransport(r TransportReport) {
	if s.cfg.OnTransport == nil {
		return
	}
	if perr := life.Safe("server.OnTransport", func() { s.cfg.OnTransport(r) }); perr != nil {
		s.panics.Add(1)
		s.log.Warn("OnTransport panicked", "err", perr)
	}
}

func (s *Server) hostLinks(delta int) {
	s.mu.Lock()
	s.hosts += delta
	s.mu.Unlock()
}
