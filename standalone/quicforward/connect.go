package quicforward

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net"
	"sync"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/hostaddr"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/quicpath"
)

// ConnectConfig configures the dialer side.
type ConnectConfig struct {
	// Open names the registered destination.
	Open client.OpenRequest
	// Endpoint configures the transport. Connect selects the forwarding ALPN.
	Endpoint quicpath.EndpointConfig
	// InteractiveOnly declines background attempts.
	InteractiveOnly bool
	// Listener accepts the local connections to forward. Connect owns it.
	Listener net.Listener
	// Target names the remote TCP target. Empty selects the host's default.
	Target string
}

// Connect maintains a direct connection to the requested host and forwards
// connections accepted by Listener. A failure on the initial attempt returns
// immediately. Later transient failures are handled by the path supervisor.
func Connect(ctx context.Context, c *client.Client, cfg ConnectConfig) error {
	if life.IsNil(cfg.Listener) {
		return errors.New("quicforward: ConnectConfig.Listener is required")
	}
	if ctx == nil || c == nil {
		_ = life.Safe("quicforward.listener.close", func() { _ = cfg.Listener.Close() })
		return errors.New("quicforward: a context and a client are required")
	}
	run, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	g := life.New(run)
	g.Own("quicforward.listener", cfg.Listener)
	defer func() { _ = g.Close(closeJoin) }()
	ep, err := newEndpoint(cfg.Endpoint)
	if err != nil {
		return err
	}
	g.Own("quicforward.endpoint", ep)
	cfg.Open.Metadata = maps.Clone(cfg.Open.Metadata)
	open := func(ctx context.Context, a holepunch.AttemptInfo) (holepunch.Signal, error) {
		req := cfg.Open
		req.Mode = a.Decided
		ch, err := c.Open(ctx, req)
		if err != nil {
			return nil, openError(err)
		}
		return ch.Signal, nil
	}
	path := ep.Maintain(g.Context(), open, quicpath.PathOptions{
		Peer: holepunch.PeerID(cfg.Open.HostID), ExpectRole: protocol.RoleInitiator,
		Mode: cfg.Open.Mode, InteractiveOnly: cfg.InteractiveOnly,
	})
	g.Go("quicforward.network", func(ctx context.Context) {
		_ = hostaddr.Watch(ctx, 0, func([]hostaddr.Addr) { path.NetworkChanged() })
	})

	log := cfg.Endpoint.Env.Logger
	streams := &streamsInUse{path: path, active: make(map[*quicpath.Direct]int)}
	var latest *quicpath.Direct
	for ev := range path.Events() {
		switch ev.Kind {
		case quicpath.Up:
			if latest == nil {
				g.Go("quicforward.accept", func(context.Context) {
					stop(streams.accept(g, cfg.Listener, cfg.Target, log))
				})
			} else {
				streams.retire(latest)
			}
			latest = ev.Direct
		case quicpath.Retrying, quicpath.Parked:
			if latest == nil {
				return ev.Err
			}
			logEvent(log, slog.LevelInfo, "waiting for a forward connection", "attempt", ev.Attempt, "err", ev.Err)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return path.Err()
}

// openError maps permanent broker refusals to the path's terminal causes.
func openError(err error) error {
	f, ok := errors.AsType[*proto.Fail](err)
	if !ok || f.Code.Retryable() {
		return err
	}
	if f.Code == proto.CodeUnauthorized {
		return errors.Join(holepunch.ErrDenied, err)
	}
	return &holepunch.Error{Reason: protocol.ReasonInvalidArgument, Err: err}
}

// streamsInUse holds ongoing TCP relays on a superseded connection until
// their last stream finishes. The path is the authority for new streams.
type streamsInUse struct {
	path   *quicpath.Path
	active map[*quicpath.Direct]int
	mu     sync.Mutex
}

func (s *streamsInUse) acquire(ctx context.Context) (*quicpath.Direct, error) {
	for {
		d, err := s.path.Wait(ctx)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.path.Current() == d {
			s.active[d]++
			s.mu.Unlock()
			return d, nil
		}
		s.mu.Unlock()
	}
}

func (s *streamsInUse) retire(d *quicpath.Direct) {
	s.mu.Lock()
	idle := s.active[d] == 0
	s.mu.Unlock()
	if idle {
		_ = d.Close()
	}
}

func (s *streamsInUse) release(d *quicpath.Direct) {
	s.mu.Lock()
	s.active[d]--
	last := s.active[d] == 0
	if last {
		delete(s.active, d)
	}
	s.mu.Unlock()
	if last && s.path.Current() != d {
		s.retire(d)
	}
}

func (s *streamsInUse) accept(g *life.Group, ln net.Listener, target string, log *slog.Logger) error {
	for {
		lc, err := ln.Accept()
		if err != nil {
			return err
		}
		if !g.Go("quicforward.forward", func(ctx context.Context) {
			local := &relayEnd{conn: lc}
			if !g.Own("quicforward.local", local) {
				return
			}
			defer local.release(g)
			d, err := s.acquire(ctx)
			if err != nil {
				return
			}
			defer s.release(d)
			sc, unanswered, err := openStream(ctx, d, target)
			if err != nil {
				logEvent(log, slog.LevelInfo, "stream failed", "target", target, "err", err)
				if unanswered && ctx.Err() == nil {
					d.Reject(err)
				}
				return
			}
			relay(g, local, sc)
		}) {
			_ = lc.Close()
			return context.Cause(g.Context())
		}
	}
}
