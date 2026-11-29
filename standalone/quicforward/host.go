package quicforward

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/holepunch/standalone/quicpath"
)

const (
	// DefaultDialTimeout bounds a target dial when HostConfig.DialTimeout
	// is zero.
	DefaultDialTimeout = 10 * time.Second
	// closeJoin bounds the join of a forward connection's goroutines.
	closeJoin = 2 * time.Second
)

// HostConfig configures the host side.
type HostConfig struct {
	// Targets are the TCP targets ("host:port") the host forwards to; the
	// first is the default for a stream that names none. A stream asking
	// for any other target, or for one the session's AccessPolicy does not
	// allow, is refused. At least one is required.
	Targets []string
	// Dial connects a target; nil dials TCP with standalone.DialTCP. It is
	// called inside a recover boundary.
	Dial func(ctx context.Context, address string) (net.Conn, error) //holepunch:callback
	// DialTimeout bounds a target dial; 0 means DefaultDialTimeout. A
	// stream's request, the dial and the answer must all fit in 15 s, after
	// which the dialer takes the unanswered stream for a sign of a dead
	// connection and opens a new session: keep it well below that.
	DialTimeout time.Duration
	// Endpoint configures the transport. Serve selects the forwarding ALPN.
	Endpoint quicpath.EndpointConfig
	// InteractiveOnly declines background offers from the coordinator.
	InteractiveOnly bool
}

// normalize checks the configuration and puts its targets in canonical
// form.
func (cfg HostConfig) normalize() (HostConfig, error) {
	if len(cfg.Targets) == 0 {
		return cfg, errors.New("quicforward: HostConfig.Targets is empty")
	}
	targets := make([]string, 0, len(cfg.Targets))
	for _, t := range cfg.Targets {
		c, err := proto.CanonicalTarget(t)
		if err != nil {
			return cfg, fmt.Errorf("quicforward: target %q: %w", t, err)
		}
		targets = append(targets, c)
	}
	cfg.Targets = targets
	cfg.DialTimeout = cmp.Or(cfg.DialTimeout, DefaultDialTimeout)
	if cfg.Dial == nil {
		cfg.Dial = standalone.DialTCP
	}
	return cfg, nil
}

// resolve picks the stream's target.
func (cfg HostConfig) resolve(requested string, policy proto.AccessPolicy) (string, error) {
	target := cfg.Targets[0]
	if requested != "" {
		t, err := proto.CanonicalTarget(requested)
		if err != nil {
			return "", err
		}
		target = t
	}
	if !slices.Contains(cfg.Targets, target) || !policy.Allows(target) {
		return "", fmt.Errorf("target %s is not allowed", target)
	}
	return target, nil
}

// Serve registers reg.HostID and forwards streams on each incoming direct
// connection. The registration context bounds all of its incoming handlers.
func Serve(ctx context.Context, c *client.Client, reg client.Registration, cfg HostConfig) error {
	if ctx == nil || c == nil {
		return errors.New("quicforward: a context and a client are required")
	}
	cfg, err := cfg.normalize()
	if err != nil {
		return err
	}
	ep, err := newEndpoint(cfg.Endpoint)
	if err != nil {
		return err
	}
	defer func() { _ = ep.Close() }()
	return c.Serve(ctx, reg, func(ctx context.Context, ch *client.Channel) {
		if err := serveChannel(ctx, ch, ep, cfg); err != nil {
			logEvent(cfg.Endpoint.Env.Logger, slog.LevelInfo, "forward request ended", "request", ch.Info().SessionID, "err", err)
		}
	})
}

func serveChannel(ctx context.Context, ch *client.Channel, ep *quicpath.Endpoint, cfg HostConfig) error {
	info := ch.Info()
	mode := protocol.ModeInteractive
	if !cfg.InteractiveOnly {
		mode = protocol.ModeBackground
	}
	d, err := ep.Connect(ctx, ch.Signal, quicpath.PathOptions{
		Peer: info.DialerPeer, ExpectRole: protocol.RoleResponder, Mode: mode, InteractiveOnly: cfg.InteractiveOnly,
	})
	if err != nil {
		reportTransport(cfg.Endpoint.Env.Logger, ch, proto.TransportFailed, "quic_accept_failed")
		return err
	}
	g := life.New(ctx)
	defer func() {
		_ = d.Close()
		_ = g.Close(closeJoin)
	}()
	reportTransport(cfg.Endpoint.Env.Logger, ch, proto.TransportAuthenticated, "quic")
	for {
		st, err := d.QUIC().AcceptStream(g.Context())
		if err != nil {
			if g.Context().Err() != nil {
				return nil
			}
			<-d.Done()
			if errors.Is(d.Err(), quicpath.ErrPeerClosed) {
				return nil
			}
			return d.Err()
		}
		if !g.Go("quicforward.stream", func(gctx context.Context) {
			serveStream(gctx, g, d, ch, st, info.Policy, cfg)
		}) {
			resetStream(st)
			return nil
		}
	}
}

// reportTransport sends the transport's outcome to the server. A failure
// is logged only: the report is telemetry, and the QUIC connection stands.
func reportTransport(log *slog.Logger, ch *client.Channel, state proto.TransportState, detail string) {
	if err := ch.ReportTransport(state, detail); err != nil {
		logEvent(log, slog.LevelDebug, "transport report failed", "request", ch.Info().SessionID, "state", state, "err", err)
	}
}

// serveStream answers one stream: it reads the request, connects the
// target and relays.
func serveStream(ctx context.Context, g *life.Group, d *quicpath.Direct, ch *client.Channel, st *quic.Stream, policy proto.AccessPolicy, cfg HostConfig) {
	if err := st.SetDeadline(time.Now().Add(streamSetupTimeout)); err != nil {
		resetStream(st)
		return
	}
	var req streamRequest
	if err := readFrame(st, &req); err != nil {
		resetStream(st)
		return
	}
	target, err := cfg.resolve(req.Target, policy)
	if err != nil {
		logEvent(cfg.Endpoint.Env.Logger, slog.LevelInfo, "target refused", "target", req.Target, "err", err)
		refuse(st, refusedNotAllowed)
		return
	}
	tc, err := dialTarget(ctx, cfg, target)
	if err != nil {
		logEvent(cfg.Endpoint.Env.Logger, slog.LevelInfo, "target dial failed", "target", target, "err", err)
		refuse(st, refusedUnreachable)
		return
	}
	if !g.Own("quicforward.target", tc) {
		resetStream(st)
		return
	}
	defer g.Disown(tc)
	if err := answer(d, st); err != nil {
		resetStream(st)
		_ = tc.Close()
		return
	}
	if d.Confirm() {
		reportTransport(cfg.Endpoint.Env.Logger, ch, proto.TransportConfirmed, "quic")
	}
	sc := newStreamConn(st, d.QUIC())
	defer func() { _ = sc.Close() }() // relay closes both; Close is idempotent
	relay(g, sc, tc)
}

// answer completes stream setup. The first exchanges include a fresh
// challenge so the host can verify delivery of its successful target dial.
func answer(d *quicpath.Direct, st *quic.Stream) error {
	ans := streamAnswer{Connected: true}
	if _, ok := d.Confirmation(); !ok {
		ans.Challenge = rand.Text()
	}
	if err := writeFrame(st, ans); err != nil {
		return err
	}
	if ans.Challenge != "" {
		var receipt string
		if err := readFrame(st, &receipt); err != nil {
			return err
		}
		if receipt != ans.Challenge {
			return errors.New("quicforward: invalid stream receipt")
		}
	}
	return st.SetDeadline(time.Time{})
}

// Refusal reasons a host sends: fixed words, the details stay in its log.
const (
	refusedNotAllowed  = "target_not_allowed" // not a target of the host, or not one the session's policy allows
	refusedUnreachable = "target_unreachable" // the host could not connect the target
)

// refuse answers a stream with a refusal and ends it: the answer is sent
// with a clean FIN, and the request side is no longer read.
func refuse(st *quic.Stream, reason string) {
	_ = writeFrame(st, streamAnswer{Error: reason})
	_ = st.Close()
	st.CancelRead(streamCanceled)
}

func dialTarget(ctx context.Context, cfg HostConfig, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.DialTimeout)
	defer cancel()
	var (
		c   net.Conn
		err error
	)
	if perr := life.Safe("quicforward.target.dial", func() { c, err = cfg.Dial(ctx, target) }); perr != nil {
		return nil, perr
	}
	if err != nil && !life.IsNil(c) {
		_ = life.Safe("quicforward.target.close", func() { _ = c.Close() })
		return nil, err
	}
	if err == nil && life.IsNil(c) {
		err = errors.New("quicforward: Dial returned no connection")
	}
	return c, err
}
