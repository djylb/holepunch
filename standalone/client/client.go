package client

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
)

// DefaultHandshakeTimeout bounds the TLS handshake plus the server's answer
// when Config.HandshakeTimeout is zero.
const DefaultHandshakeTimeout = 10 * time.Second

// closeJoin bounds the join of the Client's goroutines in Close.
const closeJoin = 2 * time.Second

// Errors of the client. A request the server refused returns its
// *proto.Fail.
var (
	ErrClosed       = errors.New("client: closed")
	ErrServing      = errors.New("client: Serve is already running")
	ErrNoLink       = errors.New("client: no registration link to report on")
	ErrCloseTimeout = errors.New("client: goroutines still running after the close bound")
)

// Config configures a Client.
type Config struct {
	// Server is the server's address, "host:port". The default dialer
	// connects to it, and its host is the TLS server name when TLS has none.
	Server string
	// TLS authenticates the server; nil verifies it against the system
	// roots. The control streams carry the sessions' keys, so the server
	// must be authenticated (pin its certificate, or use a CA).
	TLS *tls.Config
	// Dial opens the transport under TLS; nil dials Server over TCP with
	// standalone.DialTCP. It is called inside a recover boundary.
	Dial func(ctx context.Context) (net.Conn, error) //holepunch:callback
	// AuthToken is the server's shared token, if it requires one.
	AuthToken string
	// HandshakeTimeout bounds the TLS handshake plus the server's answer;
	// 0 means DefaultHandshakeTimeout.
	HandshakeTimeout time.Duration
	// Logger receives Serve's background events; nil discards them.
	Logger *slog.Logger
}

// Client is a standalone client. Create it with New; it is safe for
// concurrent use.
type Client struct {
	cfg  Config
	tls  *tls.Config
	log  *slog.Logger
	ctx  context.Context
	stop context.CancelFunc

	mu     sync.Mutex
	link   *link // the current registration link of Serve
	active *life.Group

	closeOnce sync.Once
	closeErr  error
}

// New validates cfg and returns a Client; it opens nothing.
func New(cfg Config) (*Client, error) {
	cfg.HandshakeTimeout = cmp.Or(cfg.HandshakeTimeout, DefaultHandshakeTimeout)
	if cfg.HandshakeTimeout < 0 {
		return nil, errors.New("client: negative HandshakeTimeout")
	}
	cfg.AuthToken = strings.TrimSpace(cfg.AuthToken)
	if cfg.Dial == nil && cfg.Server == "" {
		return nil, errors.New("client: Config.Server or Config.Dial is required")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13}
	if cfg.TLS != nil {
		tc = cfg.TLS.Clone()
	}
	if tc.ServerName == "" && cfg.Server != "" {
		host, _, err := net.SplitHostPort(cfg.Server)
		if err != nil {
			return nil, fmt.Errorf("client: Config.Server: %w", err)
		}
		tc.ServerName = host
	}
	if tc.ServerName == "" && !tc.InsecureSkipVerify {
		return nil, errors.New("client: no TLS server name to verify the server with")
	}
	ctx, stop := context.WithCancel(context.Background())
	c := &Client{cfg: cfg, tls: tc, log: cfg.Logger, ctx: ctx, stop: stop}
	if c.log == nil {
		c.log = slog.New(slog.DiscardHandler)
	}
	return c, nil
}

// OpenRequest asks for a session with a host.
type OpenRequest struct {
	Mode     protocol.SessionMode // background requires both clients to accept the offer
	HostID   string
	DialerID string // optional, shown to the host
	Metadata map[string]string
}

// Open authenticates a new stream, exchanges the standalone request and
// returns its dedicated signal. The caller transfers the signal to Punch
// or a QUIC endpoint, or closes it if it abandons the request.
func (c *Client) Open(ctx context.Context, req OpenRequest) (*Channel, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: nil context", proto.ErrInvalid)
	}
	if c.ctx.Err() != nil {
		return nil, ErrClosed
	}
	if !req.Mode.Valid() {
		return nil, fmt.Errorf("client: invalid session mode %q", req.Mode)
	}
	conn, info, err := c.request(ctx, &proto.Open{Background: req.Mode == protocol.ModeBackground, HostID: req.HostID, DialerID: req.DialerID, AuthToken: c.cfg.AuthToken, Metadata: req.Metadata})
	if err != nil {
		return nil, err
	}
	if c.ctx.Err() != nil {
		_ = conn.Close()
		return nil, ErrClosed
	}
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, context.Cause(ctx)
	}
	if info.HostID != req.HostID {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: unexpected host in session info", proto.ErrUnexpected)
	}
	return &Channel{Signal: holepunch.StreamSignal(conn), info: *info}, nil
}

// Close stops Serve, cancels its handlers and joins them for up to two
// seconds. Handlers still running are reported as ErrCloseTimeout.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		g := c.active
		c.stop()
		c.mu.Unlock()
		if g != nil {
			c.closeErr = closeRegistration(g)
		}
	})
	return c.closeErr
}

func (c *Client) logEvent(level slog.Level, message string, fields ...any) {
	_ = life.Safe("client.logger", func() { c.log.Log(context.Background(), level, message, fields...) })
}

// dial opens a TLS stream to the server.
func (c *Client) dial(ctx context.Context, request proto.Message) (net.Conn, error) {
	var (
		raw net.Conn
		err error
	)
	dial := c.cfg.Dial
	if dial == nil {
		dial = func(ctx context.Context) (net.Conn, error) { return standalone.DialTCP(ctx, c.cfg.Server) }
	}
	if perr := life.Safe("client.Dial", func() { raw, err = dial(ctx) }); perr != nil {
		return nil, perr
	}
	if err != nil {
		if !life.IsNil(raw) {
			_ = life.Safe("client.Dial.close", func() { _ = raw.Close() })
		}
		return nil, err
	}
	if life.IsNil(raw) {
		return nil, errors.New("client: Dial returned no connection")
	}
	if _, incoming := request.(*proto.Join); incoming {
		raw = incomingWire{raw}
	}
	tc := tls.Client(raw, c.tls) // tc owns raw from here on
	if pe := life.Safe("client.TLS", func() { err = tc.HandshakeContext(ctx) }); pe != nil {
		err = pe
	}
	if err != nil {
		_ = life.Safe("client.TLS.close", func() { _ = raw.Close() })
		return nil, err
	}
	return tc, nil
}

// request opens a stream, sends m and reads the SessionInfo answering it.
// On success the stream is the caller's, positioned before punch_start.
func (c *Client) request(ctx context.Context, m proto.Message) (net.Conn, *proto.SessionInfo, error) {
	hctx, cancel := context.WithTimeout(ctx, c.cfg.HandshakeTimeout)
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	defer cancel()
	conn, err := c.dial(hctx, m)
	if err != nil {
		return nil, nil, err
	}
	if err := writeRequest(hctx, conn, m); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	info, err := proto.Expect[*proto.SessionInfo](hctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, info, nil
}

// writeRequest bounds the standalone prefix by the same context as its
// handshake. Finish the cancellation callback before transferring the
// stream to its next owner.
func writeRequest(ctx context.Context, conn net.Conn, msg proto.Message) error {
	if err := ctx.Err(); err != nil {
		return context.Cause(ctx)
	}
	restore := life.InterruptWrite(ctx, conn)
	err := proto.Write(conn, msg, 0)
	err = errors.Join(err, restore())
	if ctx.Err() != nil {
		return context.Cause(ctx)
	}
	return err
}
