package stun

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/ratelimit"
	"github.com/djylb/holepunch/internal/tcpserve"
)

// Rate is a reply allowance in packets per second with a maximum burst.
type Rate = ratelimit.Rate

// ServerConfig controls the budget of one serving socket or listener.
// Zero fields select the defaults. Negative values are invalid.
type ServerConfig struct {
	Total  Rate // default 512 replies/s, burst 1024
	Source Rate // per IPv4 address or IPv6 /64, default 16 replies/s, burst 32
	// SourceTableSize bounds tracked prefixes. The default is 4096.
	// A nonzero size must accommodate the 16 limiter shards.
	SourceTableSize int

	// The rest applies to ServeTCP only.

	MaxConns          int           // connections at a time, default 1024
	MaxConnsPerSource int           // of them per IPv4 address or IPv6 /64, default 32
	IdleTimeout       time.Duration // wait for the next request, default 2 minutes
}

// budget is the reply allowance of one Serve or ServeTCP call.
type budget struct {
	start    time.Time
	prefixes *ratelimit.Prefixes
	rate     Rate
	mu       sync.Mutex
	total    int64 // guarded by mu
}

func (cfg ServerConfig) budget() (*budget, error) {
	if cfg.Total.PerSec < 0 || cfg.Total.Burst < 0 || cfg.Source.PerSec < 0 || cfg.Source.Burst < 0 ||
		(cfg.SourceTableSize != 0 && cfg.SourceTableSize < ratelimit.Shards) {
		return nil, errors.New("stun: invalid reply budget")
	}
	source := Rate{PerSec: cmp.Or(cfg.Source.PerSec, 16), Burst: cmp.Or(cfg.Source.Burst, 32)}
	return &budget{
		start:    time.Now(),
		prefixes: ratelimit.NewPrefixes(source, cmp.Or(cfg.SourceTableSize, 4096)),
		rate:     Rate{PerSec: cmp.Or(cfg.Total.PerSec, 512), Burst: cmp.Or(cfg.Total.Burst, 1024)},
	}, nil
}

func (b *budget) allow(src netip.Addr) bool {
	now := int64(time.Since(b.start))
	if !b.prefixes.Allow(src, now) {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return ratelimit.Allow(&b.total, now, b.rate)
}

// Serve answers the Binding Requests that arrive on conn, each with the
// address and port it came from, until conn is closed, and returns the read
// error then: net.ErrClosed. Other datagrams are ignored, and so are write
// errors and the read errors a socket recovers from — ICMP reports of
// earlier replies (Windows), a deadline the caller set — unless they repeat
// many times in a row. It is a complete STUN server for NAT discovery,
// without authentication or the RFC 5780 behaviour-discovery attributes.
// Replies are limited per serving socket to 512/s (burst 1024) and per
// IPv4 address or IPv6 /64 to 16/s (burst 32). Public deployments should
// account for 32-byte IPv4 and 44-byte IPv6 replies to a 20-byte request.
func Serve(conn net.PacketConn) error {
	return (ServerConfig{}).Serve(conn)
}

// Serve answers Binding Requests using the configured budgets.
// It returns on socket closure or a persistent read error, as Serve does.
func (cfg ServerConfig) Serve(conn net.PacketConn) error {
	replies, err := cfg.budget()
	if err != nil {
		return err
	}
	buf := make([]byte, maxMessage)
	var out []byte
	soft := 0
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || soft >= maxSoftErrors {
				return err
			}
			soft++
			continue
		}
		soft = 0
		if n < 0 || n > len(buf) {
			continue
		}
		id, ok := ParseBindingRequest(buf[:n])
		if !ok {
			continue
		}
		src, ok := addrPort(from)
		if !ok {
			continue
		}
		if !replies.allow(src.Addr()) {
			continue
		}
		out = AppendBindingResponse(out[:0], id, src)
		_, _ = conn.WriteTo(out, from)
	}
}

// ServeTCP accepts connections on ln and answers the Binding Requests on
// each, any number of them, with the address and port the connection comes
// from. A client that keeps a connection open and asks again keeps the
// NAT mapping of its port alive and learns when that changes. A connection
// ends when the client closes it, sends anything else, exceeds the reply
// budget or stays silent for IdleTimeout. Connections beyond the limits are
// closed at once.
//
// ServeTCP returns once ln is closed, or fails for good, with that error. It
// has closed every connection then. It does not close ln.
func (cfg ServerConfig) ServeTCP(ln net.Listener) error {
	replies, err := cfg.budget()
	if err != nil {
		return err
	}
	if cfg.MaxConns < 0 || cfg.MaxConnsPerSource < 0 || cfg.IdleTimeout < 0 {
		return errors.New("stun: invalid connection limits")
	}
	idle := cmp.Or(cfg.IdleTimeout, 2*time.Minute)
	limits := tcpserve.Limits{Conns: cmp.Or(cfg.MaxConns, 1024), PerSource: cmp.Or(cfg.MaxConnsPerSource, 32)}
	return tcpserve.Serve(ln, limits, func(ctx context.Context, conn net.Conn) {
		_ = serveTCP(ctx, conn, func(src netip.Addr) error {
			if !replies.allow(src) {
				return errors.New("stun: reply budget exceeded")
			}
			return nil
		}, func() error { return conn.SetDeadline(time.Now().Add(idle)) })
	})
}

// addrPort converts a peer's socket address.
func addrPort(a net.Addr) (netip.AddrPort, bool) {
	switch a := a.(type) {
	case *net.TCPAddr:
		if a == nil || a.Port <= 0 || a.Port > 65535 {
			return netip.AddrPort{}, false
		}
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port()), ap.IsValid()
	case *net.UDPAddr:
		if a == nil {
			return netip.AddrPort{}, false
		}
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().WithZone(""), ap.Port()), ap.IsValid()
	case nil:
		return netip.AddrPort{}, false
	default:
		ap, err := netip.ParseAddrPort(a.String())
		return ap, err == nil
	}
}
