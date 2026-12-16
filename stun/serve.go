package stun

import (
	"cmp"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/holepunch/internal/ratelimit"
)

// Rate is a reply allowance in packets per second with a maximum burst.
type Rate = ratelimit.Rate

// ServerConfig controls the reply budget of one serving socket.
// Zero fields select the defaults. Negative values are invalid.
type ServerConfig struct {
	Total  Rate // default 512 replies/s, burst 1024
	Source Rate // per IPv4 address or IPv6 /64, default 16 replies/s, burst 32
	// SourceTableSize bounds tracked prefixes. The default is 4096.
	// A nonzero size must accommodate the 16 limiter shards.
	SourceTableSize int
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
	if cfg.Total.PerSec < 0 || cfg.Total.Burst < 0 || cfg.Source.PerSec < 0 || cfg.Source.Burst < 0 ||
		(cfg.SourceTableSize != 0 && cfg.SourceTableSize < ratelimit.Shards) {
		return errors.New("stun: invalid reply budget")
	}
	totalRate := Rate{PerSec: cmp.Or(cfg.Total.PerSec, 512), Burst: cmp.Or(cfg.Total.Burst, 1024)}
	sourceRate := Rate{PerSec: cmp.Or(cfg.Source.PerSec, 16), Burst: cmp.Or(cfg.Source.Burst, 32)}
	buf := make([]byte, maxMessage)
	var out []byte
	soft := 0
	start := time.Now()
	prefixes := ratelimit.NewPrefixes(sourceRate, cmp.Or(cfg.SourceTableSize, 4096))
	var total int64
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
		now := int64(time.Since(start))
		if !prefixes.Allow(src.Addr(), now) || !ratelimit.Allow(&total, now, totalRate) {
			continue
		}
		out = AppendBindingResponse(out[:0], id, src)
		_, _ = conn.WriteTo(out, from)
	}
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
