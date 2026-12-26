// Command tcpmeasure measures a single authorized endpoint pair. It never
// requests a mapping, reconfigures networking or runs throughput tests.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/e2e/internal/tcpsignal"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/holepunch/tcpsock"
	"github.com/djylb/timeshim"
)

type config struct {
	server        netip.AddrPort
	local         netip.Addr
	role, network string
	key           [32]byte
	reachable     bool
}
type trial struct {
	Method string
	Idle   time.Duration
	ID     [16]byte
}

// Keep the report schema local to this tool. Conversions from the library
// structs require an explicit review when the set of fields changes.
type roundReport struct {
	Failure     tcppath.Reason `json:"Failure"`
	PeerFailure tcppath.Reason `json:"PeerFailure"`
	DispatchLag time.Duration  `json:"DispatchLag"`
	Redials     int            `json:"Redials"`
	Mode        tcppath.Mode   `json:"Mode"`
	Accepted    bool           `json:"Accepted"`
}

type timingReport struct {
	Samples   [2][]time.Duration `json:"Samples"`
	Delay     [2]time.Duration   `json:"Delay"`
	Lag       [2]time.Duration   `json:"Lag"`
	Failure   [2]tcppath.Reason  `json:"Failure"`
	Modes     [2]tcppath.Mode    `json:"Modes"`
	Committed bool               `json:"Committed"`
}

type outcome struct {
	OS        string        `json:"OS"`
	Network   string        `json:"Network"`
	UDP       string        `json:"UDP"`
	TCP       string        `json:"TCP"`
	Rounds    []roundReport `json:"Rounds"`
	UDPRounds int           `json:"UDPRounds"`
}

type record struct {
	Method      string         `json:"Method"`
	Peers       [2]outcome     `json:"Peers"`
	Timing      []timingReport `json:"Timing"`
	StablePorts [][2]bool      `json:"StablePorts"`
	Idle        time.Duration  `json:"Idle"`
	Family      int            `json:"Family"`
	Pair        [8]byte        `json:"Pair"`
}

func (r record) failed() bool {
	for _, p := range r.Peers {
		if p.TCP != "" && p.TCP != "ok" || p.UDP != "" && p.UDP != "ok" {
			return true
		}
	}
	return false
}

func main() { os.Exit(run()) }

func run() int {
	var c config
	flag.StringVar(&c.role, "role", "", "coord, a or b")
	flag.StringVar(&c.network, "network", "", "cloud, home, lan or mobile")
	flag.BoolVar(&c.reachable, "reachable", false, "known inbound reachability on this network")
	addr := flag.String("server", "", "dedicated numeric address and base port")
	local := flag.String("local", "", "local interface address")
	file := flag.String("key", "", "file containing 32 fresh random bytes")
	suite := flag.String("suite", "compare", "compare, idle or one method")
	count := flag.Int("count", 10, "repetitions per method (1 to 30)")
	limit := flag.Duration("limit", time.Hour, "hard process lifetime")
	flag.Parse()
	if *limit <= 0 || *count < 1 || *count > 30 || lowerPriority() != nil {
		_, _ = fmt.Fprintln(os.Stderr, "invalid limits or unable to lower priority")
		return 2
	}
	timer := time.AfterFunc(*limit, func() { os.Exit(124) })
	defer timer.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), *limit)
	defer cancel()
	if err := c.run(ctx, *file, *addr, *local, *suite, *count); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "measurement stopped:", category(err))
		return 1
	}
	return 0
}

func category(err error) string {
	if err == nil {
		return "ok"
	}
	if v, ok := errors.AsType[*tcppath.Error](err); ok {
		return string(v.Reason)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(err, errors.ErrUnsupported) {
		return "unsupported"
	}
	if v, ok := errors.AsType[*hp.Error](err); ok {
		return string(v.Reason)
	}
	return "setup_or_io"
}

func (c *config) run(ctx context.Context, file, addr, local, suite string, count int) error {
	f, err := os.OpenInRoot(filepath.Dir(file), filepath.Base(file))
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 33))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if len(data) != len(c.key) {
		return errors.New("invalid key")
	}
	copy(c.key[:], data)
	c.local, err = netip.ParseAddr(local)
	if err != nil {
		return err
	}
	c.server, err = netip.ParseAddrPort(addr)
	if err != nil || c.local.BitLen() != c.server.Addr().BitLen() || c.server.Port() == 0 || c.server.Port() > 65533 || !c.local.IsGlobalUnicast() || !c.server.Addr().IsGlobalUnicast() {
		return errors.New("invalid addresses")
	}
	if c.role == "coord" {
		list, err := schedule(suite, count)
		if err != nil {
			return err
		}
		return c.serve(ctx, list)
	}
	if (c.role != "a" && c.role != "b") || !validNetwork(c.network) {
		return errors.New("invalid role or network")
	}
	return c.endpoint(ctx)
}
func validNetwork(n string) bool {
	return slices.Contains([]string{"cloud", "home", "lan", "mobile"}, n)
}

func schedule(suite string, count int) ([]trial, error) {
	methods := []string{"U", "T0", "T1", "T3", "T4", "B"}
	var block, list []trial
	if suite == "idle" {
		count = 3
		for _, d := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute} {
			block = append(block, trial{Method: "U", Idle: d})
		}
		for _, d := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour} {
			block = append(block, trial{Method: "T4", Idle: d})
		}
	} else {
		if suite != "compare" {
			if !slices.Contains(methods, suite) {
				return nil, errors.New("invalid method")
			}
			methods = []string{suite}
		}
		for _, m := range methods {
			block = append(block, trial{Method: m})
		}
	}
	for range count {
		for i := len(block) - 1; i > 0; i-- {
			k, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if err != nil {
				return nil, err
			}
			j := int(k.Int64())
			block[i], block[j] = block[j], block[i]
		}
		for _, v := range block {
			_, _ = rand.Read(v.ID[:])
			list = append(list, v)
		}
	}
	return list, nil
}

func (c *config) private(role string) ed25519.PrivateKey {
	h := hmac.New(sha256.New, c.key[:])
	h.Write([]byte(role))
	return ed25519.NewKeyFromSeed(h.Sum(nil))
}

// Both sides derive the same issuer from the run key. Trust only that
// issuer, then check the specific role key in VerifyConnection.
func (c *config) credentials() (tls.Certificate, *x509.CertPool, error) {
	now := time.Now()
	issuer := c.private("issuer")
	ca := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "measurement"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, issuer.Public(), issuer)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	key := c.private(c.role)
	leaf := &x509.Certificate{
		DNSNames: []string{c.role}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err = x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), issuer)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots, nil
}

func (c *config) secure(ctx context.Context, raw net.Conn, server bool, peer string) (*tls.Conn, string, error) {
	cert, roots, err := c.credentials()
	if err != nil {
		_ = raw.Close()
		return nil, "", err
	}
	var id string
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 1 {
				for _, role := range []string{"a", "b", "coord"} {
					if (role == peer || peer == "" && role != "coord") && c.private(role).Public().(ed25519.PublicKey).Equal(s.PeerCertificates[0].PublicKey) {
						id = role
						return nil
					}
				}
			}
			return errors.New("unknown key")
		}}
	var conn *tls.Conn
	if server {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = roots
		conn = tls.Server(raw, cfg)
	} else {
		cfg.RootCAs = roots
		cfg.ServerName = peer
		conn = tls.Client(raw, cfg)
	}
	handshake, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err = conn.HandshakeContext(handshake); err != nil {
		_ = conn.Close()
		return nil, "", err
	}
	end, _ := ctx.Deadline()
	if err = conn.SetDeadline(end); err != nil {
		_ = conn.Close()
		return nil, "", err
	}
	return conn, id, nil
}

func (c *config) dial(ctx context.Context) (conn net.Conn, err error) {
	raw, err := tcpsock.DialContext(ctx, netip.AddrPortFrom(c.local, 0), c.server)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = raw.Close()
		}
	}()
	secured, _, err := c.secure(ctx, raw, false, "coord")
	if err != nil {
		return nil, err
	}
	return secured, nil
}
func (c *config) accept(ctx context.Context, ln *net.TCPListener) (net.Conn, string, error) {
	end, _ := ctx.Deadline()
	if err := ln.SetDeadline(end); err != nil {
		return nil, "", err
	}
	for ctx.Err() == nil {
		raw, err := ln.Accept()
		if err != nil {
			return nil, "", err
		}
		conn, id, err := c.secure(ctx, raw, true, "")
		if err == nil {
			return conn, id, nil
		}
	}
	return nil, "", ctx.Err()
}

type pair [2]net.Conn

func (p pair) close() {
	for _, conn := range p {
		if conn != nil {
			_ = conn.Close()
		}
	}
}
func (c *config) pair(ctx context.Context, ln *net.TCPListener) (p pair, err error) {
	for p[0] == nil || p[1] == nil {
		conn, id, err := c.accept(ctx, ln)
		if err != nil {
			p.close()
			return pair{}, err
		}
		i := int(id[0] - 'a')
		if p[i] != nil {
			_ = conn.Close()
			continue
		}
		p[i] = conn
	}
	return p, nil
}
func (c *config) serve(ctx context.Context, list []trial) error {
	var ln [3]*net.TCPListener
	defer func() {
		for _, l := range ln {
			if l != nil {
				_ = l.Close()
			}
		}
	}()
	for i := range ln {
		l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.local, c.server.Port()+uint16(i))))
		if err != nil {
			return err
		}
		ln[i] = l
	}
	h, err := coord.NewHost(ctx, coord.HostConfig{
		Policy: hp.PolicyFuncs{Pair: func(_ context.Context, a, b hp.PeerID) error {
			if string(a) == "a" && string(b) == "b" {
				return nil
			}
			return hp.ErrDenied
		}},
		Families: []protocol.Family{protocol.FamilyOf(c.local)}, BasePort: c.server.Port(), PortCount: 3,
		Groups: []natprobe.ObserverGroup{{Bind: c.local, Advertise: []netip.Addr{c.server.Addr()}}},
	})
	if err != nil {
		return err
	}
	defer func() { _ = h.Close() }()
	control, err := c.pair(ctx, ln[0])
	if err != nil {
		return err
	}
	defer control.close()
	for _, conn := range control {
		if err := tcpsignal.Frame(conn, netaddr.Unmap(netaddr.AddrPortOf(conn.RemoteAddr())).Addr()); err != nil {
			return err
		}
	}
	var code [8]byte
	_, _ = rand.Read(code[:])
	gap := 10 * time.Second
	for i, v := range list {
		if i != 0 {
			if err := timeshim.Sleep(ctx, timeshim.Or(nil), gap); err != nil {
				return err
			}
		}
		r := record{Method: v.Method, Idle: v.Idle, Family: 4, Pair: code}
		if c.local.Is6() {
			r.Family = 6
		}
		if err := c.coordinate(ctx, v, h, ln, control, &r); err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(r); err != nil {
			return err
		}
		if r.failed() {
			gap = min(gap*2, 5*time.Minute)
		} else {
			gap = 10 * time.Second
		}
	}
	for _, s := range control {
		if err := tcpsignal.Frame(s, trial{}); err != nil {
			return err
		}
	}
	return nil
}

func (c *config) endpoint(ctx context.Context) error {
	conn, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	var observed netip.Addr
	if err := tcpsignal.Read(conn, &observed); err != nil {
		return err
	}
	c.reachable = c.reachable || observed == c.local && netaddr.Public(c.local)
	for {
		var v trial
		if err := tcpsignal.Read(conn, &v); err != nil {
			return err
		}
		if v.Method == "" {
			return nil
		}
		if !slices.Contains([]string{"U", "T0", "T1", "T3", "T4", "B"}, v.Method) || v.Idle < 0 || v.Idle > time.Hour {
			return errors.New("invalid schedule")
		}
		out := outcome{Network: c.network, OS: runtime.GOOS}
		if err := c.measure(ctx, v, &out); err != nil {
			return err
		}
		if err := tcpsignal.Frame(conn, out); err != nil {
			return err
		}
	}
}
