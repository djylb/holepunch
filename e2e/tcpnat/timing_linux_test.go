package tcpnat

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/e2e/internal/tcpsignal"
	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/holepunch/tcpsock"
	"github.com/djylb/timeshim"
)

func settings() (tcppath.Limits, tcppath.Policy) {
	l := tcppath.Limits{Rounds: 1, Samples: -1, Budget: 2 * time.Second}
	p := tcppath.Policy{DisableListener: true, Redials: -1}
	switch os.Getenv("TCPNAT_RELEASE") {
	case "half-rtt", "multi":
		l.Samples = 3
	case "single":
		l.Samples = 1
	case "redial":
		p.Redials = 0
	case "listen":
		p.DisableListener = false
	case "both":
		p = tcppath.Policy{}
	}
	if os.Getenv("TCPNAT_MODE") == "gap" {
		// Only the early dialer retries. The later dialer sends one SYN
		// during the first endpoint's deliberately widened backoff.
		p.Redials, p.RedialDelay = 1, 250*time.Millisecond
		if os.Getenv("TCPNAT_ROLE") == "passive" {
			p.DisableListener, p.Redials = true, -1
		}
	}
	if os.Getenv("TCPNAT_MODE") == "stuck" {
		l.Rounds = 2
	}
	if os.Getenv("TCPNAT_MODE") == "mapped" {
		l.Rounds = -1
	}
	return l, p
}

func port(a netip.AddrPort, n uint16) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr(), a.Port()+7*(n-1))
}

func pipe(t *testing.T, path string, flags int) *os.File {
	t.Helper()
	f, err := os.OpenFile("/run/"+path, flags, 0)
	check(t, err)
	t.Cleanup(func() { closeChecked(t, f) })
	return f
}

func coordinate(t *testing.T, ctx context.Context) {
	t.Helper()
	host, err := coord.NewHost(ctx, coord.HostConfig{NoObserver: true, Policy: holepunch.PolicyFuncs{Pair: func(_ context.Context, a, b holepunch.PeerID) error {
		if string(a) != "active" || string(b) != "passive" {
			return holepunch.ErrDenied
		}
		return nil
	}}})
	check(t, err)
	defer closeChecked(t, host)
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(endpoint("OBSERVER")))
	check(t, err)
	defer closeChecked(t, ln)
	deadline, _ := ctx.Deadline()
	check(t, ln.SetDeadline(deadline))
	l, _ := settings()
	opt := coord.TCPOptions{Limits: l}
	var tickets [2]ticket
	for i := range tickets {
		rand.Read(tickets[i].Observation[:])
		rand.Read(tickets[i].Send[:])
	}
	roles := [2]string{"active", "passive"}
	for i, role := range roles {
		out := pipe(t, role, os.O_WRONLY)
		in := pipe(t, role+"-up", os.O_RDONLY)
		check(t, in.SetReadDeadline(deadline))
		tickets[i].Want = tickets[1-i].Send
		check(t, binary.Write(out, binary.BigEndian, tickets[i]))
		delay, err := time.ParseDuration(os.Getenv("TCPNAT_" + strings.ToUpper(role) + "_DELAY"))
		check(t, err)
		opt.Signals[i] = tcppath.Signal{
			Send: func(ctx context.Context, m tcppath.Message) error {
				if m.Kind == tcppath.KindEcho || m.Kind == tcppath.KindTarget {
					d := delay
					if m.Kind == tcppath.KindEcho {
						d *= 2
						if os.Getenv("TCPNAT_MODE") == "jitter" && i == 0 {
							var coin [1]byte
							rand.Read(coin[:])
							if coin[0] < 128 {
								d += time.Duration(30+coin[0]%40) * time.Millisecond
							}
						}
					}
					if err := timeshim.Sleep(ctx, timeshim.Or(nil), d); err != nil {
						return err
					}
				}
				return tcpsignal.Frame(out, m)
			},
			Receive: func(context.Context) (m tcppath.Message, err error) { err = tcpsignal.Read(in, &m); return m, err },
		}
	}
	var observations []net.Conn
	defer func() {
		for _, c := range observations {
			closeChecked(t, c)
		}
	}()
	opt.Introduce = func(ctx context.Context, n uint16) (targets [2]netip.AddrPort, err error) {
		var peers [2]coord.TCPPeer
		for range peers {
			c, err := ln.AcceptTCP()
			if err != nil {
				return targets, err
			}
			observations = append(observations, c)
			if err := c.SetDeadline(deadline); err != nil {
				return targets, err
			}
			i := 0
			if address(c.RemoteAddr()) == port(endpoint("PASSIVE_WAN"), n) {
				i = 1
			}
			if peers[i].Conn != nil || address(c.RemoteAddr()) != port(endpoint(strings.ToUpper(roles[i])+"_WAN"), n) {
				return targets, errors.New("incorrect observation source")
			}
			if err := expect(c, tickets[i].Observation[:]); err != nil {
				return targets, err
			}
			peers[i] = coord.TCPPeer{ID: holepunch.PeerID(roles[i]), Conn: c}
		}
		a, b, err := host.IntroduceTCP(ctx, peers[0], peers[1])
		return [2]netip.AddrPort{a.Remote, b.Remote}, err
	}
	opt.Recheck = func(ctx context.Context, n uint16) error {
		for _, c := range observations[len(observations)-2:] {
			if err := expect(c, []byte{byte(n)}); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	rounds, err := coord.CoordinateTCP(ctx, opt)
	t.Logf("coordinator %+v", rounds)
	if !errors.Is(err, tcppath.ErrExhausted) {
		check(t, err)
	}
	if len(observations) != 2*len(rounds) || len(host.Diagnose().Bound) != 0 {
		t.Fatal("invalid observation count")
	}
	for _, c := range observations {
		checkEOF(t, c)
	}
}

func connect(t *testing.T, ctx context.Context, role string, mode tcppath.Mode) *net.TCPConn {
	t.Helper()
	in := pipe(t, role, os.O_RDONLY)
	out := pipe(t, role+"-up", os.O_WRONLY)
	deadline, _ := ctx.Deadline()
	check(t, in.SetReadDeadline(deadline))
	var key ticket
	check(t, binary.Read(in, binary.BigEndian, &key))
	l, p := settings()
	local, remote := endpoint("ACTIVE"), endpoint("PASSIVE_WAN")
	if mode == tcppath.Passive {
		local, remote = endpoint("PASSIVE"), endpoint("ACTIVE_WAN")
	}
	var obs net.Conn
	var releases int
	s := tcppath.Signal{
		Send: func(_ context.Context, m tcppath.Message) error { return tcpsignal.Frame(out, m) },
		Receive: func(context.Context) (m tcppath.Message, err error) {
			err = tcpsignal.Read(in, &m)
			if err == nil && m.Kind == tcppath.KindTarget && m.Remote != port(remote, m.Round) {
				return m, errors.New("invalid introduction")
			}
			return m, err
		},
	}
	conn, rounds, err := tcppath.Attempt(ctx, tcppath.AttemptOptions{
		Signal: s, Limits: l, Policy: p, Sockets: tcpsock.Config{Interface: "eth0"},
		Reachable: mode == tcppath.Passive && os.Getenv("TCPNAT_MODE") == "mapped",
		Local:     func(n uint16) netip.AddrPort { return port(local, n) },
		Observe: func(ctx context.Context, n uint16, src netip.AddrPort, dial tcppath.DialFunc) (func() error, error) {
			c, err := dial(ctx, endpoint("OBSERVER"))
			if err != nil {
				return nil, err
			}
			if address(c.LocalAddr()) != port(local, n) || src != port(local, n) {
				return nil, errors.New("wrong local port")
			}
			obs = c
			if err := c.SetDeadline(deadline); err != nil {
				return nil, err
			}
			_, err = c.Write(key.Observation[:])
			return func() error { releases++; return nil }, err
		},
		Authenticate: func(_ context.Context, n uint16, c net.Conn) (net.Conn, [32]byte, error) {
			var proof [32]byte
			if address(c.LocalAddr()) != port(local, n) || address(c.RemoteAddr()) != port(remote, n) {
				return nil, proof, errors.New("wrong direct path")
			}
			if _, err := c.Write(key.Send[:]); err != nil {
				return nil, proof, err
			}
			if err := expect(c, key.Want[:]); err != nil {
				return nil, proof, err
			}
			if _, err := obs.Write([]byte{byte(n)}); err != nil {
				return nil, proof, err
			}
			for i := range proof {
				proof[i] = key.Send[i] ^ key.Want[i]
			}
			proof[0] ^= byte(n)
			return c, sha256.Sum256(proof[:]), nil
		},
	})
	t.Logf("%s rounds %+v", role, rounds)
	if len(rounds) == 0 || len(rounds) != releases {
		t.Fatalf("invalid rounds/releases %d/%d: %v", len(rounds), releases, err)
	}
	if os.Getenv("TCPNAT_MODE") == "stuck" && (len(rounds) != 2 || rounds[0].Failure == "") {
		t.Fatal("expected failure then fresh-port success")
	}
	if os.Getenv("TCPNAT_MODE") == "gap" && role == "active" {
		r := rounds[0]
		if err == nil && (!r.Accepted || r.Redials != 0 || p.DisableListener) {
			t.Fatal("expected inbound success during backoff")
		}
		if errors.Is(err, tcppath.ErrExhausted) && (r.Failure != tcppath.ReasonReset || r.Redials != 1) {
			t.Fatal("expected reset followed by a single redial")
		}
	}
	if errors.Is(err, tcppath.ErrExhausted) {
		for _, r := range rounds {
			if r.Failure != tcppath.ReasonReset && r.Failure != tcppath.ReasonTimeout {
				t.Fatal(err)
			}
		}
		check(t, expect(in, []byte("!")))
		checkEOF(t, in)
		t.Fatalf("%s direct miss: %v", role, err)
	}
	check(t, err)
	t.Cleanup(func() { closeChecked(t, conn) })
	check(t, expect(in, []byte("!")))
	checkEOF(t, in)
	return conn.(*net.TCPConn)
}
