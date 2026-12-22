package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/e2e/internal/tcpsignal"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/tcppath"
	"github.com/djylb/timeshim"
)

func (v trial) udp() bool { return v.Method == "U" || v.Method == "B" }
func (v trial) phases() int {
	if v.Method == "T0" {
		return 3
	}
	return 1
}
func (v trial) limits(phase int) tcppath.Limits {
	if v.Method != "T0" {
		return tcppath.Limits{}
	}
	l := tcppath.Limits{Rounds: -1, Samples: 1}
	if phase == 2 {
		l.Rounds = 1
	}
	return l
}
func (v trial) policy() tcppath.Policy {
	switch v.Method {
	case "T0", "T1":
		return tcppath.Policy{DisableListener: true, Redials: -1}
	case "T3":
		return tcppath.Policy{DisableListener: true}
	}
	return tcppath.Policy{}
}
func (v trial) tag(phase int, n uint16) [19]byte {
	var a [19]byte
	copy(a[:], v.ID[:])
	a[16], a[17], a[18] = byte(phase), byte(n>>8), byte(n)
	return a
}

// Feed each observer independently so TLS handshakes run during echo
// sampling. Only a matching role, attempt, phase and round can be used.
type observation struct {
	conn  net.Conn
	tag   [19]byte
	index int
}

func (c *config) observations(g *life.Group, ln *net.TCPListener) <-chan observation {
	ch := make(chan observation, 4)
	g.Go("observer", func(ctx context.Context) {
		defer close(ch)
		restore := life.InterruptDeadline(ctx, ln.SetDeadline)
		defer func() { _ = restore() }()
		for ctx.Err() == nil {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			conn, id, err := c.secure(ctx, raw, true, "")
			if err != nil {
				continue
			}
			o := observation{conn: conn, index: int(id[0] - 'a')}
			if err := conn.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
				_ = conn.Close()
				continue
			}
			restore := life.InterruptRead(ctx, conn)
			_, err = io.ReadFull(conn, o.tag[:])
			if err = errors.Join(err, restore()); err != nil {
				_ = conn.Close()
				continue
			}
			select {
			case ch <- o:
			case <-ctx.Done():
				_ = conn.Close()
				return
			}
		}
	})
	return ch
}

func (c *config) tcpHost(ctx context.Context, h *coord.Host, v trial, ln [3]*net.TCPListener, p pair, r *record) error {
	g := life.New(ctx)
	sources := [2]<-chan observation{c.observations(g, ln[1]), c.observations(g, ln[2])}
	defer func() {
		_ = g.Close(-1)
		for _, ch := range sources {
			for o := range ch {
				_ = o.conn.Close()
			}
		}
	}()
	for phase := range v.phases() {
		opt := coord.TCPOptions{
			Signals: [2]tcppath.Signal{tcpsignal.New(p[0]), tcpsignal.New(p[1])}, Limits: v.limits(phase),
			Recheck: func(ctx context.Context, _ uint16) error { return ctx.Err() },
			Introduce: func(ctx context.Context, n uint16) (remote [2]netip.AddrPort, err error) {
				var obs [2]pair
				for j, ch := range sources {
					for obs[j][0] == nil || obs[j][1] == nil {
						select {
						case <-ctx.Done():
							return remote, ctx.Err()
						case o, ok := <-ch:
							if !ok {
								return remote, net.ErrClosed
							}
							if o.tag != v.tag(phase, n) || obs[j][o.index] != nil {
								_ = o.conn.Close()
								continue
							}
							g.Own("observation", o.conn)
							if netaddr.AddrPortOf(o.conn.RemoteAddr()).Addr() != netaddr.AddrPortOf(p[o.index].RemoteAddr()).Addr() {
								return remote, errors.New("changed source")
							}
							obs[j][o.index] = o.conn
						}
					}
				}
				var stable [2]bool
				for i := range stable {
					stable[i] = netaddr.AddrPortOf(obs[0][i].RemoteAddr()).Port() == netaddr.AddrPortOf(obs[1][i].RemoteAddr()).Port()
				}
				r.StablePorts = append(r.StablePorts, stable)
				a, b, err := h.IntroduceTCP(ctx, coord.TCPPeer{ID: hp.PeerID("a"), Conn: obs[0][0]}, coord.TCPPeer{ID: hp.PeerID("b"), Conn: obs[0][1]})
				return [2]netip.AddrPort{a.Remote, b.Remote}, err
			},
		}
		rounds, err := coord.CoordinateTCP(ctx, opt)
		for _, round := range rounds {
			r.Timing = append(r.Timing, timingReport(round))
		}
		if !errors.Is(err, tcppath.ErrExhausted) {
			return err
		}
	}
	return nil
}

func (c *config) coordinate(ctx context.Context, v trial, h *coord.Host, ln [3]*net.TCPListener, control pair, r *record) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second+v.Idle)
	defer cancel()
	for _, conn := range control {
		if err := tcpsignal.Frame(conn, v); err != nil {
			return err
		}
	}
	var tcp, udp pair
	var err error
	if v.Method != "U" {
		tcp, err = c.pair(ctx, ln[0])
		if err != nil {
			return err
		}
		defer tcp.close()
		// Synchronize both TCP channels before either peer opens its UDP signal.
		for _, conn := range tcp {
			if err := tcpsignal.Frame(conn, v.ID); err != nil {
				return err
			}
		}
	}
	if v.udp() {
		udp, err = c.pair(ctx, ln[0])
		if err != nil {
			return err
		}
		defer udp.close()
	}
	var wg sync.WaitGroup
	if v.udp() {
		wg.Go(func() {
			a, b := hp.StreamSignal(udp[0]), hp.StreamSignal(udp[1])
			pending, err := h.Open(ctx, coord.Peer{ID: hp.PeerID("a"), Signal: a}, hp.PeerID("b"), coord.PairOptions{})
			if err != nil {
				_ = b.Close()
				return
			}
			_, _ = pending.Join(b, coord.JoinOptions{})
		})
	}
	if v.Method != "U" {
		err = c.tcpHost(ctx, h, v, ln, tcp, r)
	}
	wg.Wait()
	if err != nil {
		return err
	}
	for i, conn := range control {
		var o outcome
		if err := tcpsignal.Read(conn, &o); err != nil {
			return err
		}
		if !validNetwork(o.Network) || !validOS(o.OS) || !validStatus(o.TCP) || !validStatus(o.UDP) || len(o.Rounds) > 4 {
			return errors.New("invalid report")
		}
		for _, round := range o.Rounds {
			if !round.Failure.Valid() || !round.PeerFailure.Valid() {
				return errors.New("invalid failure")
			}
		}
		r.Peers[i] = o
	}
	return nil
}
func validOS(name string) bool {
	switch name {
	case "linux", "android", "windows", "darwin", "ios":
		return true
	}
	return false
}
func validStatus(s string) bool {
	return protocol.Reason(s).Known() || tcppath.Reason(s).Valid() ||
		s == "ok" || s == "setup_or_io" || s == "probe_failed"
}

func (c *config) measure(ctx context.Context, v trial, out *outcome) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second+v.Idle)
	defer cancel()
	var tcp, udp net.Conn
	var err error
	if v.Method != "U" {
		tcp, err = c.dial(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tcp.Close() }()
		var id [16]byte
		if err := tcpsignal.Read(tcp, &id); err != nil {
			return err
		}
		if id != v.ID {
			return errors.New("wrong attempt")
		}
	}
	if v.udp() {
		udp, err = c.dial(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = udp.Close() }()
	}
	var wg sync.WaitGroup
	var sess *hp.Session
	if v.udp() {
		wg.Go(func() {
			var err error
			sess, err = hp.Punch(ctx, hp.StreamSignal(udp), hp.Options{Sockets: hp.SocketOptions{LocalAddrs: []netip.Addr{c.local}}})
			if err != nil {
				out.UDP = category(err)
				return
			}
			out.UDPRounds = sess.Result().Rounds
			out.UDP = "ok"
			if !c.probeUDP(ctx, sess, v) {
				out.UDP = "probe_failed"
			}
		})
	}
	if tcp != nil {
		conn, err := c.tcp(ctx, v, tcp, out)
		out.TCP = category(err)
		if conn != nil {
			defer func() { _ = conn.Close() }()
			if !c.probeTCP(ctx, conn, v) {
				out.TCP = "probe_failed"
			}
		}
	}
	wg.Wait()
	if sess != nil {
		_ = sess.Close()
	}
	return nil
}

func (c *config) tcp(ctx context.Context, v trial, sig net.Conn, out *outcome) (net.Conn, error) {
	var last error
	for phase := range v.phases() {
		reachable := c.reachable
		if v.Method == "T0" {
			reachable = phase == 0 && c.role == "b" || phase == 1 && c.role == "a"
		}
		opt := tcppath.AttemptOptions{
			Signal: tcpsignal.New(sig), Limits: v.limits(phase), Policy: v.policy(), Reachable: reachable,
			Local: func(uint16) netip.AddrPort { return netip.AddrPortFrom(c.local, 0) },
			Observe: func(ctx context.Context, n uint16, _ netip.AddrPort, dial tcppath.DialFunc) (func() error, error) {
				tag := v.tag(phase, n)
				var observers pair
				release := func() error {
					observers.close()
					return nil
				}
				for i := uint16(1); i <= 2; i++ {
					raw, err := dial(ctx, netip.AddrPortFrom(c.server.Addr(), c.server.Port()+i))
					if err != nil {
						return release, err
					}
					conn, _, err := c.secure(ctx, raw, false, "coord")
					if err != nil {
						return release, err
					}
					observers[i-1] = conn
					if _, err = conn.Write(tag[:]); err != nil {
						return release, err
					}
				}
				return release, nil
			},
			Authenticate: func(ctx context.Context, n uint16, raw net.Conn) (net.Conn, [32]byte, error) {
				var proof [32]byte
				peer := "a"
				if c.role == "a" {
					peer = "b"
				}
				conn, _, err := c.secure(ctx, raw, c.role == "b", peer)
				if err != nil {
					return nil, proof, err
				}
				state := conn.ConnectionState()
				tag := v.tag(phase, n)
				data, err := state.ExportKeyingMaterial("measurement", tag[:], len(proof))
				copy(proof[:], data)
				return conn, proof, err
			},
		}
		conn, stats, err := tcppath.Attempt(ctx, opt)
		for _, round := range stats {
			out.Rounds = append(out.Rounds, roundReport(round))
		}
		if !errors.Is(err, tcppath.ErrExhausted) {
			return conn, err
		}
		last = err
	}
	return nil, last
}

func (c *config) probeTCP(ctx context.Context, conn net.Conn, v trial) bool {
	if timeshim.Sleep(ctx, timeshim.Or(nil), v.Idle) != nil {
		return false
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false
	}
	if _, err := conn.Write(v.ID[:]); err != nil {
		return false
	}
	var b [16]byte
	_, err := io.ReadFull(conn, b[:])
	return err == nil && b == v.ID
}

func (c *config) probeUDP(ctx context.Context, s *hp.Session, v trial) bool {
	if timeshim.Sleep(ctx, timeshim.Or(nil), v.Idle) != nil {
		return false
	}
	pc := s.FilterResidual(s.PacketConn())
	if err := pc.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false
	}
	dst := s.Result().Path.RemoteAddr
	token := func(role byte) [32]byte { return sha256.Sum256(append(v.ID[:], role)) }
	send, want := token(c.role[0]), token('a'+'b'-c.role[0])
	if _, err := pc.WriteTo(send[:], net.UDPAddrFromAddrPort(dst)); err != nil {
		return false
	}
	var buf [64]byte
	for range 32 {
		n, from, err := pc.ReadFrom(buf[:])
		if err != nil {
			return false
		}
		if netaddr.Unmap(netaddr.AddrPortOf(from)) == dst && bytes.Equal(buf[:n], want[:]) {
			return true
		}
	}
	return false
}
