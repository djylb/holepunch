// Package tcpnat tests mapping and simultaneous open across two Linux NAT gateways.
// Run run.sh to create the isolated fixture. Ordinary go test runs skip it.
package tcpnat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/tcppath"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func closeChecked(t *testing.T, c io.Closer) {
	t.Helper()
	if err := c.Close(); err != nil {
		t.Error(err)
	}
}

func endpoint(key string) netip.AddrPort {
	return netip.MustParseAddrPort(os.Getenv("TCPNAT_" + key))
}

func address(a net.Addr) netip.AddrPort {
	ap := a.(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func TestMappedTCP(t *testing.T) {
	role := os.Getenv("TCPNAT_ROLE")
	switch role {
	case "":
		t.Skip("opt in with e2e/tcpnat/run.sh")
	case "coord", "active", "passive":
	default:
		t.Fatal("unknown tcpnat role")
	}

	// Refuse to bind or dial from outside the assigned namespace.
	self, err := os.Stat("/proc/self/ns/net")
	check(t, err)
	assigned, err := os.Stat("/run/netns/" + role)
	check(t, err)
	switchNS, err := os.Stat("/proc/1/ns/net")
	check(t, err)
	if !os.SameFile(self, assigned) || os.SameFile(self, switchNS) {
		t.Fatal("wrong network namespace")
	}

	limit := 12 * time.Second
	if os.Getenv("TCPNAT_RELEASE") != "" {
		limit = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	if role == "coord" {
		coordinate(t, ctx)
		return
	}
	mode := tcppath.Active
	if role == "passive" {
		mode = tcppath.Passive
	}
	c := connect(t, ctx, role, mode)
	cancel()
	check(t, c.SetDeadline(time.Now().Add(4*time.Second)))
	transfer(t, c, mode)
	t.Logf("%s %v to %v: authenticated, signaling gone, bidirectional transfer and EOF", role, c.LocalAddr(), c.RemoteAddr())
}

// Each private FIFO carries a fresh ticket, an optional timing probe and
// this peer's introduction. Observations never carry signaling or business data.
type ticket struct {
	Observation [32]byte
	Send, Want  [32]byte
}

func coordinate(t *testing.T, ctx context.Context) {
	t.Helper()
	var calls int
	host, err := coord.NewHost(ctx, coord.HostConfig{
		NoObserver: true,
		Policy: holepunch.PolicyFuncs{Pair: func(_ context.Context, a, b holepunch.PeerID) error {
			calls++
			if string(a) != "active" || string(b) != "passive" {
				return holepunch.ErrDenied
			}
			return nil
		}},
	})
	check(t, err)
	defer closeChecked(t, host)

	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(endpoint("OBSERVER")))
	check(t, err)
	defer closeChecked(t, ln)
	deadline, _ := ctx.Deadline()
	check(t, ln.SetDeadline(deadline))

	var tickets [2]ticket
	for i := range tickets {
		_, _ = rand.Read(tickets[i].Observation[:])
		_, _ = rand.Read(tickets[i].Send[:])
	}
	var peers [2]coord.TCPPeer
	var signals [2]*os.File
	wan := [...]netip.AddrPort{endpoint("ACTIVE_WAN"), endpoint("PASSIVE_WAN")}
	for i, role := range [...]string{"active", "passive"} {
		// Issuing tickets sequentially also synchronizes accept with each dial.
		s, err := os.OpenFile("/run/"+role, os.O_WRONLY, 0)
		check(t, err)
		t.Cleanup(func() { closeChecked(t, s) })
		signals[i] = s
		tickets[i].Want = tickets[1-i].Send
		check(t, binary.Write(s, binary.BigEndian, tickets[i]))

		c, err := ln.AcceptTCP()
		check(t, err)
		t.Cleanup(func() { closeChecked(t, c) })
		check(t, c.SetDeadline(deadline))
		check(t, expect(c, tickets[i].Observation[:]))
		if got := address(c.RemoteAddr()); got != wan[i] {
			t.Fatalf("%s observed %v, want %v", role, got, wan[i])
		}
		peers[i] = coord.TCPPeer{ID: holepunch.PeerID(role), Conn: c}
	}

	a, b, err := host.IntroduceTCP(ctx, peers[0], peers[1])
	check(t, err)
	if calls != 1 || len(host.Diagnose().Bound) != 0 {
		t.Fatal("expected one authorized pair and no UDP observers")
	}
	var wire [2][]byte
	for i, intro := range [...]coord.TCPIntroduction{a, b} {
		if intro.Remote != wan[1-i] {
			t.Fatalf("incorrect introduction for %s: %v", peers[i].ID, intro.Remote)
		}
		wire[i], err = intro.Remote.MarshalBinary()
		check(t, err)
	}
	introduce(t, ctx, signals, wire)
	for _, p := range peers {
		// Each peer writes this marker after verifying the direct connection.
		check(t, expect(p.Conn, []byte{1}))
		checkEOF(t, p.Conn)
	}
	t.Logf("authorized observed sources %v and %v, both observations released", b.Remote, a.Remote)
}

type attempt struct {
	signal        *os.File
	obs           net.Conn
	local, remote netip.AddrPort
	ticket        ticket
	releases      int
	delay         time.Duration
	dialing       bool
}

func (p *attempt) exchange(ctx context.Context, local netip.AddrPort, dial tcppath.DialFunc) (netip.AddrPort, func() error, error) {
	var candidate netip.AddrPort
	c, err := dial(ctx, endpoint("OBSERVER"))
	if err != nil {
		return candidate, nil, err
	}
	p.obs = c
	// Leave the raw socket to Connect. The host checks for EOF independently.
	release := func() error {
		p.releases++
		return nil
	}
	if local != p.local || address(c.LocalAddr()) != local {
		return candidate, release, errors.New("observation source differs from dedicated port")
	}
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return candidate, release, err
	}
	if _, err := c.Write(p.ticket.Observation[:]); err != nil {
		return candidate, release, err
	}
	if p.delay > 0 {
		if err := p.pong(ctx); err != nil {
			return candidate, release, err
		}
	}
	var wire [6]byte // IPv4 AddrPort
	if _, err := io.ReadFull(p.signal, wire[:]); err != nil {
		return candidate, release, err
	}
	if err := candidate.UnmarshalBinary(wire[:]); err != nil {
		return candidate, release, err
	}
	if candidate != p.remote {
		return candidate, release, fmt.Errorf("unexpected candidate %v", candidate)
	}
	p.dialing = true
	return candidate, release, nil
}

func (p *attempt) authenticate(_ context.Context, c net.Conn) (net.Conn, error) {
	p.dialing = false
	if address(c.LocalAddr()) != p.local || address(c.RemoteAddr()) != p.remote {
		return nil, fmt.Errorf("unexpected direct path %v to %v", c.LocalAddr(), c.RemoteAddr())
	}
	if _, err := c.Write(p.ticket.Send[:]); err != nil {
		return nil, err
	}
	if err := expect(c, p.ticket.Want[:]); err != nil {
		return nil, fmt.Errorf("peer authentication: %w", err)
	}
	if _, err := p.obs.Write([]byte{1}); err != nil {
		return nil, err
	}
	return c, nil
}

func connect(t *testing.T, ctx context.Context, role string, mode tcppath.Mode) *net.TCPConn {
	t.Helper()
	s, err := os.Open("/run/" + role)
	check(t, err)
	defer closeChecked(t, s)
	deadline, _ := ctx.Deadline()
	check(t, s.SetReadDeadline(deadline))
	p := attempt{
		signal: s, local: endpoint("ACTIVE"), remote: endpoint("PASSIVE_WAN"),
		delay: controlDelay(t, strings.ToUpper(role)),
	}
	if mode == tcppath.Passive {
		p.local, p.remote = endpoint("PASSIVE"), endpoint("ACTIVE_WAN")
	}
	if os.Getenv("TCPNAT_MODE") != "mapped" {
		mode = tcppath.Simultaneous
	}
	check(t, binary.Read(s, binary.BigEndian, &p.ticket))
	conn, err := tcppath.Connect(ctx, tcppath.Options{
		Local: p.local, Mode: mode, Exchange: p.exchange, Authenticate: p.authenticate,
	})
	// Only ordinary dial failures after a verified introduction qualify
	// as misses. A broken exchange or authentication must stay visible.
	if p.dialing && p.releases == 1 &&
		(errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, context.DeadlineExceeded)) {
		t.Fatalf("%s direct miss: %v", role, err)
	}
	check(t, err)
	t.Cleanup(func() { closeChecked(t, conn) })
	if p.releases != 1 {
		t.Fatalf("%s releases = %d", role, p.releases)
	}
	check(t, expect(s, []byte("!")))
	checkEOF(t, s)
	return conn.(*net.TCPConn)
}

func expect(r io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil {
		return err
	}
	if !bytes.Equal(got, want) {
		return errors.New("unexpected payload")
	}
	return nil
}

func checkEOF(t *testing.T, r io.Reader) {
	t.Helper()
	var b [1]byte
	if n, err := r.Read(b[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %d bytes, %v", n, err)
	}
}

func transfer(t *testing.T, c *net.TCPConn, mode tcppath.Mode) {
	t.Helper()
	var data [32 << 10]byte
	if mode == tcppath.Active {
		_, _ = rand.Read(data[:])
		_, err := c.Write(data[:])
		check(t, err)
		check(t, c.CloseWrite())
	} else {
		_, err := io.ReadFull(c, data[:])
		check(t, err)
		checkEOF(t, c)
	}
	for i := range data {
		data[i] ^= 0xff
	}
	if mode == tcppath.Passive {
		_, err := c.Write(data[:])
		check(t, err)
		check(t, c.CloseWrite())
	} else {
		check(t, expect(c, data[:]))
		checkEOF(t, c)
	}
}
