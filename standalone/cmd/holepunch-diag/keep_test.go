package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/portkeep"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/life"
)

func TestDescribe(t *testing.T) {
	at := netip.MustParseAddrPort("192.0.2.1:7000")
	s := portkeep.State{
		Outside: at, Local: at, Observer: "stun.example:3478", Generation: 2,
		Reachable: protocol.TriFalse, Fixed: protocol.TriTrue, RouterErr: errors.New("no gateway"),
	}
	const want = `outside=192.0.2.1:7000 reachable=false fixed=true generation=2 local=192.0.2.1:7000 observer=stun.example:3478 router-error="no gateway"`
	if got := describe(s); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestKeepFlags(t *testing.T) {
	for _, args := range [][]string{{"-network", "sctp"}, {"-local", "nowhere"}} {
		if err := runKeep(args); err == nil {
			t.Errorf("keep %v: accepted", args)
		}
	}
	for _, args := range [][]string{{"-listen", "nowhere"}, {"-public", "nobody"}} {
		if err := runChecker(args); err == nil {
			t.Errorf("checker %v: accepted", args)
		}
	}
}

// TestCheckerDefaultAddress serves on the default address, on a free port.
func TestCheckerDefaultAddress(t *testing.T) {
	at := netip.AddrPortFrom(netip.MustParseAddrPort(defaultChecker).Addr(), 0)
	ctx, cancel := context.WithCancel(t.Context())
	r, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- serveChecker(ctx, w, at.String(), &portkeep.Checker{Network: holepunch.SystemNetwork()})
		_ = w.Close()
	}()
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil {
		t.Fatalf("not served: %v, %v", err, <-done)
	}
	served, err := netip.ParseAddrPort(strings.TrimSpace(line[strings.LastIndexByte(line, ' '):]))
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), served.Port()).String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestVisitorAnswers: a visitor gets one line, and the line of another
// holepunch-diag no answer, or the two would go on forever.
func TestVisitorAnswers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := life.New(ctx)
	loopback := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)
	silent, err := net.ListenPacket("udp4", loopback.String()) // an observer that never answers
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	port, err := keepUDP(ctx, g, portkeep.Config{Network: holepunch.SystemNetwork(), Local: loopback, Observers: []string{silent.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := port.State()
	visitor, err := net.Dial("udp4", s.Local.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = visitor.Close() }()
	// The answer to the second is the first that comes.
	for _, msg := range []string{greeting + "you are somebody", "hello"} {
		if _, err := visitor.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 100)
	n, err := visitor.Read(b)
	if want := greeting + "you are " + visitor.LocalAddr().String() + "\n"; err != nil || string(b[:n]) != want {
		t.Fatalf("answer %q, %v, want %q", b[:n], err, want)
	}
	cancel()
	if err := errors.Join(port.Close(), g.Close(time.Minute)); err != nil {
		t.Fatal(err)
	}
}
