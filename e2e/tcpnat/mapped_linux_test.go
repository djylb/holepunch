// Package tcpnat tests mapping and simultaneous open across two Linux NAT gateways.
// Run run.sh to create the isolated fixture. The network fixture requires an explicit role.
package tcpnat

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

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
		// Ordinary go test checks the same policy table used by the isolated runner.
		for _, tc := range []struct {
			name           string
			listen, redial bool
		}{
			{"immediate", false, false}, {"listen", true, false}, {"redial", false, true}, {"both", true, true},
		} {
			t.Setenv("TCPNAT_RELEASE", tc.name)
			_, p := settings()
			if p.DisableListener == tc.listen || (p.Redials >= 0) != tc.redial {
				t.Fatal(tc.name, p)
			}
		}
		return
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
