package portmapper

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
)

// TestListenMulticast hears a datagram on the loopback interface, with two
// listeners sharing the port as two programs would, and none that is sent to
// the host's own address.
func TestListenMulticast(t *testing.T) {
	for _, group := range []netip.AddrPort{netip.AddrPortFrom(announceGroup4, announcePort), netip.AddrPortFrom(ssdpGroup4, ssdpPort)} {
		t.Run(group.String(), func(t *testing.T) {
			var ears [2]net.PacketConn
			for i := range ears {
				pc, err := listenMulticast(loopback, group)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pc.Close() })
				ears[i] = pc
			}
			c := listenLoopback(t)
			rc, err := c.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var serr error
			err = rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, loopback.As4())
			})
			if err != nil || serr != nil {
				t.Fatal(err, serr)
			}
			if _, err := c.WriteToUDPAddrPort([]byte("alone"), netip.AddrPortFrom(loopback, group.Port())); err != nil {
				t.Fatal(err)
			}
			if _, err := c.WriteToUDPAddrPort([]byte("to all"), group); err != nil {
				t.Fatal(err)
			}
			for _, pc := range ears {
				_ = pc.SetReadDeadline(time.Now().Add(testkit.WaitBound(t)))
				b := make([]byte, 64)
				n, from, err := pc.ReadFrom(b)
				if err != nil || string(b[:n]) != "to all" || from.String() != c.LocalAddr().String() {
					t.Fatalf("heard %q from %v, %v", b[:n], from, err)
				}
			}
		})
	}
}
