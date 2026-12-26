package portmapper

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/netmon"
	"github.com/djylb/timeshim"
)

// watchPoll is how often watch looks without being told of a change, for
// systems that do not tell and for sockets that could not be opened.
const watchPoll = time.Minute

var (
	announceGroup4 = netip.AddrFrom4([4]byte{224, 0, 0, 1})
	announceGroup6 = netip.AddrFrom16([16]byte{0: 0xff, 1: 0x02, 15: 0x01}) // ff02::1, all nodes
)

const announcePort = 5350 // PCP and NAT-PMP clients

// earKey names a listening socket.
type earKey struct {
	local netip.Addr
	group netip.AddrPort
}

// ear is a socket that hears announcements.
type ear struct {
	pc   net.PacketConn
	dead chan struct{} // closed when its reader has ended
}

// watch follows this host's addresses and default routes and listens for the
// gateways' announcements where there are leases, until ctx ends. last is the
// state to compare with first, empty when not known.
func (m *Mapper) watch(ctx context.Context, last string) {
	ears := make(map[earKey]ear)
	defer func() {
		for _, e := range ears {
			_ = e.pc.Close()
		}
	}()
	away := false
	netmon.Watch(ctx, netmon.WatchOptions{Clock: m.clk, Kick: m.rewatch, Subscribe: m.subscribe, Poll: watchPoll}, func(c netmon.Check) time.Time {
		switch state := m.hostState(); {
		case state == "":
			away = true // nobody to ask
		case c.First && last == "":
			last = state
		case state != last || away:
			last, away = state, false
			m.forgetGateways()
			m.notice(netip.Addr{})
		}
		timeshim.Wake(m.clk) // a machine that wakes up finds its network again
		m.tendEars(ears)
		return time.Time{}
	})
}

// tendEars listens at the addresses the leases use, and only there.
func (m *Mapper) tendEars(ears map[earKey]ear) {
	want := make(map[earKey]func(netip.Addr, []byte))
	m.mu.Lock()
	for l := range m.leases {
		if local := l.Claim().Local; local.Is4() {
			want[earKey{local, netip.AddrPortFrom(announceGroup4, announcePort)}] = m.announced
			want[earKey{local, netip.AddrPortFrom(ssdpGroup4, ssdpPort)}] = m.advertised
		} else {
			want[earKey{local, netip.AddrPortFrom(announceGroup6, announcePort)}] = m.announced
			want[earKey{local, netip.AddrPortFrom(ssdpGroup6, ssdpPort)}] = m.advertised
		}
	}
	m.mu.Unlock()
	for key, e := range ears {
		select {
		case <-e.dead:
		default:
			if want[key] != nil {
				continue
			}
		}
		_ = e.pc.Close()
		delete(ears, key)
	}
	for key, handle := range want {
		if _, ok := ears[key]; ok {
			continue
		}
		pc, err := m.listen(key.local, key.group)
		if err != nil {
			continue // taken, not permitted, or the address is gone: do without
		}
		e := ear{pc, make(chan struct{})}
		if !m.g.Go("portmap.listen", func(context.Context) {
			defer close(e.dead)
			hear(pc, handle)
		}) {
			_ = pc.Close()
			return
		}
		ears[key] = e
	}
}

// hear passes on what arrives until the socket is closed or breaks.
func hear(pc net.PacketConn, handle func(netip.Addr, []byte)) {
	buf := make([]byte, readBufSize)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if life.Safe("portmap.listen", func() { handle(netaddr.Unmap(netaddr.AddrPortOf(from)).Addr(), buf[:n]) }) != nil {
			return
		}
	}
}

// leasesChanged tells watch to look at the leases again.
func (m *Mapper) leasesChanged() {
	select {
	case m.rewatch <- struct{}{}:
	default:
	}
}

// systemHostState describes how this host is connected: its default routes
// and the IPv4 addresses on their interfaces. It is empty without any, or when
// the system does not tell.
func systemHostState() string {
	routes, err := netmon.DefaultRoutes()
	if err != nil || len(routes) == 0 {
		return ""
	}
	var parts []string
	used := make(map[int]bool)
	for _, r := range routes {
		used[r.InterfaceIndex] = true
		parts = append(parts, fmt.Sprintf("%v via %v %d", r.IPv6, r.Gateway, r.InterfaceIndex))
	}
	addrs, err := netmon.Addresses(nil)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if used[a.InterfaceIndex] && a.Prefix.Addr().Unmap().Is4() {
			parts = append(parts, fmt.Sprintf("%v on %d", a.Prefix, a.InterfaceIndex))
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "\n")
}
