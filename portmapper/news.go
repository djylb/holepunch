package portmapper

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// What the Mapper learns about restarts of its gateways, from the answers to
// its own requests and from announcements. Either way the leases only confirm
// their openings: nothing is taken for lost because somebody said so. How
// often they do that is bounded for each gateway, whoever sends how much.

const (
	noticeGap    = time.Minute     // between the first two checks of a gateway's openings
	moveGap      = 5 * time.Second // the same after changes of this host, which come in bursts
	noticeGapMax = time.Hour
	checkSpread  = 100 * time.Millisecond // per lease that is checked at the same time
	maxSpread    = 5 * time.Second
	maxGateways  = 64 // remembered
)

// news is what is known of the gateways. The lock is a leaf.
type news struct {
	mu      sync.Mutex
	epochs  map[epochKey]epoch
	boots   map[netip.Addr]string // of UPnP devices, see ssdpBoot
	dampers map[netip.Addr]*damper
}

// epochKey names a clock: a gateway may answer PCP and NAT-PMP with two.
type epochKey struct {
	server  netip.Addr
	version byte
}

// epoch is a gateway's seconds since it lost its mappings, and when it said so.
type epoch struct {
	at      time.Time
	seconds uint32
}

// parseEpoch reads the epoch of a PCP or NAT-PMP message that reports a
// success. Some servers leave it out of their errors.
func parseEpoch(b []byte) (version byte, seconds uint32, ok bool) {
	switch {
	case len(b) >= pcpHeaderLen && b[0] == pcpVersion && b[1]&pcpOpReply != 0 && b[3] == 0:
		return pcpVersion, binary.BigEndian.Uint32(b[8:]), true
	case len(b) >= natpmpExtRespLen && b[0] == natpmpVersion && b[1] >= natpmpOpReply && b[2] == 0 && b[3] == 0:
		return natpmpVersion, binary.BigEndian.Uint32(b[4:]), true
	}
	return 0, 0, false
}

// follows reports whether next can come from the clock that showed e, by the
// rule of RFC 6887, section 8.5, which holds for NAT-PMP's clock as well.
func (e epoch) follows(next epoch) bool {
	server := int64(next.seconds) - int64(e.seconds)
	client := int64(next.at.Sub(e.at) / time.Second)
	return server >= -1 && client+2 >= server-server/16 && server+2 >= client-client/16
}

// answered records the epoch in a gateway's answer.
func (m *Mapper) answered(from netip.Addr, b []byte) {
	version, seconds, ok := parseEpoch(b)
	if !ok {
		return
	}
	key, now := epochKey{from, version}, epoch{m.clk.Now(), seconds}
	n := &m.news
	n.mu.Lock()
	last, known := n.epochs[key]
	if n.epochs == nil || !known && len(n.epochs) >= maxGateways {
		n.epochs = make(map[epochKey]epoch)
	}
	n.epochs[key] = now
	n.mu.Unlock()
	if known && !last.follows(now) {
		m.notice(from)
	}
}

// announced handles an announcement on port 5350 of what may be a gateway in
// use: PCP's ANNOUNCE or NAT-PMP's external address. It is compared with
// what the gateway's answers said and not recorded, as anybody can send it.
func (m *Mapper) announced(from netip.Addr, b []byte) {
	version, seconds, ok := parseEpoch(b)
	if !ok || b[1]&^pcpOpReply != 0 || !m.uses(from, netip.Addr{}) {
		return
	}
	n := &m.news
	n.mu.Lock()
	last, known := n.epochs[epochKey{from, version}]
	n.mu.Unlock()
	fresh := !known || !last.follows(epoch{m.clk.Now(), seconds})
	if version == natpmpVersion && !fresh {
		fresh = m.uses(from, netip.AddrFrom4([4]byte(b[8:12])))
	}
	if fresh {
		m.notice(from)
	}
}

// booted records the boot mark of a UPnP device.
func (m *Mapper) booted(device netip.Addr, mark string) {
	n := &m.news
	n.mu.Lock()
	last, known := n.boots[device]
	if n.boots == nil || !known && len(n.boots) >= maxGateways {
		n.boots = make(map[netip.Addr]string)
	}
	n.boots[device] = mark
	n.mu.Unlock()
	if known && last != mark {
		m.notice(device)
	}
}

// advertised handles an SSDP advertisement of what may be a gateway in use.
func (m *Mapper) advertised(from netip.Addr, b []byte) {
	if !m.uses(from, netip.Addr{}) {
		return
	}
	switch mark, bye, ok := parseSSDPNotify(b); {
	case !ok:
	case bye:
		m.notice(from)
	default:
		m.booted(from, mark)
	}
}

// uses reports whether a lease has its opening at the gateway or, for a valid
// external address, whether one there has another external address.
func (m *Mapper) uses(gateway, external netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for l := range m.leases {
		if l.at(gateway) && (!external.IsValid() || l.elsewhere(external)) {
			return true
		}
	}
	return false
}

func (l *Lease) at(gateway netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return gateway.IsValid() && slices.Contains(l.hosts[:], gateway)
}

func (l *Lease) elsewhere(external netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	have := l.info.External.Addr()
	return have.Is4() && have != external
}

// notice has the leases at the gateway confirm their openings soon, and all
// leases when the gateway is invalid: then it is this host that changed.
func (m *Mapper) notice(gateway netip.Addr) {
	m.mu.Lock()
	leases := make([]*Lease, 0, len(m.leases))
	for l := range m.leases {
		if !gateway.IsValid() || l.at(gateway) {
			leases = append(leases, l)
		}
	}
	m.mu.Unlock()
	if len(leases) == 0 {
		return
	}
	now := m.clk.Now()
	n := &m.news
	n.mu.Lock()
	d := n.dampers[gateway]
	if d == nil {
		if n.dampers == nil || len(n.dampers) >= maxGateways {
			n.dampers = make(map[netip.Addr]*damper)
		}
		d = new(damper)
		n.dampers[gateway] = d
	}
	gap := noticeGap
	if !gateway.IsValid() {
		gap = moveGap
	}
	at := d.next(now, gap)
	n.mu.Unlock()
	for _, l := range leases {
		if l.to.stay && !gateway.IsValid() {
			l.depart()
			continue
		}
		l.checkBy(at.Add(spread(len(leases))))
	}
}

// spread returns a random delay for one of n leases that would ask at the
// same time.
func spread(n int) time.Duration {
	return rand.N(min(time.Duration(max(n-1, 0))*checkSpread, maxSpread) + 1)
}

// spread is for all leases of the Mapper.
func (m *Mapper) spread() time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return spread(len(m.leases))
}

// damper spaces checks: the first comes at once and each further one after
// twice the gap of the one before, until it has been quiet for that long.
type damper struct {
	last time.Time // the last check allowed, which may lie ahead
	gap  time.Duration
}

// next returns when to check because of something that happened now.
func (d *damper) next(now time.Time, first time.Duration) time.Time {
	if d.last.After(now) {
		return d.last // it will see this too
	}
	if d.gap == 0 || now.Sub(d.last) >= 2*d.gap {
		d.last, d.gap = now, first
		return now
	}
	at := d.last.Add(d.gap)
	if at.Before(now) {
		at = now
	}
	d.last, d.gap = at, min(2*d.gap, noticeGapMax)
	return at
}
