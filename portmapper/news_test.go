package portmapper

import (
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

var newsStart = time.Unix(1_700_000_000, 0)

func TestEpochFollows(t *testing.T) {
	for _, tc := range []struct {
		name         string
		from, to     uint32
		passed       time.Duration
		wantFollowed bool
	}{
		{"same second", 100, 100, 0, true},
		{"reordered answers", 100, 99, 0, true},
		{"went back", 100, 98, 0, false},
		{"restarted", 90000, 30, time.Minute, false},
		{"in step", 100, 3700, time.Hour, true},
		{"a slow clock", 100, 3500, time.Hour, true},
		{"restarted and long ago", 100, 1800, time.Hour, false},
		{"too far ahead", 100, 8000, time.Hour, false},
		{"stands still", 100, 100, time.Hour, false},
	} {
		e := epoch{newsStart, tc.from}
		if got := e.follows(epoch{newsStart.Add(tc.passed), tc.to}); got != tc.wantFollowed {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// TestDamper: the first check comes at once, and a day of messages causes few.
func TestDamper(t *testing.T) {
	var d damper
	now := newsStart
	checks := map[time.Time]bool{}
	for ; now.Before(newsStart.Add(24 * time.Hour)); now = now.Add(time.Second) {
		at := d.next(now, noticeGap)
		if at.Before(now) || at.Sub(now) > noticeGapMax {
			t.Fatalf("after %v: check in %v", now.Sub(newsStart), at.Sub(now))
		}
		checks[at] = true
	}
	if !checks[newsStart] || !checks[newsStart.Add(time.Minute)] || len(checks) > 32 {
		t.Fatalf("%d checks in a day", len(checks))
	}
	now = now.Add(3 * noticeGapMax)
	if at := d.next(now, noticeGap); !at.Equal(now) || d.gap != noticeGap {
		t.Fatalf("after a quiet time: in %v, gap %v", at.Sub(now), d.gap)
	}
}

// noticed tells whether a check of the lease is due, and withdraws it.
func noticed(l *Lease) bool { return !l.check(true).IsZero() }

func natpmpAnnouncement(seconds uint32, external netip.Addr) []byte {
	b := []byte{0, 128, 0, 0, byte(seconds >> 24), byte(seconds >> 16), byte(seconds >> 8), byte(seconds)}
	return append(b, external.AsSlice()...)
}

func pcpAnnouncement(seconds uint32) []byte {
	b := make([]byte, pcpHeaderLen)
	b[0], b[1] = pcpVersion, pcpOpReply
	copy(b[8:], natpmpAnnouncement(seconds, gwFirst)[4:8])
	return b
}

// newsLease returns a lease whose renewal goroutine does not run, so that a
// test sees every notice.
func newsLease(t *testing.T, methods ...protocol.PortMapMethod) (*testMapper, *Lease) {
	t.Helper()
	gw, igd := newFakeGW(t), newFakeIGD(t, svcIGD1)
	fc := timeshim.NewFake(newsStart)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, igd: igd, clk: fc})
	l, err := m.Open(t.Context(), web(false, methods...))
	if err != nil {
		t.Fatal(err)
	}
	l.cancel()
	<-l.done
	return m, l
}

func TestAnnounced(t *testing.T) {
	other := netip.MustParseAddr("192.0.2.66")
	for _, tc := range []struct {
		name string
		from netip.Addr
		msg  []byte
		want bool
	}{
		{"restart", loopback, natpmpAnnouncement(3, gwFirst), true},
		{"new address", loopback, natpmpAnnouncement(1234, other), true},
		{"nothing new", loopback, natpmpAnnouncement(1234, gwFirst), false},
		{"PCP, never heard before", loopback, pcpAnnouncement(1234), true},
		{"another host", other, natpmpAnnouncement(3, gwFirst), false},
		{"short", loopback, natpmpAnnouncement(3, gwFirst)[:8], false},
		{"empty", loopback, nil, false},
		{"a request", loopback, []byte{0, 0}, false},
		{"answer to a mapping", loopback, append([]byte{0, 129}, natpmpAnnouncement(3, gwFirst)[2:]...), false},
		{"error", loopback, append([]byte{0, 128, 0, 3}, natpmpAnnouncement(3, gwFirst)[4:]...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, l := newsLease(t, protocol.PortMapNATPMP)
			m.announced(tc.from, tc.msg)
			if got := noticed(l); got != tc.want {
				t.Errorf("noticed = %v", got)
			}
			if info, _ := l.Info(); !info.External.IsValid() {
				t.Error("an announcement alone lost the opening")
			}
		})
	}
}

func ssdpNotify(nts, nt, boot, location string) []byte {
	return []byte("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: " + nt + "\r\nNTS: " + nts + "\r\nBOOTID.UPNP.ORG: " + boot +
		"\r\nLOCATION: " + location + "\r\nUSN: uuid:fake::" + nt + "\r\n\r\n")
}

func TestAdvertised(t *testing.T) {
	const igd, loc = "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "http://127.0.0.1:1/x.xml"
	other := netip.MustParseAddr("192.0.2.66")
	for _, tc := range []struct {
		name string
		from netip.Addr
		msg  []byte
		want bool
	}{
		{"same boot", loopback, ssdpNotify("ssdp:alive", igd, "7", loc), false},
		{"another boot", loopback, ssdpNotify("ssdp:alive", igd, "8", loc), true},
		{"another place", loopback, ssdpNotify("ssdp:alive", igd, "7", "http://127.0.0.1:2/x.xml"), true},
		{"goodbye", loopback, ssdpNotify("ssdp:byebye", igd, "7", loc), true},
		{"another device", loopback, ssdpNotify("ssdp:byebye", "urn:schemas-upnp-org:device:MediaServer:1", "7", loc), false},
		{"another host", other, ssdpNotify("ssdp:byebye", igd, "7", loc), false},
		{"garbage", loopback, []byte("NOTIFY\r\n"), false},
		{"a search", loopback, []byte("M-SEARCH * HTTP/1.1\r\nNT: " + igd + "\r\nNTS: ssdp:byebye\r\n\r\n"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, l := newsLease(t, protocol.PortMapUPnP)
			m.booted(loopback, "7  "+loc)
			noticed(l) // the fake's own answer had another mark
			m.news.dampers = nil
			m.advertised(tc.from, tc.msg)
			if got := noticed(l); got != tc.want {
				t.Errorf("noticed = %v", got)
			}
		})
	}
}

// TestRestartNoticed: one answer of a gateway that restarted, to whatever
// request, has every opening there made again, some time apart, with the
// epoch that says so read from the answer.
func TestRestartNoticed(t *testing.T) {
	for _, method := range preference[:2] {
		t.Run(string(method), func(t *testing.T) {
			gw := newFakeGW(t)
			fc := timeshim.NewFake(newsStart)
			m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: fc})
			const leases = 4
			for i := range leases {
				req := web(false, method)
				req.Internal = netip.AddrPortFrom(loopback, uint16(80+i))
				if _, err := m.Open(t.Context(), req); err != nil {
					t.Fatal(err)
				}
			}
			fc.Advance(time.Minute)
			gw.restart()
			if _, _, err := m.probe(t.Context(), route{loopback, loopback}, target{addr: loopback}, nil, preference[:2]); err != nil {
				t.Fatal(err)
			}
			if method == protocol.PortMapPCP {
				if c := gw.counts(); c.pcpCreates != leases {
					t.Fatalf("%+v before the clock moved", c)
				}
			}
			passes(t, fc, (leases-1)*checkSpread, "every opening made again", func() bool { return gw.active() == leases })
		})
	}
}

// TestCheckRetried: a gateway that is still starting when it is noticed is
// asked again soon, not at a quarter of the lease.
func TestCheckRetried(t *testing.T) {
	gw := newFakeGW(t)
	fc := timeshim.NewFake(newsStart)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{gw: gw, clk: fc})
	req := web(false, protocol.PortMapNATPMP)
	req.Policy.LeaseSeconds = 3600
	if _, err := m.Open(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	gw.restart()
	gw.set(func(f *fakeGW) { f.natResult = 3 })
	m.notice(loopback)
	for _, want := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute} {
		testkit.WaitFor(t, "a retry", func() bool {
			next, ok := fc.Next()
			if ok && next.Sub(fc.Now()) == want {
				return true
			}
			fc.Advance(0) // the check itself
			return false
		})
		fc.Advance(want)
	}
	gw.set(func(f *fakeGW) { f.natResult = 0 })
	testkit.WaitFor(t, "the opening made again", func() bool {
		if gw.active() == 1 {
			return true
		}
		fc.AdvanceToNext()
		return false
	})
}

// TestUPnPControlMoved: a device that answers at another URL after a restart
// is found again by the renewal that fails.
func TestUPnPControlMoved(t *testing.T) {
	igd := newFakeIGD(t, svcIGD1)
	fc := timeshim.NewFake(newsStart)
	m := newTestMapper(t, Config{AttemptTimeout: testkit.WaitBound(t)}, testEnv{igd: igd, clk: fc})
	l, err := m.Open(t.Context(), web(true, protocol.PortMapUPnP))
	if err != nil {
		t.Fatal(err)
	}
	first, changed := l.Info()
	igd.set(func(f *fakeIGD) { f.control = "/upnp/control"; clear(f.active) })
	waitPending(t, fc)
	fc.AdvanceToNext()
	testkit.WaitFor(t, "the mapping made again", func() bool { _, _, _, n := igd.counts(); return n == 1 })
	waitPending(t, fc)
	select {
	case <-changed:
		t.Error("reported as a change")
	default:
	}
	if info, _ := l.Info(); info != first {
		t.Errorf("Info() = %+v, want %+v", info, first)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
