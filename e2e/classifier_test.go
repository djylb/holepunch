package e2e

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/stun"
)

// Cells of situations measured on real networks:
//
//   - classify/…, bgclassify/…: one side sits behind an outbound protocol
//     classifier that cuts a flow after five datagrams unless one of them
//     was a STUN message. STUN openers let the punched flow carry traffic past that cutoff.
//   - pathdep/…, stun/…: NATs that map the server's address apart from
//     every other destination (a nattest.Route of their own), so natprobe
//     sees a mapping the peer never does. Two rounds without contact make
//     the planner treat the sides as endpoint dependent; a STUN
//     server outside the split shows the other mapping, which the peer
//     then aims at and which marks the side path dependent from the first
//     round.

// classified adds the protocol classifier to a profile.
func classified(f func() nattest.NATConfig) func() nattest.NATConfig {
	return func() nattest.NATConfig {
		c := f()
		c.Classifier = &nattest.Classifier{}
		return c
	}
}

// pathSplit is a profile whose NAT maps the server's addresses apart, by
// its own rules.
func pathSplit(w *world, f func() nattest.NATConfig) nattest.NATConfig {
	c := f()
	c.Routes = append(c.Routes, nattest.Route{Dst: hostPrefixes(w.server.Addrs()...), Mapping: c.Mapping, Filtering: c.Filtering, PortAlloc: c.PortAlloc})
	return c
}

// hostPrefixes are the host prefixes of addresses.
func hostPrefixes(as ...netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range as {
		if a.IsValid() {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// splitPair builds two sides, each behind its profile, path-split where
// split says so.
func splitPair(a, b func() nattest.NATConfig, split [2]bool) func(*world) [2]*side {
	return func(w *world) [2]*side {
		var out [2]*side
		for i, f := range [2]func() nattest.NATConfig{a, b} {
			c := f()
			if split[i] {
				c = pathSplit(w, f)
			}
			out[i] = w.behind([]nattest.NATConfig{c})
		}
		return out
	}
}

// pathDepWorld gives the no-contact escalation room: two rounds without
// contact, then the rungs of the new ladder.
func pathDepWorld(wc *worldConfig) {
	wc.timeouts = e2eTimeouts()
	wc.timeouts.MaxRounds = 4
	wc.timeouts.HandshakeTimeoutMs = 12000
}

// classifierCells are the protocol-classifier and path-dependent cells.
func classifierCells() []*cell {
	prc, seq, rnd := profPRC, profSYMSEQ, profSYMRND
	out := []*cell{
		{name: "classify/PRC+CLS-SYMSEQ", group: "classify", class: classShould, maxMedianRound: 2,
			build: single(classified(prc), seq), reportOnly: true, check: checkClassifiedFlow},
		{name: "classify/SYMSEQ+CLS-PRC", group: "classify", class: classShould, maxMedianRound: 2,
			build: single(classified(seq), prc), reportOnly: true, check: checkClassifiedFlow},
		{name: "classify/PRC-PRC+CLS", group: "classify", class: classMust,
			build: single(prc, classified(prc)), reportOnly: true, check: checkClassifiedFlow},
		{name: "bgclassify/PRC+CLS-SYMRND", group: "bgclassify", class: classModel, hard: [2]bool{false, true},
			build: single(classified(prc), rnd), session: background, plannedModel: true, reportOnly: true, check: checkClassifiedFlow},
	}
	// Path-dependent mapping: the summary's endpoints are no path the peer
	// can use, so the first two easy rounds find nothing and the third
	// pairs fresh sockets. Degraded: the two lost rounds are the
	// price, gated on the should thresholds with their time added.
	lost := 1800*time.Millisecond + 2*ctlHigh
	out = append(out,
		&cell{name: "pathdep/PRCSPLIT-PRCSPLIT", group: "pathdep", class: classDegraded, base: classShould, maxMedianRound: 3,
			world: pathDepWorld, build: splitPair(prc, prc, [2]bool{true, true}), extraTime: lost},
		&cell{name: "pathdep/PRCSPLIT-PRC", group: "pathdep", class: classDegraded, base: classShould, maxMedianRound: 3,
			world: pathDepWorld, build: splitPair(prc, prc, [2]bool{true, false}), extraTime: lost},
		// With a STUN server outside the split the client reports the
		// other mapping: the side is path dependent from the summary on,
		// and the peer aims at the STUN mapping in the first round.
		&cell{name: "stun/PRCSPLIT-PRC", group: "stun", class: classShould, maxMedianRound: 1,
			world: func(wc *worldConfig) { pathDepWorld(wc); wc.stun = true }, build: splitPair(prc, prc, [2]bool{true, false})},
	)
	return out
}

// sustainedDatagrams is how many datagrams checkClassifiedFlow sends each way;
// the classifier would cut a flow after its fifth.
const sustainedDatagrams = 40

// checkClassifiedFlow checks that a punched flow remains open past the STUN check.
func checkClassifiedFlow(cr *cellRun) error {
	if !cr.m.OK {
		return nil
	}
	r := cr.r
	for from := range 2 {
		to := 1 - from
		src, dst := r.out[from].handed, r.out[to].handed
		if src == nil || dst == nil {
			return fmt.Errorf("%s: no handed-over socket", roles[from])
		}
		peer := r.out[from].sess.Result().Path.RemoteAddr
		for k := range sustainedDatagrams {
			msg := fmt.Appendf(nil, "sustained %d", k)
			if _, err := src.WriteToUDPAddrPort(msg, peer); err != nil {
				return fmt.Errorf("%s: write %d: %w", roles[from], k, err)
			}
		}
		got := 0
		if d, ok := dst.(interface{ SetReadDeadline(time.Time) error }); ok {
			buf := make([]byte, 2048)
			_ = d.SetReadDeadline(time.Now().Add(scaled(time.Second)))
			for got < sustainedDatagrams {
				n, _, err := dst.ReadFromUDPAddrPort(buf)
				if err != nil {
					break
				}
				if strings.HasPrefix(string(buf[:n]), "sustained ") {
					got++
				}
			}
			_ = d.SetReadDeadline(time.Time{})
		}
		if got != sustainedDatagrams {
			return fmt.Errorf("%s: classifier let %d of %d datagrams through", roles[from], got, sustainedDatagrams)
		}
	}
	return nil
}

// stunServer answers STUN Binding Requests with the requester's
// XOR-MAPPED-ADDRESS (RFC 8489, section 14.2), on its own public host: a third
// party next to the server, on no route of the server's.
func (w *world) stunServer(t testing.TB) netip.AddrPort {
	t.Helper()
	h := w.n.PublicHost(netip.IPv4Unspecified())
	addr := netip.AddrPortFrom(h.Addrs()[0], 3478)
	pc, err := h.Listen("udp4", addr)
	if err != nil {
		t.Fatalf("stun server: %v", err)
	}
	w.helpers.Add(2)
	go func() {
		defer w.helpers.Done()
		<-w.quit
		_ = pc.Close()
	}()
	go func() {
		defer w.helpers.Done()
		defer func() { _ = pc.Close() }()
		_ = stun.Serve(pc)
	}()
	return addr
}
