package coord

import (
	"net/netip"
	"slices"

	"github.com/djylb/holepunch/internal/netaddr"
	engine "github.com/djylb/holepunch/internal/plan"
	"github.com/djylb/holepunch/protocol"
)

// Admission verdicts.
type admitVerdict uint8

const (
	admitRejected admitVerdict = iota
	admitPublic                // a verified IP of the peer
	admitLAN                   // a private address of a peer on the same LAN, or behind the same public IP
	admitOverlay               // an overlay address of a peer that shares an overlay with this side
)

// index builds the admission sets of both sides from their planner views,
// the same sets the clients build from their summaries: the verified IPs
// per family — in an unverified family the first four distinct global
// unicast IPs the side reported — the overlay addresses a peer with an
// overlay may aim at, the private LAN addresses a peer on the same LAN may
// aim at, and the private port-mapping addresses (upstream-LAN candidates)
// a peer behind the same public IP may aim at.
func (ad *admission) index(views [2]protocol.PeerView) {
	for r := range views {
		ad.endpoints[r] = make(map[netip.AddrPort]bool)
		ad.reported[r] = make(map[protocol.Family][]netip.Addr)
		ad.verified[r] = map[protocol.Family][]netip.Addr{}
		ad.lan[r] = map[protocol.Family][]netip.Addr{}
		ad.overlay[r] = map[protocol.Family][]netip.Addr{}
		ad.upstream[r] = map[protocol.Family][]netip.AddrPort{}
		for _, fv := range views[r].Families {
			if !slices.Contains(ad.pair.SharedFamilies, fv.Family) {
				continue
			}
			ad.indexFamily(r, fv)
		}
	}
}

func (ad *admission) indexFamily(r int, fv protocol.FamilyView) {
	unverified := ad.pair.Unverified[fv.Family]
	for _, e := range fv.Endpoints {
		ad.endpoints[r][e.Addr] = true
		ip := e.Addr.Addr()
		switch {
		case e.Source == protocol.EndpointOverlay:
			addDistinct(ad.overlay[r], fv.Family, ip, protocol.MaxOverlayTargets)
		case e.Verified:
			if !slices.Contains(ad.verified[r][fv.Family], ip) {
				ad.verified[r][fv.Family] = append(ad.verified[r][fv.Family], ip)
			}
		case unverified && netaddr.Public(ip):
			addDistinct(ad.reported[r], fv.Family, ip, protocol.MaxReportedIPs)
		case !netaddr.Private(ip):
		case e.Source == protocol.EndpointLAN:
			addDistinct(ad.lan[r], fv.Family, ip, protocol.MaxLANTargets)
		case e.Source == protocol.EndpointPortmap:
			ad.addUpstream(r, fv.Family, e.Addr)
		}
	}
}

func addDistinct[T comparable](byFamily map[protocol.Family][]T, family protocol.Family, value T, limit int) {
	values := byFamily[family]
	if len(values) < limit && !slices.Contains(values, value) {
		byFamily[family] = append(values, value)
	}
}

// addUpstream records a private port-mapping address of side r: an
// upstream-LAN candidate.
func (ad *admission) addUpstream(r int, fam protocol.Family, a netip.AddrPort) {
	if ad.upstream[r] == nil {
		ad.upstream[r] = map[protocol.Family][]netip.AddrPort{}
	}
	addDistinct(ad.upstream[r], fam, a, protocol.MaxLANTargets)
}

// admitDirect is the admission of a Direct target a of side p, and the rule
// that refused it: its IP is one the peer verified with a cookie (an
// unverified family: one of the global IPs the peer reported), an
// overlay address the peer reported while both sides have some, a
// private address the peer reported while both sides are on one LAN — the
// same public IP alone is not enough — or a private port mapping of the
// peer behind the same public IP (an upstream-LAN candidate).
func (ad *admission) admitDirect(p int, fam protocol.Family, a netip.AddrPort) (admitVerdict, string) {
	ip := a.Addr()
	knownIP := slices.Contains(ad.verified[p][fam], ip)
	facts := engine.TargetFacts{KnownEndpoint: ad.endpoints[p][a], Verified: knownIP, Reported: slices.Contains(ad.reported[p][fam], ip),
		Overlay: ad.pair.SharedOverlay[fam] && slices.Contains(ad.overlay[p][fam], ip),
		LAN:     ad.pair.LikelySameLAN[fam] && slices.Contains(ad.lan[p][fam], ip) || ad.pair.SamePublicIP[fam] && slices.Contains(ad.upstream[p][fam], a)}
	_, rule := engine.DirectTarget(fam, a, facts)
	switch {
	case rule != "":
		return admitRejected, rule
	case facts.Verified:
		return admitPublic, ""
	case facts.Overlay:
		return admitOverlay, ""
	case facts.LAN:
		return admitLAN, ""
	default:
		return admitPublic, ""
	}
}

// admitIP reports whether ip, a predict, random, fresh or window IP, may be
// aimed at, and the rule that refused it: it must be a verified IP of side p
// in a verified family, and not a private one — a client sprays no LAN
// address, verified or not.
func (ad *admission) admitIP(p int, fam protocol.Family, ip netip.Addr) (bool, string) {
	if ad.pair.Unverified[fam] {
		return false, "unverified_family"
	}
	return engine.PortSearchTarget(fam, ip, ad.knownIP(p, fam, ip))
}

// knownIP reports whether ip is a verified IP of side r for fam.
func (ad *admission) knownIP(r int, fam protocol.Family, ip netip.Addr) bool {
	return slices.Contains(ad.verified[r][fam], ip)
}
