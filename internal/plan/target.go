package plan

import (
	"net/netip"

	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/protocol"
)

// TargetFacts contains the evidence each side can establish independently.
type TargetFacts struct{ KnownEndpoint, Verified, Reported, LAN, Overlay bool }

// DirectTarget returns the repeat cap (zero for verified addresses) or the refusal reason.
func DirectTarget(fam protocol.Family, ap netip.AddrPort, facts TargetFacts) (int, string) {
	switch {
	case !fam.UsableTarget(ap):
		return 0, "invalid"
	case !facts.KnownEndpoint && (ap.Port() < minUserPort || SensitivePort(ap.Port())):
		return 0, "sensitive_port"
	case facts.Verified:
		return 0, ""
	case facts.Overlay || facts.LAN:
		return protocol.LANRepeats, ""
	case facts.Reported && netaddr.Public(ap.Addr()):
		return protocol.UnverifiedRepeats, ""
	case netaddr.Private(ap.Addr()):
		return 0, "not_same_lan"
	default:
		return 0, "unverified"
	}
}

// PortSearchTarget admits only verified global IPs of the requested family.
func PortSearchTarget(fam protocol.Family, ip netip.Addr, verified bool) (bool, string) {
	if netaddr.Private(ip) {
		return false, "private_ip"
	}
	if !verified || !fam.Matches(ip) || netaddr.Unusable(ip) {
		return false, "unverified_ip"
	}
	return true, ""
}

// DestinationIPs lists every IP for which the family grant reserves packets.
// Reports of earlier rounds may only trigger follow-ups against these IPs.
func DestinationIPs(stages []protocol.Stage) map[netip.Addr]struct{} {
	ips := make(map[netip.Addr]struct{})
	for _, st := range stages {
		switch st.Kind {
		case protocol.StageFresh, protocol.StageDirect:
			for _, ap := range st.Targets {
				ips[ap.Addr()] = struct{}{}
			}
		}
		switch st.Kind {
		case protocol.StageFresh, protocol.StageFreshPeer, protocol.StagePredict, protocol.StageRandom:
			if st.IP.IsValid() {
				ips[st.IP] = struct{}{}
			}
		}
	}
	return ips
}
