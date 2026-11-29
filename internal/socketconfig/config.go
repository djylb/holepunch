// Package socketconfig checks and snapshots UDP options shared by transports.
package socketconfig

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/djylb/holepunch/protocol"
)

// Copy checks limits before allocating and canonicalizes one address per family.
func Copy(addrs []netip.Addr, maxPaths int, limits *protocol.Policy) ([]netip.Addr, *protocol.Policy, error) {
	if maxPaths < 0 || maxPaths > protocol.MaxPaths {
		return nil, nil, errors.New("max_paths")
	}
	if len(addrs) > 2 {
		return nil, nil, errors.New("local_addrs")
	}
	local := slices.Clone(addrs)
	for i, a := range local {
		a = a.Unmap()
		if !a.IsValid() || a.IsMulticast() || i > 0 && a.Is4() == local[0].Is4() {
			return nil, nil, errors.New("local_addrs")
		}
		local[i] = a
	}
	if limits != nil {
		if len(limits.LowTTLHops) > protocol.MaxLowTTLHops {
			return nil, nil, errors.New("policy.low_ttl_hops")
		}
		if b := limits.Budget.Birthday; b != "" && !b.Valid() {
			return nil, nil, errors.New("policy.budget.birthday")
		}
		cloned := limits.Clone()
		limits = &cloned
	}
	return local, limits, nil
}

// Families snapshots explicit restrictions or derives them from local binds.
func Families(families []protocol.Family, addrs []netip.Addr) ([]protocol.Family, error) {
	if len(families) > 2 {
		return nil, errors.New("families")
	}
	if len(families) == 0 {
		var inferred []protocol.Family
		for _, a := range addrs {
			inferred = append(inferred, protocol.FamilyOf(a))
		}
		return inferred, nil
	}
	for i, f := range families {
		if !f.Valid() || slices.Contains(families[:i], f) {
			return nil, errors.New("families")
		}
	}
	for _, a := range addrs {
		if !slices.Contains(families, protocol.FamilyOf(a)) {
			return nil, errors.New("families")
		}
	}
	return slices.Clone(families), nil
}

// AllowsFamily reports whether every restriction allows f. Empty lists allow both families.
func AllowsFamily(f protocol.Family, restrictions ...[]protocol.Family) bool {
	for _, list := range restrictions {
		if len(list) > 0 && !slices.Contains(list, f) {
			return false
		}
	}
	return true
}
