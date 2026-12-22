package nattest

import (
	"net/netip"
	"time"
)

// Forward sets a port forwarding, as an administrator or a port mapping
// protocol does: whatever arrives at port external of the device's first
// address of the family goes to internal, past the filter and without a
// timeout, and what internal sends takes that port where the mapping does
// not depend on the destination. The dynamic mappings in its way are
// dropped. An unspecified
// address of the family as internal removes the forwarding. Forwardings survive
// ExpireAll and Rebind and are not part of Mappings. network is "tcp" or
// "udp". It has no effect on a family the device does not translate.
func (nat *NAT) Forward(network string, external uint16, internal netip.AddrPort) {
	nat.mu.Lock()
	defer nat.mu.Unlock()
	f := nat.fam(internal.Addr().Is6())
	if f == nil || f.mode != modeTranslate || len(f.ext) == 0 || external == 0 || !internal.IsValid() {
		return
	}
	tcp := network == "tcp"
	if m := f.byExt[extEP{netip.AddrPortFrom(f.ext[0], external), tcp}]; m != nil {
		nat.removeLocked(m)
	}
	if !internal.Addr().IsUnspecified() {
		nat.forwardLocked(f, external, mapKey{in: internal, tcp: tcp}, nat.n.now())
	}
}

func (nat *NAT) forwardLocked(f *natFam, external uint16, key mapKey, now time.Duration) {
	if m := f.byKey[key]; m != nil {
		nat.removeLocked(m)
	}
	ext := netip.AddrPortFrom(f.ext[0], external)
	m := &mapEntry{f: f, key: key, in: key.in, ext: ext, created: now, refresh: now, static: true}
	f.bitmap(extIP{ext.Addr(), key.tcp}).set(external)
	f.byKey[key], f.byExt[extEP{ext, key.tcp}] = m, m
}

// staticLocked returns the forwardings of the family.
func (f *natFam) staticLocked() []*mapEntry {
	var out []*mapEntry
	for _, m := range f.byExt {
		if m.static {
			out = append(out, m)
		}
	}
	return out
}
