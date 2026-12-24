package portmapper

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

// Linux UAPI constants absent from syscall.
const (
	ndMsgLen  = 12 // struct ndmsg: family, 3 bytes of padding, interface, state, flags, type
	ndaDst    = 1
	ndaLLAddr = 2
	// nudKnown has the states in which the kernel uses the address.
	nudKnown = 0x02 | 0x04 | 0x08 | 0x10 | 0x80
)

// neighbor reads the kernel's neighbor table. Android does not let programs
// do so.
func neighbor(index int, addr netip.Addr) []byte {
	family := syscall.AF_INET
	if addr.Is6() {
		family = syscall.AF_INET6
	}
	b, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, family)
	if err != nil {
		return nil
	}
	return findNetlinkNeighbor(b, index, addr)
}

func findNetlinkNeighbor(b []byte, index int, addr netip.Addr) []byte {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil
	}
	for _, msg := range msgs {
		if msg.Header.Type != syscall.RTM_NEWNEIGH || len(msg.Data) < ndMsgLen ||
			int(binary.NativeEndian.Uint32(msg.Data[4:])) != index || binary.NativeEndian.Uint16(msg.Data[8:])&nudKnown == 0 {
			continue
		}
		var dst netip.Addr
		var mac []byte
		for attrs := msg.Data[ndMsgLen:]; len(attrs) >= syscall.SizeofRtAttr; {
			size := int(binary.NativeEndian.Uint16(attrs))
			if size < syscall.SizeofRtAttr || size > len(attrs) {
				break
			}
			switch value := attrs[syscall.SizeofRtAttr:size]; binary.NativeEndian.Uint16(attrs[2:]) {
			case ndaDst:
				dst, _ = netip.AddrFromSlice(value)
			case ndaLLAddr:
				mac = value
			}
			attrs = attrs[min((size+3)&^3, len(attrs)):]
		}
		if dst == addr {
			return mac
		}
	}
	return nil
}
