package portmapper

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"syscall"
	"testing"
)

func netlinkEntry(index int, state uint16, dst netip.Addr, mac []byte) []byte {
	data := append([]byte(nil), make([]byte, ndMsgLen)...)
	binary.NativeEndian.PutUint32(data[4:], uint32(index))
	binary.NativeEndian.PutUint16(data[8:], state)
	attr := func(kind uint16, value []byte) {
		data = binary.NativeEndian.AppendUint16(data, uint16(syscall.SizeofRtAttr+len(value)))
		data = append(binary.NativeEndian.AppendUint16(data, kind), value...)
		for len(data)%4 != 0 {
			data = append(data, 0)
		}
	}
	attr(ndaDst, dst.AsSlice())
	if mac != nil {
		attr(ndaLLAddr, mac)
	}
	b := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(data)))
	b = binary.NativeEndian.AppendUint16(b, syscall.RTM_NEWNEIGH)
	return append(append(b, make([]byte, 10)...), data...)
}

func TestFindNetlinkNeighbor(t *testing.T) {
	const reachable, failed = 0x02, 0x20
	v4, v6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("fe80::1")
	mac := []byte{2, 0, 0x5e, 0, 0x53, 1}
	other := []byte{2, 0, 0x5e, 0, 0x53, 2}
	gone := netip.MustParseAddr("192.0.2.9")
	dump := bytes.Join([][]byte{
		netlinkEntry(4, reachable, v4, other), netlinkEntry(5, reachable, v4.Next(), other), netlinkEntry(5, failed, gone, other),
		netlinkEntry(5, reachable, v4, mac), netlinkEntry(5, reachable, v6, mac),
	}, nil)
	for _, addr := range []netip.Addr{v4, v6} {
		if got := findNetlinkNeighbor(dump, 5, addr); !bytes.Equal(got, mac) {
			t.Errorf("%v: %x", addr, got)
		}
	}
	if got := findNetlinkNeighbor(dump, 5, gone); got != nil {
		t.Errorf("a failed entry: %x", got)
	}
	if got := findNetlinkNeighbor(dump[:len(dump)-3], 5, v6); got != nil {
		t.Errorf("a cut dump: %x", got)
	}
}

// TestSystemNeighbor asks the kernel, which has no such neighbor.
func TestSystemNeighbor(t *testing.T) {
	if _, err := syscall.NetlinkRIB(syscall.RTM_GETNEIGH, syscall.AF_INET); err != nil {
		t.Errorf("the kernel refuses the table: %v", err)
	}
	if got := systemNeighbor(loopback, netip.MustParseAddr("192.0.2.1")); got != "" {
		t.Errorf("found %q", got)
	}
}
