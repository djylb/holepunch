package portmapper

import (
	"net/netip"
	"syscall"
	"unsafe"
)

var procIPNetEntry = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetIpNetEntry2")

// mibNeighbor is MIB_IPNET_ROW2.
type mibNeighbor struct {
	family uint16
	_      uint16   // port
	data   [24]byte // of SOCKADDR_IN or SOCKADDR_IN6
	index  uint32
	_      uint64 // the interface's LUID: zero to go by the index
	mac    [32]byte
	macLen uint32
	_      [3]uint32 // state, flags, time
}

// neighbor asks for one entry of the system's neighbor table.
func neighbor(index int, addr netip.Addr) []byte {
	if procIPNetEntry.Find() != nil {
		return nil
	}
	row := mibNeighbor{family: syscall.AF_INET, index: uint32(index)}
	if addr.Is4() {
		copy(row.data[:4], addr.AsSlice())
	} else {
		row.family = syscall.AF_INET6
		copy(row.data[4:20], addr.AsSlice())
	}
	//nolint:gosec // G103: the call fills row and keeps no pointer.
	if r, _, _ := procIPNetEntry.Call(uintptr(unsafe.Pointer(&row))); r != 0 || row.macLen > uint32(len(row.mac)) {
		return nil
	}
	return row.mac[:row.macLen]
}
