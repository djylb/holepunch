//go:build windows

package hostaddr

import (
	"net"
	"net/netip"
	"syscall"
	"unsafe"
)

// errNoData is ERROR_NO_DATA, GetIpForwardTable's answer for an empty table.
const errNoData syscall.Errno = 232

// systemGateway reads the IPv4 default route with GetIpForwardTable. Package
// syscall registers iphlpapi.dll as a system DLL, so LoadDLL loads it from
// the system directory only; it is released after the call.
func systemGateway(iface net.Interface) (netip.Addr, error) {
	dll, err := syscall.LoadDLL("iphlpapi.dll")
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = dll.Release() }()
	proc, err := dll.FindProc("GetIpForwardTable")
	if err != nil {
		return netip.Addr{}, err
	}
	size := uint32(16 << 10)
	for range 4 { // the table can grow between the size query and the call
		if size < 4 {
			return netip.Addr{}, ErrRouteTableIncomplete
		}
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0) //nolint:gosec // G103: the Win32 call takes the buffer and its size by pointer
		switch errno := syscall.Errno(r); errno {
		case 0:
			if size > uint32(len(buf)) {
				return netip.Addr{}, ErrRouteTableIncomplete
			}
			return parseIPForwardTable(buf[:size], iface.Index)
		case syscall.ERROR_INSUFFICIENT_BUFFER:
			if size > maxRouteTableBytes {
				return netip.Addr{}, ErrRouteTableTooLarge
			}
			continue
		case errNoData:
			return netip.Addr{}, ErrNoDefaultRoute
		default:
			return netip.Addr{}, errno
		}
	}
	return netip.Addr{}, ErrRouteTableIncomplete
}
