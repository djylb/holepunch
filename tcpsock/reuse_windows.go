package tcpsock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"syscall"
)

// Winsock runtime reservations (mstcpip.h). Binding the owner socket
// invalidates the reservation, so keep a separate unbound socket alive.
const (
	acquirePort   = 0x98000064 // SIO_ACQUIRE_PORT_RESERVATION
	associatePort = 0x98000066 // SIO_ASSOCIATE_PORT_RESERVATION
)

type reservationToken [8]byte

func prepare(local netip.AddrPort, shared bool) (binding, error) {
	if !shared {
		// A standalone dial has no reservation token. Never force a bind
		// over another application's socket with SO_REUSEADDR.
		return binding{local: local}, nil
	}
	// One TCP reservation covers both families, including IPv4 dials
	// from a dual-stack listener.
	family := syscall.AF_INET
	if local.Addr().Is6() {
		family = syscall.AF_INET6
	}
	h, err := syscall.Socket(family, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return binding{}, os.NewSyscallError("socket", err)
	}
	release := func() error { return os.NewSyscallError("closesocket", syscall.Closesocket(h)) }
	if err := syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = release()
		return binding{}, os.NewSyscallError("SetHandleInformation", err)
	}
	port, token, err := reserve(h, local.Port())
	if err != nil {
		_ = release()
		return binding{}, err
	}
	return binding{
		local:   netip.AddrPortFrom(local.Addr(), port),
		control: token.associate,
		release: release,
	}, nil
}

func reserve(h syscall.Handle, port uint16) (uint16, reservationToken, error) {
	// INET_PORT_RANGE has a network-order start and a native-order count.
	var req [4]byte
	binary.BigEndian.PutUint16(req[:2], port)
	binary.NativeEndian.PutUint16(req[2:], 1)
	// INET_PORT_RESERVATION_INSTANCE aligns the token at offset eight.
	var result [16]byte
	var n uint32
	if err := syscall.WSAIoctl(h, acquirePort, &req[0], 4, &result[0], 16, &n, nil, 0); err != nil {
		return 0, reservationToken{}, portError("SIO_ACQUIRE_PORT_RESERVATION", err)
	}
	got := binary.BigEndian.Uint16(result[:2])
	token := reservationToken(result[8:])
	if n != 16 || binary.NativeEndian.Uint16(result[2:4]) != 1 || token == (reservationToken{}) ||
		got == 0 || (port != 0 && got != port) {
		return 0, reservationToken{}, errors.New("tcpsock: invalid Winsock port reservation")
	}
	return got, token, nil
}

func (token reservationToken) associate(_, _ string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		h := syscall.Handle(fd)
		var n uint32
		if err := syscall.WSAIoctl(h, associatePort, &token[0], 8, nil, 0, &n, nil, 0); err != nil {
			sockErr = portError("SIO_ASSOCIATE_PORT_RESERVATION", err)
			return
		}
		// Only associated sockets may share this reserved port.
		sockErr = os.NewSyscallError("setsockopt", syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1))
	})
	if err != nil {
		return err
	}
	return sockErr
}

func portError(op string, err error) error {
	const (
		wsaEOPNOTSUPP syscall.Errno = 10045
		wsaEADDRINUSE syscall.Errno = 10048
	)
	switch {
	case errors.Is(err, wsaEOPNOTSUPP):
		return fmt.Errorf("%s: %w: %w", op, errors.ErrUnsupported, err)
	case errors.Is(err, wsaEADDRINUSE):
		return fmt.Errorf("%w: %w", os.NewSyscallError(op, err), syscall.EADDRINUSE)
	}
	return os.NewSyscallError(op, err)
}
