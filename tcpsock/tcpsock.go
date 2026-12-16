// Package tcpsock opens TCP connections from a specific local address.
// Use Listen for concurrent passive and active opens, NewDialer for multiple
// outbound connections, or DialContext for a single connection.
// A simultaneous open depends on both TCP stacks and on the timing of
// the peers' SYNs.
//
// Linux and Darwin use SO_REUSEADDR and SO_REUSEPORT. Choose a dedicated
// port: the kernel can distribute connections among cooperating listeners
// sharing it. Windows reserves a TCP port for the lifetime of an Endpoint
// or Dialer.
// Other platforms return an error matching errors.ErrUnsupported.
package tcpsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"github.com/djylb/holepunch/internal/netaddr"
)

// Endpoint is a TCP listener that can also dial from its listening address.
// Its methods may be called concurrently. Create one with Listen.
type Endpoint struct {
	listener net.Listener // nil for outbound-only use
	local    netip.AddrPort
	dial     func(context.Context, netip.AddrPort) (net.Conn, error)
	release  func() error
	life     context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex // serializes dial registration with cancellation
	dials    sync.WaitGroup
}

var _ net.Listener = (*Endpoint)(nil)

type binding struct {
	local   netip.AddrPort
	control func(string, string, syscall.RawConn) error
	release func() error
}

// Dialer connects to distinct destinations from one fixed source address
// without listening. Its methods may be called concurrently.
type Dialer struct {
	endpoint *Endpoint
}

// NewDialer requires a concrete local unicast IP and a nonzero port.
// Windows reserves the port until Close. Linux and Darwin bind only when
// dialing and do not reserve the port. The context controls setup only.
// The caller must close the dialer.
func NewDialer(ctx context.Context, local netip.AddrPort) (*Dialer, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local); err != nil {
		return nil, err
	}
	if local.Port() == 0 {
		return nil, errors.New("tcpsock: need a nonzero local port")
	}
	b, err := prepare(local, true)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = b.release()
		return nil, err
	}
	return &Dialer{endpoint: b.endpoint(nil)}, nil
}

// LocalAddr returns the configured source address, including after Close.
func (d *Dialer) LocalAddr() netip.AddrPort { return d.endpoint.LocalAddr() }

// DialContext connects from LocalAddr. The caller owns the connection.
func (d *Dialer) DialContext(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	return d.endpoint.DialContext(ctx, remote)
}

// Close cancels pending dials and leaves returned connections open.
func (d *Dialer) Close() error { return d.endpoint.Close() }

// Listen binds a specific local unicast IP. Port zero requests a free port.
// The context controls setup only. The caller must close the endpoint.
//
//holepunch:netimpl
func Listen(ctx context.Context, local netip.AddrPort) (*Endpoint, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local); err != nil {
		return nil, err
	}
	b, err := prepare(local, true)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: b.control}
	// Keep the listener and outbound sockets on plain TCP. Some Linux
	// kernels cannot share a port across MPTCP and TCP sockets.
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, networkFor(local), b.local.String())
	if err != nil {
		_ = b.release()
		return nil, err
	}
	actual, err := b.check(ctx, ln.Addr())
	if err != nil {
		_ = ln.Close()
		_ = b.release()
		return nil, err
	}
	b.local = actual
	return b.endpoint(ln), nil
}

func (b binding) endpoint(ln net.Listener) *Endpoint {
	life, cancel := context.WithCancel(context.Background())
	return &Endpoint{
		listener: ln, local: b.local, dial: b.dial, release: b.release,
		life: life, cancel: cancel,
	}
}

// LocalAddr returns the bound IP and actual port, including after Close.
func (e *Endpoint) LocalAddr() netip.AddrPort { return e.local }

// Addr returns the listening address as a *net.TCPAddr.
func (e *Endpoint) Addr() net.Addr { return net.TCPAddrFromAddrPort(e.LocalAddr()) }

// Accept waits for an incoming connection. The caller owns the connection.
func (e *Endpoint) Accept() (net.Conn, error) {
	c, err := e.listener.Accept()
	return e.handoff(c, err)
}

// DialContext connects to remote from the listening address. Concurrent
// connections must have distinct remote addresses. The caller owns the
// returned connection.
func (e *Endpoint) DialContext(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(e.life, cancel)
	defer stop()

	e.mu.Lock()
	if e.life.Err() != nil {
		e.mu.Unlock()
		return nil, net.ErrClosed
	}
	e.dials.Add(1)
	e.mu.Unlock()
	defer e.dials.Done()

	c, err := e.dial(ctx, remote)
	return e.handoff(c, err)
}

// A successful accept or connect can race with cancellation.
func (e *Endpoint) handoff(c net.Conn, err error) (net.Conn, error) {
	if e.life.Err() != nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, net.ErrClosed
	}
	return c, err
}

// Close interrupts Accept and pending dials, leaving connections already
// returned to the caller open.
func (e *Endpoint) Close() error {
	e.mu.Lock()
	if e.life.Err() != nil {
		e.mu.Unlock()
		return net.ErrClosed
	}
	e.cancel()
	e.mu.Unlock()

	var err error
	if e.listener != nil {
		err = e.listener.Close()
	}
	// Keep the Windows reservation until the last possible bind has finished.
	e.dials.Wait()
	return errors.Join(err, e.release())
}

// DialContext connects from a specific local IP without opening a listener.
// Port zero requests a free source port. For simultaneous open, both peers
// should use known, nonzero ports and dial each other concurrently.
func DialContext(ctx context.Context, local, remote netip.AddrPort) (net.Conn, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local); err != nil {
		return nil, err
	}
	b, err := prepare(local, false)
	if err != nil {
		return nil, err
	}
	return b.dial(ctx, remote)
}

//holepunch:netimpl
func (b binding) dial(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	remote = netaddr.Unmap(remote)
	if !unicast(remote.Addr()) || !netaddr.TCPDestination(b.local, remote) {
		return nil, fmt.Errorf("tcpsock: invalid destination %v for %v", remote, b.local)
	}
	d := net.Dialer{Control: b.control}
	d.SetMultipathTCP(false)
	c, err := d.DialTCP(ctx, networkFor(b.local), b.local, remote)
	if err != nil {
		return nil, err
	}
	if _, err := b.check(ctx, c.LocalAddr()); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func checkLocal(ctx context.Context, local netip.AddrPort) error {
	if !unicast(local.Addr()) {
		return fmt.Errorf("tcpsock: need a concrete local IP, got %v", local)
	}
	return ctx.Err()
}

func unicast(a netip.Addr) bool {
	return a.IsLoopback() || a.IsGlobalUnicast() || a.IsLinkLocalUnicast()
}

func networkFor(local netip.AddrPort) string {
	if local.Addr().Is4() {
		return "tcp4"
	}
	return "tcp6"
}

func (b binding) check(ctx context.Context, addr net.Addr) (netip.AddrPort, error) {
	got := netaddr.Unmap(netaddr.AddrPortOf(addr))
	if got.Addr() != b.local.Addr() || got.Port() == 0 || (b.local.Port() != 0 && got.Port() != b.local.Port()) {
		return netip.AddrPort{}, fmt.Errorf("tcpsock: requested %v, bound %v", b.local, got)
	}
	return got, ctx.Err()
}
