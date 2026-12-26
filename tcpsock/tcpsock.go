// Package tcpsock opens TCP connections from a chosen local port.
// Use Listen for concurrent passive and active opens, NewDialer for multiple
// outbound connections, or DialContext for a single connection.
// A wildcard listener selects a concrete source address for each dial.
// Coordinate simultaneous opens over a measured signaling path.
//
// Linux and Darwin use SO_REUSEADDR and SO_REUSEPORT. Choose a dedicated
// port: the kernel can distribute connections among cooperating listeners
// sharing it. On macOS another process running as the same user can bind
// the dialer's held port with SO_REUSEPORT. Windows reserves a TCP port
// for the lifetime of an Endpoint or Dialer.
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
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/netmon"
)

// Endpoint is a TCP listener that can also dial from its listening port.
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
	keepAlive net.KeepAliveConfig
	local     netip.AddrPort
	control   netmon.Control
	source    func(context.Context, netip.Addr) (netip.Addr, error)
	release   func() error
}

// Config applies a host socket policy to all TCP opens, including the
// listener and every dial from a shared port. The zero value disables keepalives.
type Config struct {
	// Interface pins sockets to this egress interface before Control runs.
	// Failure to bind is fatal.
	Interface string
	// KeepAlive enables and configures system probes on accepted and dialed
	// streams. Leave Enable false when the application probes the path.
	KeepAlive net.KeepAliveConfig

	// Source selects a local unicast address of the remote's family for
	// each dial from a wildcard listener. Nil uses the system route.
	// An invalid result fails the dial with syscall.EADDRNOTAVAIL.
	// Calls may overlap. Honor ctx and do not wait for Endpoint.Close,
	// which waits for pending dials, including Source.
	//holepunch:callback
	Source func(ctx context.Context, remote netip.Addr) (netip.Addr, error)

	// Control runs before binding, after any interface selection.
	// Like net.Dialer.Control it receives tcp4 or tcp6 and the remote
	// address for a dial, or the local address for a listener or Unix port holder. It may run
	// concurrently. Do not retain or close the socket. An error aborts
	// this open without retrying on an uncontrolled socket.
	//
	// Control should return promptly. For dials from a Dialer or Endpoint,
	// Control runs synchronously after the dial is registered. Close waits
	// for the dial to finish, so Control must not synchronously call Close
	// on that Dialer or Endpoint or wait for it to close.
	//holepunch:callback
	Control func(network, address string, conn syscall.RawConn) error
}

func (cfg Config) prepare(local netip.AddrPort, shared bool) (binding, error) {
	var bind netmon.Control
	if cfg.Interface != "" {
		var err error
		bind, err = netmon.BindInterface(cfg.Interface)
		if err != nil {
			return binding{}, err
		}
	}
	b, err := prepare(local, shared)
	if err != nil {
		return binding{}, err
	}
	if local.Addr().IsUnspecified() {
		b.source = cfg.Source
		if b.source == nil {
			b.source = func(ctx context.Context, remote netip.Addr) (netip.Addr, error) {
				path, err := netmon.Lookup(ctx, remote, netmon.LookupOptions{Control: bind})
				return path.Source, err
			}
		}
	}
	b.keepAlive = cfg.KeepAlive
	var control netmon.Control
	if cfg.Control != nil {
		control = cfg.control
	}
	b.control = netmon.JoinControls(b.control, bind, control)
	return b, nil
}

func (cfg Config) control(network, address string, conn syscall.RawConn) error {
	var err error
	panicErr := life.Safe("tcpsock.Control", func() {
		err = cfg.Control(network, address, conn)
	})
	if panicErr != nil {
		return panicErr
	}
	return err
}

// Dialer connects to distinct destinations from one fixed source address
// without listening. Its methods may be called concurrently.
type Dialer struct {
	endpoint *Endpoint
}

// NewDialer holds a concrete local unicast address until Close. Port zero
// selects a free port. On Unix a bound socket holds it without listening.
// Windows uses a runtime reservation. The context controls setup only.
// The caller must close the dialer.
func NewDialer(ctx context.Context, local netip.AddrPort) (*Dialer, error) {
	return Config{}.NewDialer(ctx, local)
}

// NewDialer applies the policy to each connection from the reserved port.
func (cfg Config) NewDialer(ctx context.Context, local netip.AddrPort) (*Dialer, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local, false); err != nil {
		return nil, err
	}
	b, err := cfg.prepare(local, true)
	if err != nil {
		return nil, err
	}
	if err := b.hold(); err != nil {
		_ = b.release()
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

// Listen binds a local unicast or unspecified IP. The IPv4 wildcard is
// IPv4-only. The IPv6 wildcard listens on both families where supported.
// Port zero requests a free port. LocalAddr preserves the wildcard.
// The context controls setup only. The caller must close the endpoint.
func Listen(ctx context.Context, local netip.AddrPort) (*Endpoint, error) {
	return Config{}.Listen(ctx, local)
}

// Listen applies the policy to the listener and its outbound dials.
func (cfg Config) Listen(ctx context.Context, local netip.AddrPort) (*Endpoint, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local, true); err != nil {
		return nil, err
	}
	b, err := cfg.prepare(local, true)
	if err != nil {
		return nil, err
	}
	ln, err := b.listen(ctx)
	if err != nil {
		_ = b.release()
		return nil, err
	}
	actual, err := checkBound(ctx, b.local, ln.Addr())
	if err != nil {
		_ = ln.Close()
		_ = b.release()
		return nil, err
	}
	b.local = actual
	return b.endpoint(ln), nil
}

//holepunch:netimpl
func (b *binding) listenTCP(ctx context.Context) (net.Listener, error) {
	lc := net.ListenConfig{Control: b.control, KeepAlive: -1, KeepAliveConfig: b.keepAlive}
	// Some Linux kernels cannot share a port across MPTCP and TCP sockets.
	lc.SetMultipathTCP(false)
	return lc.Listen(ctx, networkFor(b.local), b.local.String())
}

func (b *binding) endpoint(ln net.Listener) *Endpoint {
	ctx, cancel := context.WithCancel(context.Background())
	return &Endpoint{
		listener: ln, local: b.local, dial: b.dial, release: b.release,
		life: ctx, cancel: cancel,
	}
}

// LocalAddr returns the bound IP and actual port, including after Close.
func (e *Endpoint) LocalAddr() netip.AddrPort { return e.local }

// Addr returns the listening address as a *net.TCPAddr.
func (e *Endpoint) Addr() net.Addr { return net.TCPAddrFromAddrPort(e.LocalAddr()) }

// SetDeadline limits Accept without releasing the port or affecting dials.
func (e *Endpoint) SetDeadline(t time.Time) error {
	return e.listener.(*net.TCPListener).SetDeadline(t)
}

// Accept waits for an incoming connection. The caller owns the connection.
func (e *Endpoint) Accept() (net.Conn, error) {
	c, err := e.listener.Accept()
	return e.handoff(c, err)
}

// DialContext connects to remote from the listening port. Concurrent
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
	return Config{}.DialContext(ctx, local, remote)
}

// DialContext makes a single connection under the configured policy.
func (cfg Config) DialContext(ctx context.Context, local, remote netip.AddrPort) (net.Conn, error) {
	local = netaddr.Unmap(local)
	if err := checkLocal(ctx, local, false); err != nil {
		return nil, err
	}
	b, err := cfg.prepare(local, false)
	if err != nil {
		return nil, err
	}
	return b.dial(ctx, remote)
}

//holepunch:netimpl
func (b *binding) dial(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	remote = netaddr.Unmap(remote)
	local := b.local
	if !unicast(remote.Addr()) || remote.Port() == 0 || local.Addr().Is4() && remote.Addr().Is6() {
		return nil, fmt.Errorf("tcpsock: invalid destination %v for %v", remote, local)
	}
	if b.source != nil {
		ip, err := b.sourceFor(ctx, remote.Addr())
		if err != nil {
			return nil, err
		}
		local = netip.AddrPortFrom(ip, local.Port())
	}
	if !netaddr.TCPDestination(local, remote) {
		return nil, fmt.Errorf("tcpsock: invalid destination %v for %v", remote, local)
	}
	d := net.Dialer{Control: b.control, KeepAlive: -1, KeepAliveConfig: b.keepAlive}
	d.SetMultipathTCP(false)
	c, err := d.DialTCP(ctx, networkFor(local), local, remote)
	if err != nil {
		return nil, err
	}
	if _, err := checkBound(ctx, local, c.LocalAddr()); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (b *binding) sourceFor(ctx context.Context, remote netip.Addr) (netip.Addr, error) {
	var ip netip.Addr
	var err error
	panicErr := life.Safe("tcpsock.Source", func() {
		ip, err = b.source(ctx, remote)
	})
	if panicErr != nil {
		return netip.Addr{}, panicErr
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	ip = ip.Unmap()
	if !unicast(ip) || ip.BitLen() != remote.BitLen() {
		return netip.Addr{}, fmt.Errorf("tcpsock: invalid source %v for %v: %w", ip, remote, syscall.EADDRNOTAVAIL)
	}
	return ip, nil
}

func checkLocal(ctx context.Context, local netip.AddrPort, listen bool) error {
	if !unicast(local.Addr()) && (!listen || !local.Addr().IsUnspecified()) {
		return fmt.Errorf("tcpsock: invalid local IP %v", local)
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
	if local.Addr().IsUnspecified() {
		return "tcp"
	}
	return "tcp6"
}

func checkBound(ctx context.Context, local netip.AddrPort, addr net.Addr) (netip.AddrPort, error) {
	got := netaddr.Unmap(netaddr.AddrPortOf(addr))
	if got.Addr() != local.Addr() || got.Port() == 0 || (local.Port() != 0 && got.Port() != local.Port()) {
		return netip.AddrPort{}, fmt.Errorf("tcpsock: requested %v, bound %v", local, got)
	}
	return got, ctx.Err()
}
