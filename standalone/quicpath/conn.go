package quicpath

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone/internal/errs"
)

const (
	codeClosed         quic.ApplicationErrorCode = 0
	codeUnexpectedPeer quic.ApplicationErrorCode = 1
	codeSuperseded     quic.ApplicationErrorCode = 2
)

var (
	// ErrPeerClosed means the peer closed or reset the connection.
	ErrPeerClosed = errors.New("quicpath: closed by the peer")
	// ErrIdleTimeout means the peer was silent for the negotiated idle timeout.
	ErrIdleTimeout = errors.New("quicpath: path idle timeout")

	errRejected = errors.New("quicpath: direct connection rejected")
)

// Direct is a locally authenticated QUIC connection on a confirmed UDP path.
// Its owner closes it after use. A Direct must not be copied.
type Direct struct {
	set      *TransportSet
	qc       *quic.Conn
	index    int
	pin      [sha256.Size]byte
	done     chan struct{}
	terminal chan struct{}

	mu        sync.Mutex
	err       error
	stopWatch func() bool
	at        time.Time
	onConfirm func()
	onEnd     func(bool)
	notice    chan struct{}
	confirmed bool

	connOnce sync.Once
	connErr  error
	doneOnce sync.Once
	closeErr error
}

func newDirect(set *TransportSet, qc *quic.Conn, index int) *Direct {
	cert := qc.ConnectionState().TLS.PeerCertificates[0]
	return &Direct{set: set, qc: qc, index: index, pin: sha256.Sum256(cert.Raw), done: make(chan struct{}), terminal: make(chan struct{})}
}

// watch is installed after the set has registered the Direct. A racing Close
// either unregisters the callback or causes the callback to lose its vote.
func (d *Direct) watch() {
	ctx := d.qc.Context()
	d.mu.Lock()
	if d.err == nil {
		d.stopWatch = context.AfterFunc(ctx, func() {
			if d.vote(nil, false) {
				d.finish()
			}
		})
	}
	d.mu.Unlock()
}

// QUIC returns the borrowed connection for application streams and datagrams.
func (d *Direct) QUIC() *quic.Conn {
	if d == nil {
		return nil
	}
	return d.qc
}

// PeerPin returns the SHA-256 of the peer certificate verified in this handshake.
func (d *Direct) PeerPin() [sha256.Size]byte {
	if d == nil {
		return [sha256.Size]byte{}
	}
	return d.pin
}

// Role is this endpoint's negotiated role.
func (d *Direct) Role() protocol.Role {
	if d == nil || d.set == nil {
		return ""
	}
	return d.set.role
}

// Route returns the UDP confirmation record for the path carrying this connection.
func (d *Direct) Route() protocol.PathInfo {
	if d == nil || d.set == nil {
		return protocol.PathInfo{}
	}
	return d.set.routes[d.index]
}

// Diagnostics returns an independent copy of the UDP session diagnostics.
func (d *Direct) Diagnostics() holepunch.Diagnostics {
	if d == nil || d.set == nil {
		return holepunch.Diagnostics{}
	}
	return d.set.sess.Diagnostics()
}

// Confirm records the first successful application round trip on this Direct.
// The evidence survives closure.
func (d *Direct) Confirm() bool {
	if d == nil || d.qc == nil {
		return false
	}
	d.mu.Lock()
	eligible := !d.confirmed && d.err == nil
	d.mu.Unlock()
	if !eligible || d.qc.Context().Err() != nil {
		return false
	}
	var at time.Time
	if pe := holepunch.RecoverCallback("quic.confirm.clock", func() { at = d.set.owner.pathClock().Now() }); pe != nil {
		d.Reject(pe)
		return false
	}
	d.mu.Lock()
	if d.err != nil || d.confirmed || d.qc.Context().Err() != nil {
		d.mu.Unlock()
		return false
	}
	d.at, d.confirmed = at, true
	notify := d.onConfirm
	d.onConfirm = nil
	var complete chan struct{}
	if notify != nil {
		complete = make(chan struct{})
		d.notice = complete
	}
	d.mu.Unlock()
	if notify != nil {
		defer close(complete)
		notify()
	}
	return true
}

// Confirmation returns the time at which Confirm first succeeded.
func (d *Direct) Confirmation() (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.at, d.confirmed
}

// track attaches the supervisor before it publishes this Direct to readers.
func (d *Direct) track(confirm func(), end func(bool)) {
	d.mu.Lock()
	if d.err == nil {
		d.onConfirm = confirm
		d.onEnd = end
	}
	d.mu.Unlock()
}

// Reject ends the Direct with the cause of an application admission failure.
func (d *Direct) Reject(cause error) {
	if d == nil || d.qc == nil {
		return
	}
	if cause == nil {
		cause = errRejected
	}
	d.end(cause, false)
}

// Done closes after this Direct's QUIC and any privately owned transport resources are released.
func (d *Direct) Done() <-chan struct{} {
	if d == nil || d.done == nil {
		done := make(chan struct{})
		close(done)
		return done
	}
	return d.done
}

// Err reports the first terminal cause. It is nil on a live Direct.
func (d *Direct) Err() error {
	if d == nil || d.qc == nil {
		return invalid("uninitialized Direct")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.err
}

// Close releases the connection and waits for its cleanup. It returns the
// same cleanup error to all callers.
func (d *Direct) Close() error {
	if d == nil || d.qc == nil {
		return nil
	}
	d.end(holepunch.ErrClosed, true)
	return d.closeErr
}

func (d *Direct) end(cause error, local bool) {
	if d.vote(cause, local) {
		d.finish()
	}
	<-d.done
}

// ending closes at the terminal decision, before any potentially slow cleanup.
func (d *Direct) ending() <-chan struct{} { return d.terminal }

// vote orders application release, rejection, and an observed transport loss.
// The first terminal reason remains visible throughout resource cleanup.
func (d *Direct) vote(cause error, local bool) bool {
	if ended := context.Cause(d.qc.Context()); ended != nil {
		cause, local = classify(ended), false
	}
	cause = errs.Snapshot(cause)
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		return false
	}
	d.err = cause
	close(d.terminal)
	stop, end, confirming := d.stopWatch, d.onEnd, d.notice
	d.stopWatch, d.onConfirm, d.onEnd = nil, nil, nil
	var notified chan struct{}
	if end != nil {
		notified = make(chan struct{})
		d.notice = notified
	}
	d.mu.Unlock()
	if stop != nil {
		stop()
	}
	if end != nil {
		defer close(notified)
		if confirming != nil {
			<-confirming
		}
		end(local)
	}
	return true
}

func (d *Direct) finish() {
	if d.set.private {
		// Close runs closeConn on every member, then releases the UDP
		// resources before completing this Direct.
		_ = d.set.Close()
		return
	}
	d.complete(d.closeConn())
	d.set.untrack(d)
}

// closeConn is also used by the set during shutdown. It cannot call back
// into Set.Close: the set owns the listener and UDP cleanup that follows.
func (d *Direct) closeConn() error {
	d.vote(holepunch.ErrClosed, true)
	d.connOnce.Do(func() {
		d.connErr = closeResource(func() error { return d.qc.CloseWithError(codeClosed, "closed") })
	})
	return d.connErr
}

func (d *Direct) complete(err error) {
	d.doneOnce.Do(func() {
		d.mu.Lock()
		notified := d.notice
		d.mu.Unlock()
		if notified != nil {
			<-notified
		}
		d.closeErr = err
		close(d.done)
	})
}

// closeResource isolates each cleanup step so a failed network implementation
// cannot prevent the subsequent releases.
func closeResource(fn func() error) error {
	var err error
	if pe := holepunch.RecoverCallback("quic.close", func() { err = fn() }); pe != nil {
		return pe
	}
	return err
}

// classify maps the cause of a QUIC connection's end to the package's
// errors.
func classify(cause error) error {
	var err error
	if pe := holepunch.RecoverCallback("quic.classify", func() { err = transportCause(cause) }); pe != nil {
		return pe
	}
	return err
}

func transportCause(cause error) error {
	var (
		ae *quic.ApplicationError
		te *quic.TransportError
		it *quic.IdleTimeoutError
		ht *quic.HandshakeTimeoutError
		vn *quic.VersionNegotiationError
		sr *quic.StatelessResetError
	)
	switch {
	case cause == nil:
		return holepunch.ErrClosed
	case errors.As(cause, &it):
		return fmt.Errorf("%w: %w", ErrIdleTimeout, cause)
	case errors.As(cause, &ae) && !ae.Remote:
		return fmt.Errorf("%w: %w", holepunch.ErrClosed, cause)
	case errors.As(cause, &ae), errors.As(cause, &te) && te.Remote, errors.As(cause, &sr):
		return fmt.Errorf("%w: %w", ErrPeerClosed, cause)
	case errors.As(cause, &ht), errors.As(cause, &vn):
		return cause
	case te == nil && errors.Is(cause, net.ErrClosed): // quic-go's own errors match net.ErrClosed too
		return fmt.Errorf("%w: %w", holepunch.ErrClosed, cause)
	default:
		return cause
	}
}
