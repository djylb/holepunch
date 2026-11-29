package controlwire

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/wiretype"
	"github.com/djylb/timeshim"
)

// Conn limits and timings.
const (
	// DefaultInboxSize bounds the frames waiting for ReadFrame.
	DefaultInboxSize = 32

	// stallSlack is how long a synchronous writer waits beyond its frame's
	// deadline before declaring the writing goroutine stuck. It only matters
	// for connections that ignore write deadlines.
	stallSlack = 100 * time.Millisecond
)

// ConnOptions configures a Conn.
type ConnOptions struct {
	// Side decides which frame types are accepted on reading and which may be
	// sent. The zero value is SideClient.
	Side Side
	// WriteTimeout is the deadline for writing one frame (0: DefaultWriteTimeout;
	// coord uses 3 s). A frame that misses it fails the write side.
	WriteTimeout time.Duration
	// MaxFrames bounds received frames. Zero uses DefaultMaxFrames, negative is unlimited.
	MaxFrames int
	// InboxSize bounds the frames waiting for ReadFrame (0: DefaultInboxSize).
	// When the inbox is full the reading goroutine waits, which applies
	// backpressure to the peer.
	InboxSize int
	// Intercept, if set, sees every accepted frame on the reading goroutine
	// before it is queued for ReadFrame; returning true consumes the frame.
	// It receives the Conn because it can run before NewConn returns. It is
	// how the client answers ping at any phase (SendFunc of a pong) and how
	// dispatchers route frames without an extra goroutine. It may call the
	// Send methods; it must not call ReadFrame or Close, and must not
	// block for long: Close joins the reader. A panic in Intercept fails the read side
	// with a *life.PanicError (a control-flow fault).
	//
	//holepunch:callback
	Intercept func(c *Conn, f Frame) bool
	// Clock drives both protocol timestamps and the frame/queue timeouts.
	Clock timeshim.Clock
}

// Stats counts frames on a Conn.
type Stats struct {
	FramesIn  uint64 // frames read, including discarded ones
	FramesOut uint64 // frames written completely
	Discarded uint64 // reserved or wrong-direction frames read and dropped
	Dropped   uint64 // frames dropped from the write queues before being written
}

// Conn is a framed control connection with one reading and one writing
// goroutine. See the package documentation for the model.
type Conn struct {
	sig       Signal
	wtimeout  time.Duration
	maxFrames int
	intercept func(*Conn, Frame) bool
	clock     timeshim.Clock
	g         *life.Group
	inbox     chan Frame
	readDone  chan struct{}
	readErr   error
	side      Side
	closing   atomic.Bool

	qmu      sync.Mutex
	qcond    sync.Cond
	queues   [wiretype.NumPriorities][]*outFrame
	seq      uint64
	flight   *outFrame
	wstop    error         // why the queues stopped accepting frames
	lostMin  uint64        // lowest seq of a frame lost to a failure or stop; 0: none
	progress chan struct{} // closed and replaced whenever a frame leaves the queues
	wbuf     []byte        // encoding buffer (writing goroutine only)

	failOnce sync.Once
	done     chan struct{}
	err      error

	framesIn, framesOut, discarded, dropped atomic.Uint64
}

// NewConn takes ownership of a dedicated signal and starts its two workers.
func NewConn(sig Signal, opts ConnOptions) (*Conn, error) {
	if life.IsNil(sig) {
		return nil, ErrNilConn
	}
	c := &Conn{
		sig: sig, side: opts.Side, wtimeout: opts.WriteTimeout,
		maxFrames: opts.MaxFrames, intercept: opts.Intercept, clock: timeshim.Or(opts.Clock),
		readDone: make(chan struct{}), progress: make(chan struct{}), done: make(chan struct{}),
	}
	if c.wtimeout <= 0 {
		c.wtimeout = DefaultWriteTimeout
	}
	if c.maxFrames == 0 {
		c.maxFrames = DefaultMaxFrames
	}
	inbox := opts.InboxSize
	if inbox <= 0 {
		inbox = DefaultInboxSize
	}
	c.inbox = make(chan Frame, inbox)
	c.qcond.L = &c.qmu
	c.g = life.New(context.Background())
	c.g.Own("signal", sig)
	c.g.Go("ctl-read", c.readLoop)
	c.g.Go("ctl-write", func(context.Context) { c.writeLoop() })
	return c, nil
}

// Close cancels I/O, closes the owned signal and joins both workers.
func (c *Conn) Close() error {
	c.closing.Store(true)
	c.fail(net.ErrClosed)
	c.stopQueues(net.ErrClosed)
	c.g.Fail(net.ErrClosed)
	return c.g.Close(-1)
}

// ReadFrame returns the next accepted frame that Intercept did not consume.
// It only waits on the inbox; it never touches the connection. When reading
// has ended, queued frames are returned first and then the reason reading
// ended: an I/O error, a frame-layer error (ErrBadMagic, ErrVersion,
// ErrZeroType, ErrFrameTooLarge, ErrTooManyUnknown, ErrFlood), a
// *life.PanicError or net.ErrClosed. If ctx ends first, its cause
// is returned.
func (c *Conn) ReadFrame(ctx context.Context) (Frame, error) {
	select {
	case f := <-c.inbox:
		return f, nil
	default:
	}
	select {
	case f := <-c.inbox:
		return f, nil
	case <-c.readDone:
		select {
		case f := <-c.inbox:
			return f, nil
		default:
			return Frame{}, c.readErr
		}
	case <-ctx.Done():
		return Frame{}, life.Cause(ctx)
	}
}

// Done is closed when the Conn stops being usable in either direction:
// reading ended, a write failed, or Close began. Err reports why.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns the first reason the Conn stopped, or nil while it is usable.
func (c *Conn) Err() error {
	select {
	case <-c.done:
		return c.err
	default:
		return nil
	}
}

// Stats returns the Conn's frame counters.
func (c *Conn) Stats() Stats {
	return Stats{
		FramesIn:  c.framesIn.Load(),
		FramesOut: c.framesOut.Load(),
		Discarded: c.discarded.Load(),
		Dropped:   c.dropped.Load(),
	}
}

func (c *Conn) fail(err error) {
	c.failOnce.Do(func() {
		c.err = err
		close(c.done)
	})
}
