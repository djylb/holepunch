package coord

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/timeshim"
)

// coordinator timings.
const (
	housekeepEvery = 10 * time.Second // quota table and memory TTL sweeps
	memorySweepMax = 1024             // memory entries scanned per housekeeping round
)

// coordinator creates and supervises sessions. Its methods are safe for
// concurrent use.
type coordinator struct {
	cfg     engineConfig
	set     settings
	root    *life.Group // housekeeping and the event dispatcher
	limiter *limiter
	disp    *dispatcher // nil without an Observer
	ctr     counters
	salt    []byte // StrategyKey salt when Memory is not the built-in memory
	seed    maphash.Seed

	// session groups derive from sessCtx; Close cancels it with holepunch.ErrClosed,
	// which ends every session with server_shutdown.
	sessCtx        context.Context
	cancelSessions context.CancelCauseFunc

	randMu sync.Mutex // engineConfig.Rand need not be safe for concurrent use

	mu      sync.Mutex
	live    int           // sessions whose Result is not delivered yet (EvClosed queued, OnResult returned)
	drained chan struct{} // closed once closed and live == 0
	index   [16]indexShard
	closed  bool
	drainOK bool

	closeOnce sync.Once
	closeDone chan struct{}
	closeErr  error
}

type indexShard struct {
	mu sync.Mutex
	m  map[string]*session
}

// New validates cfg and starts a coordinator: its housekeeping goroutine and,
// with an Observer, its event dispatcher.
func newEngine(cfg engineConfig) (c *coordinator, err error) {
	if perr := life.Safe("coord.new", func() { c, err = newCoordinator(cfg) }); perr != nil {
		return nil, fmt.Errorf("coord: new: %w", perr)
	}
	return c, err
}

// newCoordinator builds the coordinator and starts its goroutines last, after
// everything that can fail (engineConfig.Rand), so that a failed New leaves nothing
// running.
func newCoordinator(cfg engineConfig) (*coordinator, error) {
	set, err := newSettings(cfg)
	if err != nil {
		return nil, err
	}
	c := &coordinator{
		cfg:       cfg,
		set:       set,
		root:      life.New(context.Background()),
		limiter:   newLimiter(set.limits, set.clock.Now()),
		seed:      maphash.MakeSeed(),
		drained:   make(chan struct{}),
		closeDone: make(chan struct{}),
	}
	switch m, ok := set.memory.(*memory); {
	case ok:
		c.salt = m.salt
	case len(cfg.StrategySalt) > 0:
		c.salt = slices.Clone(cfg.StrategySalt)
	default:
		c.salt = make([]byte, memSaltSize)
		if err := c.readRand(c.salt); err != nil {
			return nil, err
		}
	}
	for i := range c.index {
		c.index[i].m = make(map[string]*session)
	}
	c.sessCtx, c.cancelSessions = context.WithCancelCause(context.Background())
	if cfg.Observer != nil {
		c.disp = &dispatcher{
			wake:    make(chan struct{}, 1),
			limit:   set.limits.ObserverQueue,
			fn:      cfg.Observer,
			dropped: func() { c.ctr.eventsDropped.Add(1) },
			panics:  func() { c.ctr.panics.Add(1) },
		}
		c.root.Go("coord.observer", c.disp.run)
	}
	c.root.Go("coord.housekeeping", c.housekeep)
	return c, nil
}

// readRand fills b from engineConfig.Rand.
func (c *coordinator) readRand(b []byte) error {
	c.randMu.Lock()
	defer c.randMu.Unlock()
	_, err := io.ReadFull(c.set.rand, b)
	return err
}

// Lookup returns the live session with the given id.
func (c *coordinator) Lookup(sessionID string) (*session, bool) {
	sh := c.shard(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	s, ok := sh.m[sessionID]
	return s, ok
}

// Len returns the number of live sessions.
func (c *coordinator) Len() int {
	n := 0
	for i := range c.index {
		sh := &c.index[i]
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

// Stats returns a snapshot of the coordinator's counters.
func (c *coordinator) Stats() engineStats {
	s := c.ctr.snapshot()
	s.DestinationLimited = c.limiter.destinationLimited.Load()
	s.SessionsActive = int64(c.Len())
	s.KeyEntries, s.ActiveByKey, s.KeysEvicted, s.KeyTableFull = c.limiter.keyStats()
	if m, ok := c.set.memory.(*memory); ok {
		s.MemoryEntries = int64(m.len())
	}
	return s
}

// Memory returns the strategy memory, for callers that report outcomes of
// their own: an upper-layer transport that failed on a confirmed path is
// Report(key, Result.Winner.Variant, MemFailure), key being Result.StrategyKey
// decoded from hex. The key has no transport dimension (StrategyMemory).
func (c *coordinator) Memory() strategyMemory { return c.set.memory }

// Close ends all sessions and joins the dispatcher and housekeeping.
// A recovered panic does not skip a later shutdown step.
func (c *coordinator) Close() error {
	c.closeOnce.Do(func() {
		// Deferred so that later and concurrent callers are released
		// whatever happens in the shutdown.
		defer close(c.closeDone)
		c.closeErr = c.shutdown()
	})
	<-c.closeDone
	return c.closeErr
}

// shutdown is Close's work. Every step runs in its own recover boundary, so a
// failing step skips no later one: the sessions are always ended and the
// root group always closed.
func (c *coordinator) shutdown() error {
	var errs closeErrs
	c.closeStep(&errs, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.closed = true
		c.checkDrained()
	})
	c.closeStep(&errs, func() { errs.add(faultinject.Point(fiClose)) })
	c.closeStep(&errs, func() { c.cancelSessions(&holepunch.Error{Reason: protocol.ReasonServerShutdown}) })
	<-c.drained
	c.closeStep(&errs, func() { errs.add(c.root.Close(-1)) })
	return errs.err()
}

// closeStep runs one step of Close in a recover boundary; a panic is
// reported, counted and kept for Close's result.
func (c *coordinator) closeStep(errs *closeErrs, fn func()) {
	if err := callout(fiClose, "", fn); err != nil {
		c.noteCallbackPanic("", err)
		errs.add(err)
	}
}

// closeErrs collects the failures of Close's steps in order.
type closeErrs []error

func (e *closeErrs) add(err error) {
	if err != nil {
		*e = append(*e, err)
	}
}

// err is nil, the only failure as it is, or every failure joined.
func (e *closeErrs) err() error {
	if len(*e) == 1 {
		return (*e)[0]
	}
	return errors.Join(*e...)
}

// checkDrained closes drained once the coordinator is closed and every
// session is done. Callers hold c.mu.
func (c *coordinator) checkDrained() {
	if c.closed && c.live == 0 && !c.drainOK {
		c.drainOK = true
		close(c.drained)
	}
}

// sessionGone is called once a session's Result is delivered.
func (c *coordinator) sessionGone() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.live--
	c.checkDrained()
}

func (c *coordinator) shard(id string) *indexShard {
	return &c.index[maphash.String(c.seed, id)%uint64(len(c.index))]
}

// unindex removes s from the index if it is still the session of its id.
func (c *coordinator) unindex(s *session) {
	sh := c.shard(s.id)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.m[s.id] == s {
		delete(sh.m, s.id)
	}
}

func (c *coordinator) emit(ev event) { c.disp.emit(ev) }

// noteCallbackPanic counts a panic of user code and reports it as an event.
func (c *coordinator) noteCallbackPanic(sessionID string, err error) {
	c.ctr.panics.Add(1)
	ev := event{Kind: evInternalError, SessionID: sessionID}
	_ = life.Safe("coord.error_event", func() {
		ev.At = c.set.clock.Now()
		ev.Detail = protocol.Detail(err.Error())
		if pe, ok := errors.AsType[*life.PanicError](err); ok {
			ev.Detail = protocol.Detail(pe.Where())
			ev.Data = panicInfo{Value: pe.Error(), Stack: pe.Stack()}
		}
	})
	c.emit(ev)
}

// housekeep sweeps the quota table, the strategy memory and the Registry
// every 10 s until the coordinator closes.
func (c *coordinator) housekeep(ctx context.Context) {
	t := timeshim.NewTimer(c.set.clock, housekeepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.callout("", "coord.housekeeping", "", c.sweep)
			t.Reset(housekeepEvery)
		}
	}
}

// sweeper is the optional Sweep of a StrategyMemory (the built-in one has it).
type sweeper interface {
	Sweep(now time.Time, limit int) int
}

func (c *coordinator) sweep() {
	now := c.set.clock.Now()
	c.limiter.sweep(now)
	if m, ok := c.set.memory.(sweeper); ok {
		m.Sweep(now, memorySweepMax)
	}
}
