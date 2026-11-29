package coord

import (
	"cmp"
	"context"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/ablation"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/internal/wiretype"
	"github.com/djylb/holepunch/protocol"
)

// Identity sizes.
const (
	sessionIDBytes = 18
	seedBytes      = 32
)

// session creation creates a session; it needs no connection yet. It pre-generates
// both punch_start messages, registers the probe route with the Registry,
// reserves both client keys' quotas and arms the bind deadline.
//
// Errors: holepunch.ErrClosed; server_busy (session count, pending count, creation rate or
// a key's limit); natprobe.ErrRouteInUse, ErrConflict or ErrRegistryFull from
// the Registry; a *protocol.ValidationError with Reason invalid_argument for
// invalid options.
func (c *coordinator) createSession(opts sessionOptions) (s *session, err error) {
	if perr := life.Safe("coord.new_session", func() { s, err = c.newSession(opts) }); perr != nil {
		return nil, fmt.Errorf("coord: new session: %w", perr)
	}
	return s, err
}

func (c *coordinator) newSession(opts sessionOptions) (*session, error) {
	if c.isClosed() {
		return nil, holepunch.ErrClosed
	}
	now := c.set.clock.Now()
	id, token, wire, rng, err := c.identity(opts)
	if err != nil {
		return nil, err
	}
	if opts.PreferredFamily != "" && !opts.PreferredFamily.Valid() {
		return nil, argumentError("preferred_family", "unknown address family %q", opts.PreferredFamily)
	}
	if !opts.Mode.Valid() {
		return nil, argumentError("mode", "unknown session mode %q", opts.Mode)
	}
	background := opts.Mode == protocol.ModeBackground
	ab := ablation.From(opts.Parent)
	to := c.set.timeouts
	switch {
	case opts.Timeouts != nil:
		to = opts.Timeouts.Normalize()
	case background:
		// The slow birthday's 45 s window after the cheap round.
		to.HandshakeTimeoutMs = max(to.HandshakeTimeoutMs, backgroundHandshakeMs)
	}
	if ab.NoRounds {
		to.MaxRounds = 1
	}
	pol := c.sessionPolicy(opts.Policy, background)
	t := c.set.cfg.TTL.resolve(to)

	var probes [2]protocol.ProbeSpec
	for r := range probes {
		if probes[r], err = c.probeSpec(roleOf(r), &opts, ab.SinglePortProbe); err != nil {
			return nil, err
		}
		spec := &probes[r]
		spec.Warm = c.warmFor(opts.ClientKeys[r], ab)
		spec.Incremental = c.incrementalFor(*spec)
	}

	s := &session{
		c:               c,
		id:              id,
		epoch:           now,
		labels:          opts.Labels,
		parent:          opts.Parent,
		keys:            opts.ClientKeys,
		token:           token,
		wire:            wire,
		to:              to,
		ttl:             t,
		budget:          pol.Budget,
		offer:           opts.Mode,
		preferredFamily: opts.PreferredFamily,
		ablate:          ab,
		wake:            make(chan struct{}, 1),
		quit:            make(chan struct{}),
		done:            make(chan struct{}),
	}
	for r := range s.starts {
		p := pol.Clone()
		s.starts[r] = protocol.PunchStart{
			SessionID: id,
			Role:      roleOf(r),
			Token:     token,
			Wire:      wire,
			Control:   c.controlSpec(probes[r], ab),
			Probe:     probes[r],
			Timeouts:  to,
			Policy:    &p,
			Mode:      opts.Mode,
		}
		s.starts[r].Timeouts.SummaryWaitMs = summaryWaitMs(t.bind, to, t)
		if _, err := msgframe.Encode(s.starts[r]); err != nil {
			return nil, fmt.Errorf("coord: punch_start for %s: %w (%w)", roleOf(r), argumentError("punch_start", "the options make an invalid punch_start"), err)
		}
	}

	q, dim, err := c.limiter.reserveSession(now, opts.ClientKeys, opts.admission)
	if err != nil {
		c.ctr.rateLimited.Add(1)
		c.emit(event{Kind: evRateLimited, At: now, SessionID: id, Reason: protocol.ReasonServerBusy,
			Labels: opts.Labels, Data: rateLimitedData{Dimension: dim, Key: limitedKey(dim, opts.ClientKeys)}})
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.limiter.release(now, &q)
		}
	}()

	if reg := c.cfg.Registry; reg != nil {
		s.unobserved = unobservedFamilies(probes)
		before := c.set.clock.Now()
		h, err := nat.RegisterProbe(reg, nat.Registration{
			SessionID: id,
			Route:     wire.RouteID,
			Token:     token,
			TTL:       t.bind + ms(to.ProbeTimeoutMs) + t.reportSlack + registrySlack,
		})
		if err != nil {
			return nil, err
		}
		s.handle = h
		for r := range s.starts {
			h.Announce(roleOf(r), s.starts[r].Probe.Observers)
		}
		s.regAt = registeredAt(h.Registered(), before, c.set.clock.Now()).Sub(now)
		defer func() {
			if !ok {
				h.Close()
			}
		}()
	}

	s.st = sessionState{
		state:    stateCreated,
		deadline: t.bind,
		expireAt: lifetime(t, to),
		rng:      rng,
		quota:    q,
		plan:     planState{planner: c.set.planner, memory: c.set.memory},
	}
	if ab.NoMemory {
		s.st.plan.memory = nil
	}
	s.refs.Store(1)
	if perr := life.Safe("coord.new_session", func() { err = s.start(now, &ok) }); perr != nil {
		if ok {
			// The session was live already: it ends, and releases what it
			// holds.
			s.finish(internalTerm(perr))
		}
		return nil, fmt.Errorf("coord: new session: %w", perr)
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// start makes s live. Under the session mutex, so that nothing reaches s
// before it is complete, it admits s and only then creates what can end it —
// its context, its timer and the context watches: finish, which needs the
// mutex, never runs on a session that is not admitted. live turns true on
// admission; from then on the session owns its reservations and ends through
// finish.
func (s *session) start(now time.Time, live *bool) error {
	c := s.c
	s.mu.Lock()
	if err := c.admit(s); err != nil {
		s.mu.Unlock()
		return err
	}
	*live = true
	s.refs.Add(1) // joins the initial off-lock timer installation on shutdown
	s.group = life.New(c.sessCtx)
	s.timerAt = s.ttl.bind
	s.timerDirty = true
	c.emit(event{Kind: evCreated, At: now, SessionID: s.id, Labels: s.labels})
	s.mu.Unlock()
	defer s.release()
	s.watchContext(s.group.Context(), s.onGroupDone, &s.stopWatch)
	if s.parent != nil {
		s.watchContext(s.parent, s.onParentDone, &s.stopParent)
	}
	s.flushTimer()
	return nil
}

// watchContext installs a cancellation watch outside the session lock. A
// parent may execute its own Context or AfterFunc methods synchronously.
func (s *session) watchContext(ctx context.Context, fn func(), field *func() bool) {
	stop := context.AfterFunc(ctx, fn)
	s.mu.Lock()
	closed := s.st.state == stateClosed
	if !closed {
		*field = stop
	}
	s.mu.Unlock()
	if closed {
		stop()
	}
}

// registeredAt is the instant of a natprobe registration on the
// coordinator's clock, the origin of the planner's FireAt axis.
// natprobe's own timestamp reg is exact — it is the origin of the slot times
// and of Traits.PortAnchorMs — when the Registry runs on the coordinator's
// clock, as by default (both use the system clock): it then lies between
// the readings taken before and after Register. A Registry on another clock
// has readings that mean nothing on this one; the clamp then leaves the
// nearer reading, off by the duration of Register only.
func registeredAt(reg, before, after time.Time) time.Time {
	switch {
	case reg.Before(before):
		return before
	case reg.After(after):
		return after
	}
	return reg
}

// admit makes s a live, indexed session, unless the coordinator closed or
// the id is in use.
func (c *coordinator) admit(s *session) error {
	sh := c.shard(s.id)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if _, dup := sh.m[s.id]; dup {
		return argumentError("session_id_in_use", "another live session has this id")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return holepunch.ErrClosed
	}
	c.live++
	sh.m[s.id] = s
	return nil
}

func (c *coordinator) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// limitedKey names the key a refused dimension concerned.
func limitedKey(dim string, keys [2]string) string {
	switch dim {
	case "initiator_key", "initiator_key_rate":
		return keys[0]
	case "responder_key":
		return keys[1]
	}
	return ""
}

// identity returns the session id, token and wire spec, generated where the
// options leave them empty, and the session's own random source (round seeds
// and plan ids), seeded from engineConfig.Rand.
func (c *coordinator) identity(opts sessionOptions) (string, protocol.Token, protocol.WireSpec, *rand.Rand, error) {
	var buf [sessionIDBytes + len(protocol.Token{}) + len(protocol.RouteID{}) + seedBytes]byte
	if err := c.readRand(buf[:]); err != nil {
		return "", protocol.Token{}, protocol.WireSpec{}, nil, fmt.Errorf("coord: randomness: %w", err)
	}
	idb, tb := buf[:sessionIDBytes], buf[sessionIDBytes:sessionIDBytes+32]
	rb, sb := buf[sessionIDBytes+32:sessionIDBytes+48], buf[sessionIDBytes+48:]
	var seed [seedBytes]byte
	copy(seed[:], sb)
	rng := rand.New(rand.NewChaCha8(seed))

	id := opts.SessionID
	if id == "" {
		id = base64.RawURLEncoding.EncodeToString(idb)
	}
	var token protocol.Token
	if opts.Token == "" {
		copy(token[:], tb)
	} else if err := token.UnmarshalText([]byte(opts.Token)); err != nil {
		return "", token, protocol.WireSpec{}, nil, argumentError("token", "malformed session token")
	}
	wire := opts.Wire
	if wire == (protocol.WireSpec{}) {
		copy(wire.RouteID[:], rb)
		pad := udpwire.NewPadPolicy(rng)
		wire.PayloadMin, wire.PayloadMax = pad.Min, pad.Max
	}
	if !validWire(wire) {
		return "", token, wire, nil, argumentError("wire", "wire spec out of range")
	}
	return id, token, wire, rng, nil
}

// validWire checks the wire ranges: route set, payload_min in [48, 160],
// payload_max − payload_min in [64, 256], payload_max <= 1024.
func validWire(w protocol.WireSpec) bool {
	d := int(w.PayloadMax) - int(w.PayloadMin)
	return !w.RouteID.IsZero() && w.PayloadMin >= 48 && w.PayloadMin <= 160 && d >= 64 && d <= 256 && w.PayloadMax <= 1024
}

// sessionPolicy is the session's policy: the options' policy or the
// configured one, its budget defaulted and clamped to the operator ceiling
// (protocol.SessionBudgetLimit: balanced and aggressive birthday tiers need
// AllowExtreme).
func (c *coordinator) sessionPolicy(p *protocol.Policy, background bool) protocol.Policy {
	src := c.cfg.Policy
	if p != nil {
		src = p
	}
	var pol protocol.Policy
	if src != nil {
		pol = src.Clone()
	}
	if background {
		// A field the policy leaves unset takes the Background default, the
		// slow birthday's sockets and targets; a set one stands.
		bg := protocol.BackgroundBudget()
		pol.Budget.MaxSockets = cmp.Or(pol.Budget.MaxSockets, bg.MaxSockets)
		pol.Budget.MaxDistinctTargets = cmp.Or(pol.Budget.MaxDistinctTargets, bg.MaxDistinctTargets)
	}
	pol.Budget = protocol.TightenBudget(pol.Budget, protocol.SessionBudgetLimit(c.cfg.Budget.AllowExtreme))
	return pol
}

// backgroundHandshakeMs is the handshake timeout of a Background session
// without its own Timeouts: the cheap round and the slow birthday's 45 s
// window, within the 60 s the protocol allows.
const backgroundHandshakeMs = 60000

// probeSpec returns role's ProbeSpec: the options' spec, engineConfig.Probe or
// engineConfig.DefaultProbe. singlePort (ablation SinglePortProbe) keeps one
// observer per family and no extra, alt, second socket, sibling or STUN.
func (c *coordinator) probeSpec(role protocol.Role, opts *sessionOptions, singlePort bool) (protocol.ProbeSpec, error) {
	var spec protocol.ProbeSpec
	switch over := opts.InitiatorProbe; {
	case role == protocol.RoleResponder && opts.ResponderProbe != nil:
		spec = *opts.ResponderProbe
	case role == protocol.RoleInitiator && over != nil:
		spec = *over
	case c.cfg.Probe != nil:
		var err error
		if perr := life.Safe("coord.probe", func() { spec, err = c.cfg.Probe(role, opts) }); perr != nil {
			err = perr
		}
		if err != nil {
			return spec, fmt.Errorf("coord: probe spec for %s: %w", role, err)
		}
	default:
		spec = c.cfg.DefaultProbe
	}
	return prepareProbe(spec, opts.Families, singlePort), nil
}

func prepareProbe(spec protocol.ProbeSpec, families []protocol.Family, singlePort bool) protocol.ProbeSpec {
	spec = spec.Clone()
	spec.Families = slices.Clone(families)
	spec.Observers = slices.DeleteFunc(spec.Observers, func(o protocol.ObserverSpec) bool {
		return !socketconfig.AllowsFamily(protocol.FamilyOf(o.Addr.Addr()), families)
	})
	spec.STUN = slices.DeleteFunc(spec.STUN, func(a netip.AddrPort) bool {
		return !socketconfig.AllowsFamily(protocol.FamilyOf(a.Addr()), families)
	})
	if spec.V == 0 {
		spec.V = protocol.ProbeSpecVersion
	}
	spec.RTTHintMs = 0 // a fresh link has no sample yet
	if singlePort {
		spec = singlePortSpec(spec)
	}
	return spec
}

// warmFor reports whether a client of key may start warm (not
// engineConfig.noWarm): the coordinator merges with natprobe, has a traits memory,
// and the client a key the memory can know it by.
func (c *coordinator) warmFor(key string, ab ablation.Set) bool {
	return !c.cfg.noWarm && !c.set.unverified && c.set.traits != nil && key != "" && !ab.NoMemory
}

func (c *coordinator) controlSpec(probe protocol.ProbeSpec, ab ablation.Set) protocol.ControlSpec {
	control := protocol.ControlSpec{Version: wiretype.Version}
	if c.cfg.Registry != nil && !ab.NoSandwich {
		control.Features = append(control.Features, protocol.FeatureSandwich)
	}
	if probe.Incremental {
		control.Features = append(control.Features, protocol.FeatureLateFamily)
	}
	return control
}

func (c *coordinator) incrementalFor(spec protocol.ProbeSpec) bool {
	var families [2]bool
	for _, o := range spec.Observers {
		if !o.Alt {
			families[protocol.FamilyOf(o.Addr.Addr()).Index()] = true
		}
	}
	return !c.set.unverified && families[0] && families[1]
}

func singlePortSpec(spec protocol.ProbeSpec) protocol.ProbeSpec {
	var keep []protocol.ObserverSpec
	seen := map[protocol.Family]bool{}
	for _, o := range spec.Observers {
		f := protocol.FamilyOf(o.Addr.Addr())
		if o.Alt || seen[f] {
			continue
		}
		seen[f] = true
		keep = append(keep, o)
	}
	spec.Observers = keep
	spec.ExtraReply, spec.SecondSocket, spec.Siblings, spec.STUN = false, false, 0, nil
	return spec
}

// summaryWaitMs is the server's promise in punch_start: the probing
// deadline is at most untilBind + probe_timeout + ReportSlack away.
func summaryWaitMs(untilBind time.Duration, to protocol.Timeouts, t ttl) uint32 {
	d := untilBind + ms(to.ProbeTimeoutMs) + t.reportSlack
	return uint32(clampDur(d, time.Second, time.Minute) / time.Millisecond)
}

// lifetime is the defensive cap on a session's life: the sum of the
// stage deadlines, plus a second.
func lifetime(t ttl, to protocol.Timeouts) time.Duration {
	return t.bind + ms(to.ProbeTimeoutMs) + t.reportSlack + t.ready + ms(to.HandshakeTimeoutMs) + t.punchSlack +
		max(t.linger, 0) + max(t.grace, 0) + time.Second
}

// unobservedFamilies lists the families for which a role's probe spec has
// no observer: natprobe cannot verify that family's endpoints.
func unobservedFamilies(specs [2]protocol.ProbeSpec) []protocol.Family {
	var out []protocol.Family
	for _, f := range [...]protocol.Family{protocol.FamilyUDP6, protocol.FamilyUDP4} {
		for _, sp := range specs {
			if !slices.ContainsFunc(sp.Observers, func(o protocol.ObserverSpec) bool { return f.Matches(o.Addr.Addr()) }) {
				out = append(out, f)
				break
			}
		}
	}
	return out
}
