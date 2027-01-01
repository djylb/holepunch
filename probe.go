package holepunch

import (
	"context"
	"math"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/netaddr"
	"github.com/djylb/holepunch/internal/probe"
	"github.com/djylb/holepunch/internal/socketconfig"
	"github.com/djylb/holepunch/internal/udpwire"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/udpsock"
)

// Probing constants.
const (
	probeSlack        = 500 * time.Millisecond // probing ends at probe_timeout_ms + 0.5 s
	keepaliveInterval = 10 * time.Second       // mapping refresh while waiting for summary or go
	implName          = "holepunch-go/1.0.0"
)

// famState is everything the session holds for one address family: its
// counters, its probing sockets and prober, and later its punching worker.
type famState struct {
	fam protocol.Family
	cnt famCounters

	// probing; written by the orchestrator before the prober starts, read-only
	// afterwards except second (set by openSecond on the prober goroutine)
	primary   *udpSock
	siblings  []*udpSock
	prober    atomic.Pointer[probe.Prober] // read by the read loops
	observers []nat.Observer               // the prober's observers of this family without the alt ones, by id
	mapping   *portMapping
	mu        sync.Mutex
	second    *udpSock
	result    probe.Result
	probed    bool // Run returned with at least one sample usable for the report
	bindErr   error

	worker    atomic.Pointer[worker] // published by the orchestrator at summary or go
	probeDone chan struct{}          // closed after the prober publishes its result
}

// table is the family's observation table, once probing produced one.
func (f *famState) table() *nat.ObsTable {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.result.Table
}

func (f *famState) probeSockets() []*udpSock {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*udpSock
	if f.primary != nil {
		out = append(out, f.primary)
	}
	if f.second != nil {
		out = append(out, f.second)
	}
	return append(out, f.siblings...)
}

// sockHandle is a probing socket as the prober sees it: write-only, through
// the send gate's probe class.
type sockHandle struct {
	rt   *runtime
	sock *udpSock
}

func (h sockHandle) ID() uint8             { return h.sock.id }
func (h sockHandle) Local() netip.AddrPort { return h.sock.local }
func (h sockHandle) WriteTo(b []byte, to netip.AddrPort) error {
	return h.rt.sender.SendRaw(h.rt.g.Context(), h.sock, to, b)
}

// stunOnly reports a family that is probed by STUN servers alone: the
// coordinator has no observer in this family.
func (rt *runtime) stunOnly(f protocol.Family) bool {
	return slices.ContainsFunc(rt.start.Probe.STUN, func(a netip.AddrPort) bool { return f.Matches(a.Addr().Unmap()) })
}

// probePhase binds the probing sockets of every family the server observes,
// starts the port mappings, runs the probers in parallel within
// probe_timeout_ms + probeSlack and writes probe_report — or, when no family
// produced a usable result, punch_result{ok:false}. A warm session
// (ProbeSpec.Warm) writes an early report as soon as the primary socket of
// one probed family has an answer. A cold incremental session can use a
// completed family while another family is silent. Once the summary arrives, unacknowledged
// families finish probing in parallel with punching and send the final report.
func (rt *runtime) probePhase() error {
	ctx := rt.g.Context()
	var fams []*famState
	for _, f := range []protocol.Family{protocol.FamilyUDP4, protocol.FamilyUDP6} {
		if !rt.allowsFamily(f) {
			continue
		}
		obs := nat.Observers(f, rt.start.Probe.Observers)
		if len(obs) == 0 && !rt.stunOnly(f) {
			continue
		}
		fs := rt.fam(f)
		// The prober's list under the same filter (nat.Observers), without
		// the alt observers and ordered by id: every observer here is one the
		// prober uses too.
		fs.observers = slices.DeleteFunc(obs, func(o nat.Observer) bool { return o.Alt })
		slices.SortFunc(fs.observers, func(a, b nat.Observer) int { return int(a.ID) - int(b.ID) })
		fams = append(fams, fs)
	}
	var bound []*famState
	for _, fs := range fams {
		if rt.bindProbePrimary(ctx, fs) {
			bound = append(bound, fs)
		}
	}
	for _, fs := range fams {
		if rt.opts.Sockets.LocalPort != 0 && udpsock.IsPortUnavailable(fs.bindErr) {
			return fail(protocol.ReasonLocalPortBindFailed, "local_port", fs.bindErr)
		}
	}
	if len(fams) != 0 && len(bound) == 0 {
		return fail(protocol.ReasonLocalPortBindFailed, "", fams[0].bindErr)
	}
	unprobed, err := rt.bindUnobserved(ctx)
	if err != nil {
		return fail(protocol.ReasonLocalPortBindFailed, "local_port", err)
	}
	if len(bound) == 0 {
		if len(unprobed) == 0 {
			return fail(protocol.ReasonNoProbeEndpoint, "no_observer", nil)
		}
		// A coordinator with no observers can only plan bounded direct
		// attempts against self-reported, globally reachable sockets.
		return rt.writeReport(nil, unprobed, false, 0)
	}
	for _, fs := range bound {
		rt.bindSiblings(ctx, fs)
	}
	rt.probes = life.New(ctx)
	pctx, pcancel := context.WithCancel(rt.probes.Context())
	// Reaching the limit is the end of probing, not a cancellation: the
	// probers return what they measured.
	probeEnd := rt.clk.AfterFunc(time.Duration(rt.timeouts.ProbeTimeoutMs)*time.Millisecond+probeSlack, func() {
		for _, fs := range bound {
			fs.prober.Load().Stop()
		}
	})
	var live, acked, measured atomic.Int32
	done := make(chan struct{})
	wake := make(chan struct{}, 1)
	notify := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	live.Store(int32(len(bound)))
	exited := func() {
		if live.Add(-1) == 0 {
			probeEnd.Stop()
			pcancel()
			close(done)
			notify()
		}
	}
	warm := rt.start.Probe.Warm
	incremental := rt.start.Probe.Incremental && len(bound) > 1
	multipath := incremental && rt.opts.Sockets.MaxPaths > 1
	if warm || incremental {
		rt.ctl.warmWake(wake)
		defer rt.ctl.warmWake(nil)
	}
	for _, fs := range bound {
		if len(rt.portMapMethods()) > 0 {
			fs.mapping = rt.startPortMap(fs.primary, rt.policy.PortMapping)
		}
		var onFirstAck func()
		if warm || multipath {
			onFirstAck = func() {
				acked.Or(1 << fs.fam.Index())
				notify()
			}
		}
		pr := rt.newProber(fs, onFirstAck)
		fs.prober.Store(pr)
		fs.probeDone = make(chan struct{})
		if !rt.probes.Go("probe:"+string(fs.fam), func(context.Context) {
			defer exited()
			defer close(fs.probeDone)
			res := pr.Run(pctx)
			fs.mu.Lock()
			fs.result = res
			fs.probed = res.Traits.Samples > 0
			fs.mu.Unlock()
			if incremental && res.Traits.Samples > 0 {
				measured.Or(1 << fs.fam.Index())
				notify()
			}
		}) {
			close(fs.probeDone)
			exited()
		}
	}
	// The probers return at the latest when probeEnd stops them.
	// Meanwhile the control link is watched: a failure, an abort or a fault
	// ends the session now rather than after probing.
	var reported int32
	for live.Load() > 0 {
		complete := measured.Load()
		ready := earlyFamilies(warm, multipath, acked.Load(), complete)
		progress := ready | complete<<2
		summary, selected := rt.ctl.probeSummary()
		if ready != 0 && !summary && (reported == 0 || incremental && progress != reported) {
			var readyFamilies []*famState
			for _, fs := range bound {
				if ready&(1<<fs.fam.Index()) != 0 {
					readyFamilies = append(readyFamilies, fs)
				}
			}
			if err := rt.writeReport(readyFamilies, unprobed, true, complete); err != nil {
				pcancel()
				<-done
				return err
			}
			reported = progress
		}
		if reported != 0 && summary {
			// Only the probers supplying evidence for the first round must
			// release their sockets before prepare starts hairpin or firing.
			pending := false
			for _, fs := range bound {
				if selected&(1<<fs.fam.Index()) != 0 {
					fs.prober.Load().Stop()
					<-fs.probeDone
				} else {
					pending = true
				}
			}
			if !pending || live.Load() == 0 {
				<-done
				break
			}
			rt.timing.probe = rt.clk.Now().Sub(rt.startAt)
			rt.probes.Go("probe:final-report", func(ctx context.Context) {
				<-done
				if ctx.Err() == nil {
					if err := rt.writeReport(bound, unprobed, false, 0); err != nil {
						rt.ctl.fault(classify(rt.callerCtx, err))
					}
				}
			})
			return nil
		}
		if _, _, early := waitControl(ctx, rt.ctl, wake, nil, nil); early != nil {
			pcancel()
			<-done
			return early
		}
	}
	rt.timing.probe = rt.clk.Now().Sub(rt.startAt)
	return rt.writeReport(bound, unprobed, false, 0)
}

// earlyFamilies keeps two responsive families together when the caller
// requested backup paths. A silent family cannot hold up a measured one.
func earlyFamilies(warm, multipath bool, acked, complete int32) int32 {
	if multipath {
		if acked == 3 {
			return 0 // the final report will carry both measurements
		}
		return complete
	}
	if warm {
		return acked | complete
	}
	return complete
}

// bindUnobserved binds a primary socket for each family the server has no
// observer for but this host has a global address in: the server may run
// that family with unverified, Direct-only targets, which needs this
// side's socket and its self-reported addresses.
//
// The pinned port unavailable fails the session: the caller asked for it.
func (rt *runtime) bindUnobserved(ctx context.Context) ([]*famState, error) {
	var out []*famState
	for _, fs := range rt.fams {
		if !rt.allowsFamily(fs.fam) || fs.primary != nil || len(nat.Observers(fs.fam, rt.start.Probe.Observers)) > 0 {
			continue
		}
		a := rt.preferredAddr(fs.fam)
		if !a.IsValid() || a.IsUnspecified() {
			a = globalAddr(fs.fam, rt.hosts)
		}
		if !netaddr.Public(a) {
			continue
		}
		s, err := rt.socks.openPrimary(ctx, fs.fam, a)
		if err != nil {
			if rt.opts.Sockets.LocalPort != 0 && udpsock.IsPortUnavailable(err) {
				return out, err
			}
			continue
		}
		fs.primary = s
		out = append(out, fs)
	}
	return out, nil
}

// bindProbePrimary reserves the family primary before siblings consume socket capacity.
func (rt *runtime) bindProbePrimary(ctx context.Context, fs *famState) bool {
	if local := localAddrs(fs.fam, rt.hosts); len(local) == 1 {
		rt.socks.setSoleAddr(fs.fam, local[0])
	}
	s, err := rt.socks.openPrimary(ctx, fs.fam, rt.preferredAddr(fs.fam))
	if err != nil {
		fs.bindErr = err
		return false
	}
	fs.primary = s
	return true
}

func (rt *runtime) bindSiblings(ctx context.Context, fs *famState) {
	want := min(int(rt.start.Probe.Siblings), protocol.MaxSiblings)
	idx := nat.IndexSibling
	for _, h := range rt.hosts {
		if len(fs.siblings) >= want {
			break
		}
		a := h.addr
		if !h.lanAddr() || !fs.fam.Matches(a) || netaddr.Unusable(a) || a.IsLinkLocalUnicast() || a == fs.primary.local.Addr() {
			continue
		}
		sib, err := rt.socks.open(ctx, fs.fam, netip.AddrPortFrom(a, 0), PurposeSibling, idx, primaryRecvBuffer)
		if err != nil {
			continue
		}
		fs.siblings = append(fs.siblings, sib)
		idx++
	}
}

func (rt *runtime) allowsFamily(f protocol.Family) bool {
	return socketconfig.AllowsFamily(f, rt.opts.Sockets.Families, rt.start.Probe.Families)
}

// preferredAddr is the bind address of a family's primary socket.
func (rt *runtime) preferredAddr(f protocol.Family) netip.Addr {
	for _, a := range rt.opts.Sockets.LocalAddrs {
		if f.Matches(a) && !a.IsUnspecified() {
			return a
		}
	}
	for _, a := range rt.ifacePrefer {
		if f.Matches(a) {
			return a
		}
	}
	return netip.Addr{}
}

// newProber builds the prober of fs, wiring the second-socket opener and
// onFirstAck (nil: none).
func (rt *runtime) newProber(fs *famState, onFirstAck func()) *probe.Prober {
	sibs := make([]probe.SocketHandle, len(fs.siblings))
	for i, s := range fs.siblings {
		sibs[i] = sockHandle{rt, s}
	}
	openSecond := func() (probe.SocketHandle, error) {
		s, err := rt.socks.open(rt.g.Context(), fs.fam, netip.AddrPortFrom(fs.primary.local.Addr(), 0),
			PurposeProbe, nat.IndexSecond, primaryRecvBuffer)
		if err != nil {
			return nil, err
		}
		fs.mu.Lock()
		fs.second = s
		fs.mu.Unlock()
		return sockHandle{rt, s}, nil
	}
	spec := probe.Spec{
		Codec:      rt.codec,
		Probe:      rt.start.Probe,
		Family:     fs.fam,
		Timeout:    time.Duration(rt.timeouts.ProbeTimeoutMs) * time.Millisecond,
		Clock:      rt.clk,
		OnFirstAck: onFirstAck,
	}
	return probe.New(spec, sockHandle{rt, fs.primary}, sibs, openSecond)
}

// writeReport builds probe_report from the families that produced a result,
// or fails with the most informative family failure when none did. An early
// report takes live rows and includes measured traits for completed families.
// The final report also carries the clock sample and port mappings.
func (rt *runtime) writeReport(bound, unprobed []*famState, early bool, measured int32) error {
	var reports []protocol.FamilyReport
	var caps []protocol.FamilyCaps
	var clk protocol.ClockSample
	failures := map[protocol.Reason]famFailure{} // each family failure as it came first
	for _, fs := range bound {
		if early {
			fr := fs.prober.Load().Table().Snapshot()
			fr.Traits = protocol.Traits{Family: fs.fam}
			if measured&(1<<fs.fam.Index()) != 0 {
				fs.mu.Lock()
				fr.Traits = fs.result.Traits
				fs.mu.Unlock()
			}
			fr.LocalAddrs = localAddrs(fs.fam, rt.hosts)
			fr.Overlay = rt.overlayAddrs(fs)
			reports = append(reports, fr)
			caps = append(caps, protocol.FamilyCaps{Family: fs.fam, LowTTL: rt.lowTTLCapable(fs)})
			continue
		}
		fs.mu.Lock()
		res, ok := fs.result, fs.probed
		fs.mu.Unlock()
		status := protocol.StatusOK
		if !ok {
			status = protocol.StatusFail
			r := res.Failure
			if r == "" {
				r = protocol.ReasonProbeTimeout
			}
			if _, seen := failures[r]; !seen {
				failures[r] = famFailure{detail: res.Detail, panic: res.Panic}
			}
		}
		rt.progress(progressEvent{stage: stageProbeDone, status: status, detail: protocol.Detail(res.Failure), family: fs.fam,
			counters: map[string]uint32{"sent": uint32(res.Sent.Primary + res.Sent.Second + res.Sent.Sibling), "icmp": res.Sent.ICMP}})
		// Without observers the addresses of the host itself may do.
		if !ok && (len(fs.observers) != 0 || !globalAddr(fs.fam, rt.hosts).IsValid()) {
			continue
		}
		fr := res.Table.Snapshot()
		fr.Failure = res.Failure
		fr.Traits = res.Traits
		fr.LocalAddrs = localAddrs(fs.fam, rt.hosts)
		fr.Overlay = rt.overlayAddrs(fs)
		if fs.mapping != nil {
			fr.PortMap, fr.PortMapFailed = fs.mapping.takeReport(), fs.mapping.failed()
		}
		reports = append(reports, fr)
		caps = append(caps, protocol.FamilyCaps{Family: fs.fam, LowTTL: rt.lowTTLCapable(fs)})
		if clk.RTTMs == 0 || (res.Clock.RTTMs > 0 && res.Clock.RTTMs < clk.RTTMs) {
			clk = res.Clock
		}
	}
	for _, fs := range unprobed {
		reports = append(reports, protocol.FamilyReport{
			Family: fs.fam, Failure: protocol.ReasonNoProbeEndpoint,
			Sockets:    []protocol.SocketReport{{ID: fs.primary.id, Kind: protocol.SocketPrimary, Local: fs.primary.local}},
			LocalAddrs: localAddrs(fs.fam, rt.hosts),
			Overlay:    rt.overlayAddrs(fs),
		})
		caps = append(caps, protocol.FamilyCaps{Family: fs.fam, LowTTL: rt.lowTTLCapable(fs)})
	}
	if len(reports) == 0 {
		// The detail goes along, and the panic: a prober that panicked
		// failed its family with internal, detail panic:<where>, and the
		// session's Error.Err is that *PanicError.
		r := probeFailure(failures)
		f := failures[r]
		var cause error
		if f.panic != nil {
			cause = f.panic
		}
		return fail(r, f.detail, cause)
	}
	rep := protocol.ProbeReport{
		SessionID: rt.start.SessionID,
		Role:      rt.role,
		Control:   protocol.ControlSpec{Version: rt.start.Control.Version, Features: rt.features},
		Caps: protocol.ClientCaps{Impl: implName, Families: caps, MaxSockets: rt.policy.Budget.MaxSockets,
			PortMap: rt.portMapMethods()},
		Families:  reports,
		Clock:     clk,
		Transport: protocol.Transport{Mode: rt.opts.TransportMode, Data: rt.opts.TransportData},
		Mode:      acceptedMode(rt.start.Mode, rt.opts.Mode == protocol.ModeBackground),
		Early:     early,
	}
	if err := sendElapsed(rt.ctl, rep, rt.startAt, func(r *protocol.ProbeReport, ms uint32) { r.ElapsedMs = ms }); err != nil {
		return rt.ctl.sendFailure("probe_report", err)
	}
	if rt.phases.current() == protocol.PhaseProbing {
		rt.phases.advance(protocol.PhaseReported, "probe_reported", rt.clk.Now())
	}
	return nil
}

// famFailure is how a family's probing failed: the prober's detail and, when
// a panic inside it failed the family, the recovered panic.
type famFailure struct {
	detail protocol.Detail
	panic  *life.PanicError
}

// acceptedMode is the mode a client accepts: background only when
// the server offered it and the caller asked for it.
func acceptedMode(offer protocol.SessionMode, accept bool) protocol.SessionMode {
	if offer == protocol.ModeBackground && accept {
		return protocol.ModeBackground
	}
	return ""
}

// probeFailure picks the family failure reported when every family failed:
// the one closest to working, since it says the most about this network.
func probeFailure(seen map[protocol.Reason]famFailure) protocol.Reason {
	for _, r := range []protocol.Reason{protocol.ReasonProbeTimeout, protocol.ReasonUDPBlocked,
		protocol.ReasonLocalPortBindFailed, protocol.ReasonNoProbeEndpoint} {
		if _, ok := seen[r]; ok {
			return r
		}
	}
	for r := range seen {
		return r
	}
	return protocol.ReasonProbeTimeout
}

// lowTTLCapable reports whether the family can send low-TTL packets: the
// policy allows it and the primary socket can set its TTL.
func (rt *runtime) lowTTLCapable(fs *famState) bool {
	if rt.policy.LowTTL != nil && !*rt.policy.LowTTL {
		return false
	}
	return fs.primary.hop.ok
}

func (rt *runtime) portMapMethods() []protocol.PortMapMethod {
	if rt.mapper == nil {
		return nil
	}
	var out []protocol.PortMapMethod
	for _, m := range []protocol.PortMapMethod{protocol.PortMapPCP, protocol.PortMapNATPMP, protocol.PortMapUPnP} {
		if rt.policy.PortMapping.Enabled(m) {
			out = append(out, m)
		}
	}
	return out
}

// elapsedMs is a local monotonic duration in whole milliseconds, within
// the wire field's range.
func elapsedMs(from, to time.Time) uint32 {
	d := to.Sub(from)
	if d < 0 {
		return 0
	}
	return uint32(min(d/time.Millisecond, math.MaxUint32))
}

// sendKeepalive refreshes the probing sockets' mappings while the session
// waits for summary or go: one probe from each probing socket to the
// family's observer 0.
func (rt *runtime) sendKeepalive() {
	ctx := rt.g.Context()
	for _, fs := range rt.fams {
		if len(fs.observers) == 0 {
			continue
		}
		for _, s := range fs.probeSockets() {
			rt.probeObserver(ctx, s, fs.observers[0], 0, nil)
		}
	}
}

// sandwichTag marks a probe with the SANDWICH TLV: the round and phase of a
// sandwich or refresh probe.
type sandwichTag struct{ round, phase uint8 }

// probeObserver sends one probe without WANT flags from s to the natprobe
// observer obs through the gate's probe class (natprobe counts it against
// the session's probe budget): seq is the probe's, 0 for the next one; sw,
// when set, marks it as a sandwich or refresh probe.
func (rt *runtime) probeObserver(ctx context.Context, s *udpSock, obs nat.Observer, seq uint32, sw *sandwichTag) {
	h := udpwire.Header{Type: udpwire.TProbe, Seq: seq, Cand: udpwire.NoCand, Aux: uint16(obs.ID)}
	var t *udpwire.TLVs
	if sw != nil {
		t = &udpwire.TLVs{}
		t.Sandwich.Round, t.Sandwich.Phase, t.Sandwich.Set = sw.round, sw.phase, true
	}
	_ = rt.sender.Send(ctx, s, netaddr.Canon(obs.Addr), &h, t, sendOpt{class: classProbe, stage: txProbe})
}
