//go:build load && unix

package e2e

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/ablation"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/internal/nat"
	"github.com/djylb/holepunch/internal/wiretype"
	"github.com/djylb/holepunch/nattest"
	"github.com/djylb/holepunch/protocol"
)

// Load tests: the coordinator's control plane with 1000 sessions of scripted
// clients (TestLoadControlPlane), and the whole chain with 1000 pairs of real
// clients (TestLoadClients). Run with -tags load, on Unix (getrusage);
// HOLEPUNCH_E2E_LOAD_N changes the number of sessions (pairs).

const envLoadN = "HOLEPUNCH_E2E_LOAD_N"

// loadN is the number of sessions of a load test.
func loadN(t *testing.T) int {
	t.Helper()
	v, err := envCount(envLoadN)
	if err != nil {
		t.Fatal(err)
	}
	if v > 0 {
		return v
	}
	return 1000
}

// usage is the process's resource use.
type usage struct {
	cpu    time.Duration // user + system
	maxRSS float64       // bytes
}

// processUsage reads getrusage(RUSAGE_SELF).
func processUsage() usage {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return usage{}
	}
	rss := float64(ru.Maxrss)
	if runtime.GOOS == "linux" {
		rss *= 1024 // KiB on Linux, bytes on darwin
	}
	return usage{cpu: time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), maxRSS: rss}
}

// sampler records the peaks of goroutines and heap while a load test runs.
type sampler struct {
	stop       chan struct{}
	done       chan struct{}
	once       sync.Once
	goroutines atomic.Int64
	heapInuse  atomic.Uint64
}

// samplePeriod is how often the sampler looks.
const samplePeriod = 50 * time.Millisecond

func startSampler() *sampler {
	s := &sampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		tick := time.NewTicker(samplePeriod)
		defer tick.Stop()
		var ms runtime.MemStats
		for {
			if g := int64(runtime.NumGoroutine()); g > s.goroutines.Load() {
				s.goroutines.Store(g)
			}
			runtime.ReadMemStats(&ms)
			if ms.HeapInuse > s.heapInuse.Load() {
				s.heapInuse.Store(ms.HeapInuse)
			}
			select {
			case <-s.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return s
}

// end stops the sampler and waits for it; it is idempotent, so that a test
// may also defer it.
func (s *sampler) end() {
	s.once.Do(func() { close(s.stop) })
	<-s.done
}

// heapInuse returns the live heap after a collection.
func heapInuse() uint64 {
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapInuse
}

// scripted is a client that speaks the control protocol by script, for the
// control-plane load:
// it answers pings by itself (in the controlwire Intercept, as the runtime
// does) and plays report, ready, round_result{confirmed} and punch_result.
type scripted struct {
	role  protocol.Role
	conn  *controlwire.Conn
	pub   netip.AddrPort
	local netip.AddrPort
}

func newScripted(nc net.Conn, role protocol.Role, pub, local netip.AddrPort) (*scripted, error) {
	s := &scripted{role: role, pub: pub, local: local}
	cw, err := controlwire.NewConn(holepunch.StreamSignal(nc), controlwire.ConnOptions{Side: controlwire.SideClient, Intercept: s.intercept})
	if err != nil {
		return nil, err
	}
	s.conn = cw
	return s, nil
}

func (s *scripted) intercept(cw *controlwire.Conn, f controlwire.Frame) bool {
	if f.Type != wiretype.Ping {
		return false
	}
	p, err := msgframe.Unmarshal[protocol.Ping](f)
	if err != nil {
		return true
	}
	at := f.At
	_ = cw.SendFunc(wiretype.Pong, func(now time.Time) ([]byte, error) {
		fr, err := msgframe.Encode(protocol.PongFor(p, at, now))
		return fr.Payload, err
	})
	return true
}

// next reads the next frame of a type, skipping assists and others.
func (s *scripted) next(ctx context.Context, typ wiretype.Type) (controlwire.Frame, error) {
	for {
		f, err := s.conn.ReadFrame(ctx)
		if err != nil {
			return f, err
		}
		if f.Type == typ {
			return f, nil
		}
		if f.Type == wiretype.Abort {
			return f, errors.New("e2e: scripted client aborted")
		}
	}
}

func (s *scripted) send(ctx context.Context, m protocol.Message) error {
	f, err := msgframe.Encode(m)
	if err != nil {
		return err
	}
	return s.conn.WriteFrame(ctx, f)
}

// run plays one session; park holds the client in summarized (before
// ready) until it is closed.
func (s *scripted) run(ctx context.Context, peer netip.AddrPort, summarized chan<- struct{}, park <-chan struct{}) error {
	defer func() { _ = s.conn.Close() }()
	f, err := s.next(ctx, wiretype.PunchStart)
	if err != nil {
		return err
	}
	start, err := msgframe.Unmarshal[protocol.PunchStart](f)
	if err != nil {
		return err
	}
	tr := protocol.Traits{Mapping: protocol.MapEIM, MappingConf: protocol.ConfHigh, Filtering: protocol.FiltPDF,
		FilteringConf: protocol.ConfHigh, PortAlloc: protocol.AllocPreserving, PortAllocConf: protocol.ConfHigh,
		PublicIP: s.pub.Addr(), Observed: s.pub, Samples: 3}
	rep := protocol.ProbeReport{
		SessionID: start.SessionID, Role: s.role,
		Control: protocol.ControlSpec{Version: wiretype.Version, Features: protocol.AcceptFeatures(start.Control.Features, protocol.SupportedFeatures())},
		// An outstanding mapping makes the coordinator wait for both ready
		// frames. This is the protocol state in which the idle window and
		// the dispatch latency from the second ready can be measured.
		Caps: protocol.ClientCaps{Impl: "e2e-load", MaxSockets: 8, PortMap: []protocol.PortMapMethod{protocol.PortMapPCP},
			Families: []protocol.FamilyCaps{{Family: protocol.FamilyUDP4, LowTTL: true}}},
		ElapsedMs: 5, Transport: protocol.Transport{Mode: "quic"},
		Families: []protocol.FamilyReport{{Family: protocol.FamilyUDP4, Traits: tr, LocalAddrs: []netip.Addr{s.local.Addr()},
			Sockets: []protocol.SocketReport{{ID: nat.SocketID(protocol.FamilyUDP4, nat.IndexPrimary), Kind: protocol.SocketPrimary, Local: s.local,
				Rows: []protocol.RowReport{{Observer: 0, Observed: s.pub, FirstSeq: 1, RTTMs: 10}}}}}},
	}
	if err := s.send(ctx, &rep); err != nil {
		return err
	}
	if f, err = s.next(ctx, wiretype.ProbeSummary); err != nil {
		return err
	}
	sum, err := msgframe.Unmarshal[protocol.ProbeSummary](f)
	if err != nil {
		return err
	}
	select {
	case summarized <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-park:
	case <-ctx.Done():
		return ctx.Err()
	}
	ready := protocol.PunchReady{SessionID: sum.SessionID, Role: s.role, ElapsedMs: 1}
	for _, side := range sum.Plan.Round1.Sides {
		ready.Families = append(ready.Families, protocol.FamilyReady{Family: side.Family, Sockets: side.Sockets})
	}
	if err := s.send(ctx, &ready); err != nil {
		return err
	}
	if f, err = s.next(ctx, wiretype.PunchGo); err != nil {
		return err
	}
	g, err := msgframe.Unmarshal[protocol.PunchGo](f)
	if err != nil {
		return err
	}
	time.Sleep(time.Duration(g.DelayMs) * time.Millisecond)
	path := &protocol.PathInfo{Family: protocol.FamilyUDP4, Local: s.local, Remote: peer, Round: 1, Epoch: 1, CandKind: protocol.CandDirect, Kind: protocol.PathPublic, RTTMs: 10}
	rr := protocol.RoundResult{SessionID: sum.SessionID, Role: s.role, Round: 1, ElapsedMs: 1, Status: protocol.RoundConfirmed, Path: path,
		Families: []protocol.FamilyOutcome{{Family: protocol.FamilyUDP4, Hit: true, Sent: 4, Recv: 2}}}
	if err := s.send(ctx, &rr); err != nil {
		return err
	}
	done := *path
	done.ConfirmedBy = protocol.ConfirmedByAck
	pr := protocol.PunchResult{SessionID: sum.SessionID, Role: s.role, OK: true, Phase: protocol.PhaseDone, Path: &done}
	if err := s.send(ctx, &pr); err != nil {
		return err
	}
	select {
	case <-s.conn.Done():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// loadAddr returns the i-th scripted client's public and local endpoints.
func loadAddr(i int) (pub, local netip.AddrPort) {
	pub = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 40000)
	local = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 9, byte(i >> 8), byte(i)}), 40000)
	return pub, local
}

// Control-plane load targets.
const (
	ctlLoadStartRate          = 100 // sessions started per second
	ctlLoadGoroutinesPerSess  = 5
	ctlLoadGoroutineSlack     = 16
	ctlLoadDispatchP99        = 5 * time.Millisecond
	ctlLoadPairStartRate      = 500
	ctlLoadScriptedGoroutines = 3 // per scripted client: controlwire reader and writer, the script
)

// loadPeer identifies each scripted role independently of its test address.
func loadPeer(index int, sig holepunch.Signal) coord.Peer {
	return coord.Peer{ID: strconv.AppendInt(nil, int64(index), 10), Signal: sig}
}

// pairStartRate times admission and delivery of punch_start to both peers.
// In-memory signaling isolates the host from the delayed transport used below.
func pairStartRate(ctx context.Context, h *coord.Host, n int) (float64, error) {
	ctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var clients []holepunch.Signal
	defer func() {
		stop()
		for _, sig := range clients {
			_ = sig.Close()
		}
		wg.Wait()
	}()
	start := time.Now()
	for i := range n {
		a, x := holepunchtest.SignalPair()
		b, y := holepunchtest.SignalPair()
		clients = append(clients, a, b)
		done := make(chan error, 1)
		wg.Go(func() {
			_, err := pairPeers(ctx, h, loadPeer(2*i, x), loadPeer(2*i+1, y), coord.PairOptions{})
			done <- err
		})
		for _, sig := range []holepunch.Signal{a, b} {
			msg, err := sig.Recv(ctx)
			if err != nil {
				select {
				case err = <-done:
				default:
				}
				return 0, fmt.Errorf("pair %d did not start: %w", i, err)
			}
			f, err := controlwire.ParseMessage(msg, nil)
			if err != nil || f.Type != wiretype.PunchStart {
				return 0, fmt.Errorf("pair %d: expected punch_start, got %v (%v)", i, f.Type, err)
			}
		}
	}
	return float64(n) / time.Since(start).Seconds(), nil
}

// TestLoadControlPlane drives scripted clients through Host.Open in NoObserver
// mode. It measures admission throughput, goroutines and heap per active pair,
// dispatch latency and frame activity on idle links.
func TestLoadControlPlane(t *testing.T) {
	n := loadN(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	net0 := nattest.NewNetwork(nattest.WithEventLog(0))
	defer func() { _ = net0.Close() }()
	h, err := coord.NewHost(ctx, coord.HostConfig{Policy: holepunchtest.AllowAll(), NoObserver: true, Timeouts: e2eTimeouts(),
		TTL:    coord.TTLConfig{BindTimeout: 30 * time.Second, ReadyTimeout: 15 * time.Second},
		Limits: coord.Limits{NewSessions: coord.Rate{PerSec: 1000, Burst: 1000}, MaxPending: 4096}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	rate, err := pairStartRate(ctx, h, n)
	if err != nil {
		t.Fatal(err)
	}

	runtime.GC()
	g0, heap0, u0 := runtime.NumGoroutine(), heapInuse(), processUsage()
	smp := startSampler()
	defer smp.end()
	park := make(chan struct{})
	sessions := make([][2]*tap, n)
	summarized := make(chan struct{}, 2*n)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var okPairs, failed atomic.Int64
	var firstErr error
	record := func(err error) {
		if err != nil && failed.Add(1) == 1 {
			firstErr = err
			cancel()
		}
	}
	tick := time.NewTicker(time.Second / ctlLoadStartRate)
	defer tick.Stop()
	for i := range n {
		select {
		case <-tick.C:
		case <-ctx.Done():
			wg.Wait()
			t.Fatalf("pair %d: %v", i, firstErr)
		}
		var peers [2]coord.Peer
		for r := range peers {
			a, b := net0.Pipe(nattest.PipeConfig{DelayAB: 10 * time.Millisecond, DelayBA: 10 * time.Millisecond})
			tp := newTap(b)
			tp.light = true
			sessions[i][r] = tp
			peers[r] = loadPeer(2*i+r, holepunch.StreamSignal(tp))
			pub, local := loadAddr(2*i + r)
			peer, _ := loadAddr(2*i + 1 - r)
			cl, err := newScripted(a, roles[r], pub, local)
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() { record(cl.run(ctx, peer, summarized, park)) })
		}
		wg.Go(func() {
			_, err := pairPeers(ctx, h, peers[0], peers[1], coord.PairOptions{})
			if err == nil {
				okPairs.Add(1)
			}
			record(err)
		})
	}

	// Wait for both summaries on every pair before observing an idle second.
	for range 2 * n {
		select {
		case <-summarized:
		case <-ctx.Done():
			wg.Wait()
			t.Fatalf("waiting for summaries: %v (%v)", ctx.Err(), firstErr)
		}
	}
	time.Sleep(2 * time.Second) // allow the final scheduled pings to arrive
	runtime.GC()
	gPark, heapPark := runtime.NumGoroutine(), heapInuse()
	frameCount := func() int64 {
		var frames int64
		for _, taps := range sessions {
			frames += taps[0].frames.Load() + taps[1].frames.Load()
		}
		return frames
	}
	f0 := frameCount()
	time.Sleep(time.Second)
	f1 := frameCount()
	close(park)
	wg.Wait()
	smp.end()
	u1 := processUsage()

	var lat []float64
	for _, taps := range sessions {
		lastReady, goAt := readyToGo(taps)
		if !lastReady.IsZero() && !goAt.IsZero() {
			lat = append(lat, ms(goAt.Sub(lastReady)))
		}
	}
	q := quant(lat)
	// Each blocking Pair call accounts for one caller in addition to both scripts.
	serverG := float64(gPark-g0-(1+ctlLoadScriptedGoroutines*2)*n) / float64(n)
	perSession := float64(int64(heapPark)-int64(heap0)) / float64(n)
	t.Logf("control plane: %d pairs, admission %.0f/s, server goroutines %.2f/pair (park), heap %.1f KiB/pair (park, clients and pipes included), "+
		"dispatch p50 %.2f ms p99 %.2f ms (n=%d), idle frames %d in 1 s, CPU %v, max RSS %.1f MiB, peak goroutines %d, peak heap %.1f MiB, ok %d, failed %d (%v)",
		n, rate, serverG, perSession/1024, q.P50, pctl(lat, 0.99), q.N, f1-f0, u1.cpu-u0.cpu, u1.maxRSS/(1<<20),
		smp.goroutines.Load(), float64(smp.heapInuse.Load())/(1<<20), okPairs.Load(), failed.Load(), firstErr)
	if failed.Load() != 0 || okPairs.Load() != int64(n) || len(lat) != n {
		t.Errorf("%d/%d pairs succeeded, %d dispatch samples, %d failures: %v", okPairs.Load(), n, len(lat), failed.Load(), firstErr)
	}
	if serverG > ctlLoadGoroutinesPerSess+float64(ctlLoadGoroutineSlack)/float64(n) {
		t.Errorf("%.2f server goroutines per pair, bound %d", serverG, ctlLoadGoroutinesPerSess)
	}
	if p := pctl(lat, 0.99); p > ms(scaled(ctlLoadDispatchP99)) {
		t.Errorf("go dispatch p99 %.2f ms, bound %v", p, scaled(ctlLoadDispatchP99))
	}
	if rate < ctlLoadPairStartRate {
		t.Errorf("admission %.0f pairs/s, want ≥ %d/s", rate, ctlLoadPairStartRate)
	}
	if f1 != f0 {
		t.Errorf("%d frames on idle links within a second", f1-f0)
	}
	if err := h.Close(); err != nil {
		t.Errorf("host close: %v", err)
	}
	if err := net0.Close(); err != nil {
		t.Errorf("network close: %v", err)
	}
	goroutines.VerifyNone(t)
}

// readyToGo returns when the coordinator read the second punch_ready and
// when it wrote the first go, from a session's two taps.
func readyToGo(taps [2]*tap) (lastReady, goAt time.Time) {
	for _, tp := range taps {
		for _, ev := range tp.log() {
			switch {
			case ev.Dir == toServer && ev.Type == wiretype.PunchReady && ev.At.After(lastReady):
				lastReady = ev.At
			case ev.Dir == toClient && ev.Type == wiretype.PunchGo && (goAt.IsZero() || ev.At.Before(goAt)):
				goAt = ev.At
			}
		}
	}
	return lastReady, goAt
}

// pctl returns the p-quantile (nearest rank) of xs, or -1.
func pctl(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return -1
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	i := int(float64(len(s))*p+0.999999) - 1
	return s[max(min(i, len(s)-1), 0)]
}

// clientLoadMix is the mix of the client load: 800 PRC×PRC, 150 FC×SYMSEQ,
// 50 PRC×SYMSEQ out of 1000.
var clientLoadMix = []struct {
	cell  string
	share int // per mille
}{{"v4/PRC-PRC", 800}, {"v4/FC-SYMSEQ", 150}, {"v4/PRC-SYMSEQ", 50}}

// Client load targets.
const (
	clientLoadBaselineRuns   = 20
	clientLoadSuccessSlack   = 0.02
	clientLoadHeapPerSession = 1 << 20
)

// TestLoadClients runs 1000 pairs of real clients through one coordinator and
// one natprobe at once, after a single-pair baseline of each
// cell, and records the success rates, CPU time, peak RSS, goroutines and
// heap per session; everything must be released at the end.
func TestLoadClients(t *testing.T) {
	n := loadN(t)
	byName := map[string]*cell{}
	for _, c := range cells() {
		byName[c.name] = c
	}
	// Baseline: each cell alone.
	base := map[string]float64{}
	for _, m := range clientLoadMix {
		ok := 0
		for i := range clientLoadBaselineRuns {
			cr, _ := runOnce(t, byName[m.cell], cellSeed("load/"+m.cell, i), ablation.Set{}, false)
			if cr.m.OK {
				ok++
			}
		}
		base[m.cell] = float64(ok) / clientLoadBaselineRuns
	}

	w := newWorld(t, worldConfig{seed: suite().seed, eventLog: -1,
		limits: coord.Limits{NewSessions: coord.Rate{PerSec: -1}, MaxPending: 4096, MaxSessions: 4096}})
	defer func() { _ = w.close() }() // a failed test's; the close below reports its errors
	var runs []*run
	var kinds []string
	for _, m := range clientLoadMix {
		c := byName[m.cell]
		for range n * m.share / 1000 {
			sides := c.build(w)
			r := newRun(w, sides, sessionSpec{lightTaps: true})
			runs = append(runs, r)
			kinds = append(kinds, m.cell)
		}
	}
	runtime.GC()
	g0, heap0, u0 := runtime.NumGoroutine(), heapInuse(), processUsage()
	smp := startSampler()
	defer smp.end()
	start := time.Now()
	var wg sync.WaitGroup
	for _, r := range runs {
		wg.Go(r.execute)
	}
	wg.Wait()
	elapsed := time.Since(start)
	smp.end()
	u1 := processUsage()
	ok := map[string]int{}
	total := map[string]int{}
	for i, r := range runs {
		total[kinds[i]]++
		if r.out[0].ok() && r.out[1].ok() {
			ok[kinds[i]]++
		}
	}
	for _, r := range runs {
		if err := r.closeSessions(); err != nil {
			t.Error(err)
		}
	}
	open := 0
	for _, r := range runs {
		open += r.sides[0].host.OpenSockets() + r.sides[1].host.OpenSockets()
	}
	peakHeap := smp.heapInuse.Load()
	perClient := float64(int64(peakHeap)-int64(heap0)) / float64(2*len(runs))
	t.Logf("clients: %d pairs in %v, CPU %v (%.1f cores), max RSS %.1f MiB, peak goroutines %d (baseline %d), peak heap %.1f MiB, %.1f KiB per client session",
		len(runs), elapsed.Round(time.Millisecond), u1.cpu-u0.cpu, (u1.cpu-u0.cpu).Seconds()/elapsed.Seconds(),
		u1.maxRSS/(1<<20), smp.goroutines.Load(), g0, float64(peakHeap)/(1<<20), perClient/1024)
	for _, m := range clientLoadMix {
		rate := float64(ok[m.cell]) / float64(max(total[m.cell], 1))
		t.Logf("%s: %d/%d (%.1f%%), single-pair baseline %.0f%%", m.cell, ok[m.cell], total[m.cell], 100*rate, 100*base[m.cell])
		if rate < base[m.cell]-clientLoadSuccessSlack {
			t.Errorf("%s: success %.1f%% under load, baseline %.0f%% − 2 pts", m.cell, 100*rate, 100*base[m.cell])
		}
	}
	if perClient > clientLoadHeapPerSession {
		t.Errorf("%.0f KiB per client session, bound %d KiB", perClient/1024, clientLoadHeapPerSession>>10)
	}
	if open != 0 {
		t.Errorf("%d sockets open after every session closed", open)
	}
	if err := w.close(); err != nil {
		t.Error(err)
	}
	goroutines.VerifyNone(t)
}
