package holepunch

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/faultinject"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

// PortMapper creates port mappings (UPnP, NAT-PMP, PCP) for a session's
// primary sockets. Pass portmapper.New(...) in Options.Sockets.PortMapper to enable
// it; the root package itself never links a port-mapping implementation.
type PortMapper interface {
	// Map requests an external mapping for conn's local port. release must
	// be idempotent, stop any renewal and delete the mapping, and return
	// within 2 s. Map must honour ctx. conn is the session's own socket,
	// passed only so that Map can read its LocalAddr.
	Map(ctx context.Context, conn net.PacketConn, policy protocol.PortMappingPolicy) (info protocol.PortMappingInfo, release func() error, err error) //holepunch:callback
}

// portMapBudget bounds a mapping attempt: it runs alongside probing
// and never holds up probe_report; a late result goes into punch_ready.
const portMapBudget = 2500 * time.Millisecond

// Fault-injection point names (internal/faultinject; string constants so the
// default build compiles the calls away).
const fiPortmapMap = "portmap.map"

// portMapping is the mapping attempt of one family's primary socket. The
// shared socket owns its lease. Otherwise the session group owns the release of
// a losing socket's mapping, and the winning one moves to Session.Close.
type portMapping struct {
	sock *udpSock

	mu       sync.Mutex
	done     bool
	ok       bool
	reported bool // already sent in probe_report or punch_ready
	info     protocol.PortMappingInfo
	closer   *releaseCloser
}

// result returns the finished mapping, if any.
func (m *portMapping) result() (protocol.PortMappingInfo, *releaseCloser, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.info, m.closer, m.done && m.ok
}

// takeReport returns the wire form of a finished mapping the first time it is
// asked for, so a mapping is reported once: in probe_report when it finished
// before, in punch_ready when it finished later.
func (m *portMapping) takeReport() *protocol.PortMapReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.done || !m.ok || m.reported {
		return nil
	}
	m.reported = true
	r := m.info.Report()
	return &r
}

// failed reports that the attempt ended without a mapping.
func (m *portMapping) failed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.done && !m.ok
}

// releaseCloser adapts a mapping's release function to io.Closer for the
// session group; it is idempotent on its own, whatever the mapper does.
type releaseCloser struct {
	once    sync.Once
	release func() error
	err     error
}

func (r *releaseCloser) Close() error {
	r.once.Do(func() {
		if p := life.Safe("portmap.release", func() { r.err = r.release() }); p != nil {
			r.err = p
		}
	})
	return r.err
}

func mapPort(ctx context.Context, mapper PortMapper, conn net.PacketConn, policy protocol.PortMappingPolicy, cnt *sessionCounters) (protocol.PortMappingInfo, *releaseCloser) {
	var info protocol.PortMappingInfo
	var release func() error
	err := faultinject.Point(fiPortmapMap)
	if err == nil {
		if p := life.Safe("portmap.map", func() { info, release, err = mapper.Map(ctx, conn, policy) }); p != nil {
			err = p
			cnt.callbackPanics.Add(1)
		}
	}
	if release == nil {
		return info, nil
	}
	rc := &releaseCloser{release: release}
	if err != nil {
		// A partial mapping must be given back even on failure.
		_ = rc.Close()
		return info, nil
	}
	return info, rc
}

// startPortMap runs the mapping attempt of sock in a session goroutine.
func (rt *runtime) startPortMap(sock *udpSock, policy protocol.PortMappingPolicy) *portMapping {
	m := &portMapping{sock: sock}
	name := "portmap:" + string(sock.fam)
	started := rt.g.Go(name, func(gctx context.Context) {
		ctx, cancel := context.WithCancel(gctx)
		defer cancel()
		t := rt.clk.AfterFunc(portMapBudget, cancel)
		defer t.Stop()
		var info protocol.PortMappingInfo
		var ok bool
		var rc *releaseCloser
		if c, shared := sock.conn.(*sharedConn); shared {
			info, ok = c.sh.borrowMapping(ctx, rt.mapper, policy, &rt.cnt)
		} else {
			info, rc = mapPort(ctx, rt.mapper, sock.conn, policy, &rt.cnt)
			ok = rc != nil && rt.g.Own(name, rc)
		}
		m.mu.Lock()
		m.done, m.ok, m.info, m.closer = true, ok, info, rc
		m.mu.Unlock()
		status, detail := protocol.StatusOK, protocol.Detail(info.Method)
		if !ok {
			status, detail = protocol.StatusFail, ""
		}
		rt.progress(progressEvent{stage: stagePortmapReady, status: status, detail: detail, family: sock.fam})
	})
	if !started {
		m.done = true
	}
	return m
}

// A mapper with renewable, revocable leases can expose its live grants.
// A mapper implementing only Map keeps its grant valid until release.
type currentMapper interface {
	CurrentMapping(protocol.PortMappingInfo) (protocol.PortMappingInfo, bool) //holepunch:callback
}

// One attempt belongs to the physical socket. Closing an individual
// session only stops that session waiting for the result.
type sharedMapping struct {
	ready  chan struct{}
	mapper PortMapper
	info   protocol.PortMappingInfo
	closer *releaseCloser
}

func (m *sharedMapping) close() {
	<-m.ready
	if m.closer != nil {
		_ = m.closer.Close()
	}
}

func (sh *portShare) borrowMapping(ctx context.Context, mapper PortMapper, policy protocol.PortMappingPolicy, cnt *sessionCounters) (protocol.PortMappingInfo, bool) {
	for ctx.Err() == nil {
		sh.mu.Lock()
		if sh.closing {
			sh.mu.Unlock()
			break
		}
		m := sh.mapping
		created := m == nil
		if created {
			m = &sharedMapping{ready: make(chan struct{}), mapper: mapper}
			sh.mapping = m
			if !sh.g.Go("portmap:shared", func(parent context.Context) {
				defer close(m.ready)
				setup, cancel := context.WithCancel(parent)
				defer cancel()
				timer := sh.clock.AfterFunc(portMapBudget, cancel)
				defer timer.Stop()
				m.info, m.closer = mapPort(setup, mapper, sh.conn, policy, cnt)
				if m.closer == nil {
					sh.forgetMapping(m)
				}
			}) {
				close(m.ready)
			}
		}
		sh.mu.Unlock()
		if !waitFor(ctx, m.ready) || m.closer == nil {
			break
		}
		info := m.info
		if source, ok := m.mapper.(currentMapper); ok {
			var live bool
			if p := life.Safe("portmap.current", func() { info, live = source.CurrentMapping(m.info) }); p != nil {
				cnt.callbackPanics.Add(1)
				break
			}
			if !live {
				_ = m.closer.Close()
				sh.forgetMapping(m)
				if created {
					break
				}
				continue
			}
		}
		return info, info.External.IsValid() && policy.Enabled(info.Method)
	}
	return protocol.PortMappingInfo{}, false
}

func (sh *portShare) forgetMapping(m *sharedMapping) {
	sh.mu.Lock()
	if sh.mapping == m {
		sh.mapping = nil
	}
	sh.mu.Unlock()
}
