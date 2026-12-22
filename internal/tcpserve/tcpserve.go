// Package tcpserve runs the accept loop of the library's small TCP services:
// bounded in connections, in total and per source, and leaving nothing behind.
package tcpserve

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/internal/netaddr"
)

// Limits bounds the connections served at a time.
type Limits struct {
	Conns     int
	PerSource int // per IPv4 address or IPv6 /64
}

const (
	minPause  = 5 * time.Millisecond
	maxPause  = time.Second
	maxErrors = 100 // accept errors in a row before the listener counts as broken
)

// Serve accepts connections until ln is closed or keeps failing and returns
// that error. handle runs in a goroutine of its own per connection; its
// context ends, and the connection is closed, when Serve stops. Serve waits
// for every handle and closes every connection, but not ln.
func Serve(ln net.Listener, limits Limits, handle func(ctx context.Context, conn net.Conn)) error {
	g := life.New(context.Background())
	defer func() { _ = g.Close(-1) }()
	var mu sync.Mutex
	total, bySource := 0, make(map[netip.Prefix]int)
	pause, failed := minPause, 0
	for {
		conn, err := ln.Accept()
		if err != nil {
			failed++
			if errors.Is(err, net.ErrClosed) || failed >= maxErrors {
				return err
			}
			// Mostly a lack of file descriptors: let connections end first.
			t := time.NewTimer(pause)
			<-t.C
			pause = min(2*pause, maxPause)
			continue
		}
		pause, failed = minPause, 0
		src := source(conn.RemoteAddr())
		mu.Lock()
		ok := total < limits.Conns && bySource[src] < limits.PerSource
		if ok {
			total++
			bySource[src]++
		}
		mu.Unlock()
		if !ok {
			_ = conn.Close()
			continue
		}
		g.Go("tcpserve.conn", func(ctx context.Context) {
			defer func() {
				mu.Lock()
				defer mu.Unlock()
				total--
				bySource[src]--
				if bySource[src] == 0 {
					delete(bySource, src)
				}
			}()
			stop := life.OnDone(ctx, func() { _ = conn.Close() })
			defer func() {
				if stop() {
					_ = conn.Close()
				}
			}()
			_ = life.Safe("tcpserve.handle", func() { handle(ctx, conn) })
		})
	}
}

func source(a net.Addr) netip.Prefix {
	ip := netaddr.Canon(netaddr.AddrPortOf(a)).Addr()
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits) // the zero Prefix, one source, for an unknown address
	return p
}
