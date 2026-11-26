package ratelimit

import (
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// The source limiter's LRU: a full shard evicts its least recently used
// prefix, whose state starts over.
func TestSourceLimiterLRU(t *testing.T) {
	l := NewPrefixes(Rate{PerSec: 1, Burst: 1}, Shards) // one node per shard
	var a, b netip.Addr
	for x := netip.IPv4Unspecified().Next(); ; x = x.Next() { // two prefixes of the same shard
		k := prefixKey(x)
		if !a.IsValid() {
			a = x
			continue
		}
		if (k.p*0x9E3779B97F4A7C15)>>60 == (prefixKey(a).p*0x9E3779B97F4A7C15)>>60 {
			b = x
			break
		}
	}
	if !l.Allow(a, 0) || l.Allow(a, 0) {
		t.Fatal("bucket of a")
	}
	if !l.Allow(b, 0) || !l.Allow(a, 0) {
		t.Fatal("the evicted prefix must start over")
	}
	var nilL *Prefixes
	if !nilL.Allow(a, 0) {
		t.Fatal("a disabled limiter refuses")
	}
}

// The source limiter allocates nothing up front for its bound: a large
// table costs what a small one does until sources arrive.
func TestSourceLimiterLazy(t *testing.T) {
	small := testing.AllocsPerRun(5, func() { runtime.KeepAlive(NewPrefixes(Rate{PerSec: 1, Burst: 1}, Shards)) })
	large := testing.AllocsPerRun(5, func() { runtime.KeepAlive(NewPrefixes(Rate{PerSec: 1, Burst: 1}, 1<<24)) })
	if large > small {
		t.Fatalf("construction allocates %v at size 16, %v at 1<<24", small, large)
	}
	l := NewPrefixes(Rate{PerSec: 1, Burst: 1}, 1<<24)
	if l == nil {
		t.Fatal("no limiter for a positive rate")
	}
	ip := netip.IPv4Unspecified()
	for range 1000 {
		ip = ip.Next()
		l.Allow(ip, int64(time.Hour))
	}
	held := 0
	for i := range l.shards {
		held += cap(l.shards[i].nodes)
	}
	if held > 4*1000 {
		t.Fatalf("%d nodes held for 1000 sources", held)
	}
}
