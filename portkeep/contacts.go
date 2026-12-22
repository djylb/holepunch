package portkeep

import (
	"net/netip"
	"sync"
	"time"
)

const (
	maxContacts = 1 << 16
	// contactMemory is longer than NATs are required to remember an idle
	// connection (RFC 5382: 2 h 4 min).
	contactMemory = 3 * time.Hour
)

// contacts remembers the addresses the kept port sent to: a NAT may admit
// those and nobody else, so they prove nothing about strangers.
type contacts struct {
	mu   sync.Mutex
	last map[netip.Addr]time.Time
	full time.Time // when an address last had no room
}

func (c *contacts) add(ip netip.Addr) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.last[ip]; !known && len(c.last) >= maxContacts {
		if now.Sub(c.full) > time.Minute { // not for every packet
			for k, t := range c.last {
				if now.Sub(t) > contactMemory {
					delete(c.last, k)
				}
			}
		}
		if len(c.last) >= maxContacts {
			c.full = now
			return
		}
	}
	if c.last == nil {
		c.last = make(map[netip.Addr]time.Time)
	}
	c.last[ip] = now
}

// stranger reports whether ip was certainly not contacted.
func (c *contacts) stranger(ip netip.Addr) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, known := c.last[ip]
	return (!known || time.Since(t) > contactMemory) && (c.full.IsZero() || time.Since(c.full) > contactMemory)
}
