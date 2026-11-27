package broker

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/djylb/holepunch/coord"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/standalone/proto"
	"github.com/djylb/timeshim"
)

// DefaultMaxHosts is the registry bound used when Config.MaxHosts is zero.
const DefaultMaxHosts = 65536

// Errors of the registration and matching service.
var (
	ErrClosed          = errors.New("broker: closed")
	ErrInvalidRequest  = errors.New("broker: invalid request")
	ErrHostNotFound    = errors.New("broker: host not found")
	ErrHostExists      = errors.New("broker: host ID held by a live registration")
	ErrPendingFull     = errors.New("broker: pending request limit reached")
	ErrRegistryFull    = errors.New("broker: host registry full")
	ErrRefused         = errors.New("broker: open refused")
	ErrSessionNotFound = errors.New("broker: session not found")
)

// Config configures a Broker.
type Config struct {
	// Host configures the pairing host that the broker owns.
	Host coord.HostConfig
	// MaxPending bounds requests awaiting their two dedicated streams,
	// including requests currently in Authorize. Zero selects 2048.
	MaxPending int
	// JoinTimeout bounds the rendezvous from Open through both Offers.
	// Zero selects 15 seconds.
	JoinTimeout time.Duration
	// OnResult receives each completed Pair with its outer request ID.
	OnResult func(string, coord.PairResult, error) //holepunch:callback
	// Authorize decides whether a dialer may open a session with a host and
	// returns the session's AccessPolicy; an error refuses the open
	// (ErrRefused). nil allows every open with an empty policy. It is called
	// outside every lock, inside a recover boundary: a panic refuses the
	// open.
	Authorize func(OpenRequest, HostInfo) (proto.AccessPolicy, error) //holepunch:callback
	// MaxHosts bounds the registry; 0 means DefaultMaxHosts.
	MaxHosts int
}

// Broker is the host registry and matchmaker. Create it with New.
type Broker struct {
	host        *coord.Host
	group       *life.Group
	clock       timeshim.Clock
	joinTimeout time.Duration
	onResult    func(string, coord.PairResult, error)
	maxPending  int
	pending     int
	authorize   func(OpenRequest, HostInfo) (proto.AccessPolicy, error)
	maxHosts    int

	mu       sync.Mutex
	hosts    map[string]*Host
	sessions map[string]*Session
	closed   bool

	closeOnce sync.Once
	closeErr  error
}

// New creates the registry and starts its pairing host. ctx bounds startup.
func New(ctx context.Context, cfg Config) (*Broker, error) {
	if cfg.MaxHosts < 0 || cfg.MaxPending < 0 || cfg.JoinTimeout < 0 {
		return nil, fmt.Errorf("%w: negative registry limit or join timeout", ErrInvalidRequest)
	}
	host, err := coord.NewHost(ctx, cfg.Host)
	if err != nil {
		return nil, err
	}
	clock := cfg.Host.Env.Clock
	if life.IsNil(clock) {
		clock = timeshim.Real
	}
	b := &Broker{host: host, authorize: cfg.Authorize, onResult: cfg.OnResult,
		group: life.New(context.Background()), clock: clock,
		joinTimeout: cmp.Or(cfg.JoinTimeout, 15*time.Second), maxPending: cmp.Or(cfg.MaxPending, 2048),
		maxHosts: cmp.Or(cfg.MaxHosts, DefaultMaxHosts), hosts: map[string]*Host{}, sessions: map[string]*Session{}}
	return b, nil
}

// Diagnose returns a snapshot of the broker's observer service.
func (b *Broker) Diagnose() coord.HostDiag { return b.host.Diagnose() }

// Close revokes all registrations, closes pending streams and stops the
// pairing host. Further registrations and opens return ErrClosed.
func (b *Broker) Close() error {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		hosts := slices.Collect(maps.Values(b.hosts))
		clear(b.hosts)
		for _, h := range hosts {
			h.gone = true
		}
		b.mu.Unlock()
		for _, h := range hosts {
			h.revoke()
		}
		b.closeErr = errors.Join(b.host.Close(), b.group.Close(0))
	})
	return b.closeErr
}

// Snapshot is a copy of the broker's state.
type Snapshot struct {
	Hosts    []HostInfo // sorted by ID
	Sessions int        // live sessions the broker created
	Pending  int        // requests awaiting admission or their dedicated streams
}

// Snapshot returns a copy of the broker's state.
func (b *Broker) Snapshot() Snapshot {
	b.mu.Lock()
	snap := Snapshot{Hosts: make([]HostInfo, 0, len(b.hosts)), Sessions: len(b.sessions), Pending: b.pending}
	for _, h := range b.hosts {
		snap.Hosts = append(snap.Hosts, h.infoLocked())
	}
	b.mu.Unlock()
	slices.SortFunc(snap.Hosts, func(x, y HostInfo) int { return cmp.Compare(x.HostID, y.HostID) })
	return snap
}

// secret is a one-time secret: credentials and tickets.
type secret [sha256.Size]byte

// newSecret draws a random secret and returns its text and digest.
func newSecret() (string, secret) {
	text := rand.Text()
	return text, sha256.Sum256([]byte(text))
}

// matches compares the digest of given with s in constant time; comparing
// digests keeps even the length of the secret out of the timing.
func (s secret) matches(given string) bool {
	g := sha256.Sum256([]byte(given))
	return subtle.ConstantTimeCompare(s[:], g[:]) == 1
}
