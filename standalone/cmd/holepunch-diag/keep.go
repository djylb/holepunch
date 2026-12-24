package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/portkeep"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/standalone"
	"github.com/djylb/holepunch/standalone/cmd/internal/cli"
	"github.com/djylb/holepunch/standalone/internal/life"
	"github.com/djylb/holepunch/stun"
)

// keptPort is what portkeep.TCP and portkeep.UDP have in common.
type keptPort interface {
	State() (portkeep.State, <-chan struct{})
	Close() error
}

// runKeep keeps a port open and prints every change of its state.
func runKeep(args []string) error {
	var (
		observers, checkers cli.StringList
		network, local      string
		router              bool
		interval, recheck   time.Duration
		duration            time.Duration
	)
	fs := flag.NewFlagSet("holepunch-diag keep", flag.ContinueOnError)
	fs.StringVar(&network, "network", "tcp", "tcp or udp")
	fs.StringVar(&local, "local", "0.0.0.0:0", "address and port to keep")
	fs.Var(&observers, "observer", "STUN server `host:port`, repeatable (default: the library's list)")
	fs.Var(&checkers, "checker", "`host:port` of a holepunch-diag checker, repeatable")
	fs.BoolVar(&router, "router", false, "ask the router for a port mapping")
	fs.DurationVar(&interval, "interval", 0, "time between two queries (default 30s for tcp, 20s for udp)")
	fs.DurationVar(&recheck, "recheck", 0, "time between two checks (default 1h)")
	fs.DurationVar(&duration, "duration", 0, "stop after this time (default: when interrupted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	at, err := netip.ParseAddrPort(local)
	if err != nil {
		return fmt.Errorf("-local: %w", err)
	}
	cfg := portkeep.Config{
		Network: holepunch.SystemNetwork(), Local: at, Observers: observers, Checkers: checkers,
		Interval: interval, Recheck: recheck,
	}
	if router {
		m := portmapper.New(portmapper.Config{Network: holepunch.SystemNetwork(), Watch: true})
		defer func() { _ = m.Close() }()
		cfg.Mapper = m
	}
	ctx, stop := cli.SignalContext()
	defer stop()
	if duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}
	visitors := life.New(ctx)
	var port keptPort
	switch network {
	case "tcp":
		if len(cfg.Observers) == 0 {
			cfg.Observers = stun.DefaultTCPServers()
		}
		port, err = keepTCP(ctx, visitors, cfg)
	case "udp":
		if len(cfg.Observers) == 0 {
			cfg.Observers = stun.DefaultServers()
		}
		port, err = keepUDP(ctx, visitors, cfg)
	default:
		return fmt.Errorf("-network: unknown network %q", network)
	}
	if err != nil {
		return err
	}
	watchKept(ctx, fs.Output(), port)
	return errors.Join(port.Close(), visitors.Close(time.Second))
}

// keepTCP and keepUDP answer visitors with one line, so that a port can be
// tried by hand.
func keepTCP(ctx context.Context, g *life.Group, cfg portkeep.Config) (keptPort, error) {
	l, err := portkeep.ListenTCP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	g.Go("diag.visitors", func(context.Context) {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(time.Second))
			_, _ = fmt.Fprintf(c, greeting+"you are %v\n", c.RemoteAddr())
			_ = c.Close()
		}
	})
	return l, nil
}

// greeting begins every answer to a visitor.
const greeting = "holepunch-diag: "

// udpGap is the least time between two answers: the sender of a datagram may
// be forged.
const udpGap = 100 * time.Millisecond

func keepUDP(ctx context.Context, g *life.Group, cfg portkeep.Config) (keptPort, error) {
	u, err := portkeep.ListenUDP(ctx, cfg)
	if err != nil {
		return nil, err
	}
	g.Go("diag.visitors", func(ctx context.Context) {
		b := make([]byte, 64)
		var last time.Time
		for {
			n, from, err := u.ReadFrom(b)
			switch {
			case err != nil:
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
			case bytes.HasPrefix(b[:n], []byte(greeting)): // another one of these
			case time.Since(last) >= udpGap:
				last = time.Now()
				_, _ = u.WriteTo(fmt.Appendf(nil, greeting+"you are %v\n", from), from)
			}
		}
	})
	return u, nil
}

// watchKept prints the state at every change until ctx ends.
func watchKept(ctx context.Context, w io.Writer, port keptPort) {
	for {
		s, changed := port.State()
		_, _ = fmt.Fprintln(w, time.Now().Format(time.RFC3339), describe(s))
		select {
		case <-changed:
		case <-ctx.Done():
			return
		}
	}
}

func describe(s portkeep.State) string {
	var b strings.Builder
	add := func(name string, v any) { _, _ = fmt.Fprintf(&b, "%s=%v ", name, v) }
	if s.Outside.IsValid() {
		add("outside", s.Outside)
	} else {
		add("outside", protocol.TriUnknown)
	}
	add("reachable", s.Reachable)
	add("fixed", s.Fixed)
	if s.Other.IsValid() {
		add("other", s.Other)
	}
	add("generation", s.Generation)
	add("local", s.Local)
	if s.Observer != "" {
		add("observer", s.Observer)
	}
	if s.Router.External.IsValid() {
		add("router", s.Router.External)
		add("method", s.Router.Method)
	}
	for _, e := range []struct {
		name string
		err  error
	}{{"error", s.Err}, {"router-error", s.RouterErr}, {"check-error", s.CheckErr}} {
		if e.err != nil {
			add(e.name, fmt.Sprintf("%q", e.err))
		}
	}
	return strings.TrimSpace(b.String())
}

const defaultChecker = "0.0.0.0:3479"

// runChecker serves the reachability check.
func runChecker(args []string) error {
	var listen, public string
	fs := flag.NewFlagSet("holepunch-diag checker", flag.ContinueOnError)
	fs.StringVar(&listen, "listen", defaultChecker, "address and port to serve on")
	fs.StringVar(&public, "public", "", "address clients see probes come from, behind a 1:1 translation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := &portkeep.Checker{Network: holepunch.SystemNetwork()}
	if public != "" {
		var err error
		if c.Public, err = netip.ParseAddr(public); err != nil {
			return fmt.Errorf("-public: %w", err)
		}
	}
	ctx, stop := cli.SignalContext()
	defer stop()
	return serveChecker(ctx, fs.Output(), listen, c)
}

func serveChecker(ctx context.Context, w io.Writer, listen string, c *portkeep.Checker) error {
	if _, err := netip.ParseAddrPort(listen); err != nil {
		return fmt.Errorf("-listen: %w", err)
	}
	ln, err := standalone.ListenTCP(listen)
	if err != nil {
		return err
	}
	unhook := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer unhook()
	_, _ = fmt.Fprintf(w, "checking reachability on %v\n", ln.Addr())
	if err := c.Serve(ln); ctx.Err() == nil {
		return errors.Join(err, ln.Close())
	}
	return nil
}
