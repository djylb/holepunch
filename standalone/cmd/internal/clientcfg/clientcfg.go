package clientcfg

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/portmapper"
	"github.com/djylb/holepunch/standalone/client"
	"github.com/djylb/holepunch/standalone/internal/tlsid"
)

// Flags are the flags every client command takes.
type Flags struct {
	Server           string
	Token            string
	CAFile           string
	Pin              string
	ServerName       string
	LocalIP          string
	LocalIface       string
	NoOverlay        bool
	ThirdPartySTUN   bool
	AcceptBackground bool
	PortMap          bool
	Debug            bool
}

// Register adds the flags to fs.
func (f *Flags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.Server, "server", "", "holepunchd address, host:port (required)")
	fs.StringVar(&f.Token, "auth-token", "", "the server's shared token")
	fs.StringVar(&f.Pin, "pin", "", "SHA-256 pin of the server certificate, as holepunchd prints it")
	fs.StringVar(&f.CAFile, "ca", "", "PEM file of CAs that sign the server certificate (default: system roots)")
	fs.StringVar(&f.ServerName, "server-name", "", "TLS name of the server (default: the host of -server)")
	fs.StringVar(&f.LocalIP, "local-ip", "", "preferred local IP for the punched UDP socket")
	fs.StringVar(&f.LocalIface, "local-interface", "", "preferred network interface for the punched UDP socket")
	fs.BoolVar(&f.NoOverlay, "exclude-overlay", false, "never punch through tunnel or overlay interfaces or shared address space")
	fs.BoolVar(&f.ThirdPartySTUN, "third-party-stun", false, "allow plaintext mapping queries to configured STUN servers")
	fs.BoolVar(&f.AcceptBackground, "accept-background", false, "accept background sessions for extended reconnect attempts")
	fs.BoolVar(&f.PortMap, "portmap", false, "ask the gateway for a port mapping (UPnP, NAT-PMP, PCP)")
	fs.BoolVar(&f.Debug, "debug", false, "log debug events")
}

// Transport holds the local data-plane configuration shared by the UDP
// diagnostic and the QUIC forwarding command.
type Transport struct {
	Env             holepunch.Env
	Sockets         holepunch.SocketOptions
	InteractiveOnly bool
}

type settings struct {
	client.Config
	Transport
}

// config builds the client configuration. cleanup releases the port mapper,
// if one was created; it is never nil.
func (f *Flags) config(log *slog.Logger) (cfg settings, cleanup func(), err error) {
	cleanup = func() {}
	if f.Server == "" {
		return cfg, cleanup, errors.New("-server is required")
	}
	tc, err := clientTLS(f.CAFile, f.Pin, f.ServerName)
	if err != nil {
		return cfg, cleanup, err
	}
	cfg.Config = client.Config{Server: f.Server, TLS: tc, AuthToken: f.Token, Logger: log}
	if f.LocalIP != "" {
		ip, err := netip.ParseAddr(f.LocalIP)
		if err != nil {
			return cfg, cleanup, fmt.Errorf("-local-ip: %w", err)
		}
		cfg.Sockets.LocalAddrs = []netip.Addr{ip}
	}
	cfg.Sockets.ThirdPartySTUN = f.ThirdPartySTUN
	cfg.InteractiveOnly = !f.AcceptBackground
	cfg.Env.Logger = log
	cfg.Sockets.LocalInterface = f.LocalIface
	cfg.Sockets.ExcludeOverlay = f.NoOverlay
	if f.PortMap {
		m := portmapper.New(portmapper.Config{Network: holepunch.SystemNetwork()})
		cfg.Sockets.PortMapper = m
		cleanup = func() { _ = m.Close() }
	}
	return cfg, cleanup, nil
}

// Client is a client.Client with what its flags created besides it; Close
// releases both.
type Client struct {
	*client.Client
	Transport
	cleanup func()
}

// Close closes the client, then releases the port mapper, if any.
func (c *Client) Close() error {
	err := c.Client.Close()
	c.cleanup()
	return err
}

// NewClient builds the client from the flags (Config, then client.New).
func (f *Flags) NewClient(log *slog.Logger) (*Client, error) {
	cfg, cleanup, err := f.config(log)
	if err != nil {
		return nil, err
	}
	c, err := client.New(cfg.Config)
	if err != nil {
		cleanup()
		return nil, err
	}
	return &Client{Client: c, Transport: cfg.Transport, cleanup: cleanup}, nil
}

// clientTLS authenticates the server by pin, by CA file, or by the system
// roots.
func clientTLS(caFile, pin, serverName string) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName}
	switch {
	case pin != "" && caFile != "":
		return nil, errors.New("-pin and -ca exclude each other")
	case pin != "":
		p, err := tlsid.ParsePin(pin)
		if err != nil {
			return nil, err
		}
		tc.InsecureSkipVerify = true // the pin replaces the chain verification
		tc.VerifyConnection = tlsid.VerifyPin(p)
	case caFile != "":
		pem, err := os.ReadFile(caFile) //nolint:gosec // G304: the CA file is the one the user named with the flag
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}
