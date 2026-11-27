package clientcfg

import (
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/standalone/internal/tlsid"
)

func TestMain(m *testing.M) { holepunchtest.VerifyTestMain(m) }

func parse(t *testing.T, args ...string) *Flags {
	t.Helper()
	var f Flags
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	f.Register(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}
	return &f
}

func TestConfig(t *testing.T) {
	_, pin, err := tlsid.New("x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	local := netip.IPv6Loopback()
	server := netip.AddrPortFrom(local, 4343).String()
	f := parse(t, "-server", server, "-pin", pin, "-auth-token", pin, "-local-ip", local.String(), "-local-interface", "en0", "-portmap", "-exclude-overlay", "-accept-background")
	cfg, cleanup, err := f.config(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if cfg.Server != server || cfg.AuthToken != pin || len(cfg.Sockets.LocalAddrs) != 1 || cfg.Sockets.LocalAddrs[0] != local ||
		cfg.InteractiveOnly || cfg.Sockets.PortMapper == nil || cfg.Sockets.LocalInterface != "en0" || !cfg.Sockets.ExcludeOverlay || !cfg.TLS.InsecureSkipVerify || cfg.TLS.VerifyConnection == nil {
		t.Fatalf("config %+v", cfg)
	}

	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{},
		{"-server", "h:1", "-pin", "zz"},
		{"-server", "h:1", "-pin", pin, "-ca", empty},
		{"-server", "h:1", "-ca", empty},
		{"-server", "h:1", "-ca", filepath.Join(dir, "missing.pem")},
		{"-server", "h:1", "-local-ip", "nope"},
	} {
		if _, cleanup, err := parse(t, args...).config(nil); err == nil {
			t.Errorf("%v accepted", args)
		} else {
			cleanup()
		}
	}
	cfg, cleanup2, err := parse(t, "-server", "h:1").config(nil)
	if err != nil {
		t.Fatalf("system roots: %v", err)
	}
	cleanup2()
	if !cfg.InteractiveOnly || cfg.TLS.InsecureSkipVerify || cfg.Sockets.PortMapper != nil {
		t.Fatalf("system roots: %+v", cfg.TLS)
	}
}
