package quicpath_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/coord"
	fixture "github.com/djylb/holepunch/quicpath/internal/interopfixture"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	"github.com/djylb/holepunch/quicpath"
)

func TestReleaseInterop(t *testing.T) {
	buildCtx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	client := filepath.Join(t.TempDir(), "legacyclient")
	if runtime.GOOS == "windows" {
		client += ".exe"
	}
	src := t.TempDir()
	// The pinned client is kept as text so it stays outside every module
	// and package of this repository.
	legacy := filepath.Join("testdata", "legacyclient")
	for _, name := range []string{"go.mod", "go.sum", "main.go"} {
		data, err := os.ReadFile(filepath.Join(legacy, name+".txt"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.CopyFS(filepath.Join(src, "fixture"), os.DirFS(filepath.Join("internal", "interopfixture"))); err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(buildCtx, "go", "build", "-mod=readonly", "-o", client, ".")
	build.Dir = src
	build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build pinned client: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		name string
		old  [2]bool
	}{
		{"old-old", [2]bool{true, true}},
		{"new-new", [2]bool{}},
		{"old-new", [2]bool{true, false}},
		{"new-old", [2]bool{false, true}},
	} {
		t.Run(tc.name, func(t *testing.T) { checkInterop(t, client, tc.old) })
	}
}

func checkInterop(t *testing.T, legacyClient string, old [2]bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	ip := fixture.Addr(3)
	host, err := coord.NewHost(ctx, coord.HostConfig{
		Env:    hp.Env{Net: fixture.Network{IP: ip}},
		Policy: holepunchtest.AllowAll(),
		Groups: []natprobe.ObserverGroup{{Bind: ip}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = host.Close() }()
	var signals [2]hp.Signal
	var done [2]chan error
	for side, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		done[side] = make(chan error, 1)
		if old[side] {
			signals[side] = launchLegacy(t, ctx, legacyClient, role, done[side])
			continue
		}
		local, remote := net.Pipe()
		signals[side] = hp.StreamSignal(remote)
		t.Cleanup(func() { _ = local.Close() })
		wg.Go(func() { done[side] <- connectInterop(ctx, hp.StreamSignal(local), role, byte(side+1)) })
	}
	pair, err := host.Open(ctx, coord.Peer{ID: hp.PeerID{1}, Signal: signals[0]}, hp.PeerID{2}, coord.PairOptions{})
	if err != nil {
		_ = signals[1].Close()
		t.Fatal(err)
	}
	result, pairErr := pair.Join(signals[1])
	for side, ch := range done {
		select {
		case err := <-ch:
			if err != nil {
				t.Errorf("side %d: %v", side, err)
			}
		case <-ctx.Done():
			t.Errorf("side %d: %v", side, ctx.Err())
		}
	}
	if pairErr != nil || result.SessionID == "" || result.Reported != [2]bool{true, true} {
		t.Fatalf("pair result: %+v, %v", result, pairErr)
	}
}

func launchLegacy(t *testing.T, ctx context.Context, client string, role protocol.Role, done chan<- error) hp.Signal {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: fixture.Loopback().AsSlice()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	deadline, _ := ctx.Deadline()
	if err := ln.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, client, ln.Addr().String(), string(role))
	exited := make(chan struct{})
	t.Cleanup(func() { <-exited })
	go func() {
		defer close(exited)
		out, err := cmd.CombinedOutput()
		if err != nil {
			err = fmt.Errorf("legacy client: %w\n%s", err, out)
			_ = ln.Close()
		}
		done <- err
	}()
	conn, err := ln.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return hp.StreamSignal(conn)
}

func connectInterop(ctx context.Context, sig hp.Signal, role protocol.Role, side byte) error {
	endpoint, err := quicpath.NewEndpoint(quicpath.EndpointConfig{ALPN: "interop", Env: hp.Env{Net: fixture.Network{IP: fixture.Addr(side)}}})
	if err != nil {
		_ = sig.Close()
		return err
	}
	defer func() { _ = endpoint.Close() }()
	direct, err := endpoint.Connect(ctx, sig, quicpath.PathOptions{
		ExpectRole: role,
		VerifyPeer: func(hp.PeerID, [32]byte) error {
			return errors.New("anonymous attempt called VerifyPeer")
		},
	})
	if err != nil {
		return err
	}
	defer func() { _ = direct.Close() }()
	initiator := role == protocol.RoleInitiator
	open := direct.QUIC().AcceptStream
	if initiator {
		open = direct.QUIC().OpenStreamSync
	}
	stream, err := open(ctx)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	if err := fixture.Exchange(stream, initiator); err != nil {
		return err
	}
	if initiator {
		return nil
	}
	select {
	case <-direct.QUIC().Context().Done():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
