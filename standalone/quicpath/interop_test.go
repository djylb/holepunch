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
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/natprobe"
	"github.com/djylb/holepunch/protocol"
	fixture "github.com/djylb/holepunch/standalone/e2e/interopfixture"
	"github.com/djylb/holepunch/standalone/quicpath"
)

func TestReleaseInterop(t *testing.T) {
	buildCtx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	client := filepath.Join(t.TempDir(), "legacyclient")
	if runtime.GOOS == "windows" {
		client += ".exe"
	}
	src := t.TempDir()
	// The pinned helper is kept as text so it stays outside every module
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
	if err := os.CopyFS(filepath.Join(src, "fixture"), os.DirFS(filepath.Join("..", "e2e", "interopfixture"))); err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(buildCtx, "go", "build", "-mod=readonly", "-o", client, ".")
	build.Dir = src
	build.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build pinned interop helper: %v\n%s", err, out)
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
		t.Run("current/"+tc.name, func(t *testing.T) { checkInterop(t, client, tc.old) })
		t.Run("pinned/"+tc.name, func(t *testing.T) { checkPinnedCoordinator(t, client, tc.old) })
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
		wg.Go(func() {
			done[side] <- connectInterop(ctx, hp.StreamSignal(local), role, fixture.Network{IP: fixture.Addr(byte(side + 1))})
		})
	}
	pair, err := host.Open(ctx, coord.Peer{ID: hp.PeerID{1}, Signal: signals[0]}, hp.PeerID{2}, coord.PairOptions{})
	if err != nil {
		_ = signals[1].Close()
		t.Fatal(err)
	}
	result, pairErr := pair.Join(signals[1], coord.JoinOptions{})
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

func launchLegacy(t *testing.T, ctx context.Context, client string, role protocol.Role, done chan<- error, options ...string) hp.Signal {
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
	cmd := exec.CommandContext(ctx, client, append([]string{ln.Addr().String(), string(role)}, options...)...)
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

func connectInterop(ctx context.Context, sig hp.Signal, role protocol.Role, network fixture.Network) error {
	endpoint, err := quicpath.NewEndpoint(quicpath.EndpointConfig{ALPN: "interop", Env: hp.Env{Net: network}})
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

// earlySignal releases IPv6 only after the pinned server has received a
// report with IPv4 alone. This makes the two family acknowledgments distinct.
type earlySignal struct {
	hp.Signal
	gate chan struct{}
	once sync.Once
}

func (s *earlySignal) Send(ctx context.Context, msg []byte) error {
	if err := s.Signal.Send(ctx, msg); err != nil {
		return err
	}
	frame, err := controlwire.ParseMessage(msg, func(typ controlwire.Type) int { return protocol.MessageType(typ).MaxPayload() })
	if err != nil {
		return err
	}
	if protocol.MessageType(frame.Type) == protocol.MsgProbeReport {
		report, err := msgframe.Unmarshal[protocol.ProbeReport](frame)
		if err != nil {
			return err
		}
		if report.Early {
			s.once.Do(func() { close(s.gate) })
		}
	}
	return nil
}

func checkPinnedCoordinator(t *testing.T, reference string, old [2]bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	var listeners [2]*net.TCPListener
	var addresses [2]string
	for i := range listeners {
		ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: fixture.Loopback().AsSlice()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		deadline, _ := ctx.Deadline()
		if err := ln.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		listeners[i], addresses[i] = ln, ln.Addr().String()
	}
	serverDone := make(chan error, 1)
	wg.Go(func() {
		out, err := exec.CommandContext(ctx, reference, "serve", addresses[0], addresses[1]).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("pinned server: %w: %s", err, out)
		}
		serverDone <- err
		for _, ln := range listeners {
			_ = ln.Close()
		}
	})
	var done [2]chan error
	var gates [2]chan struct{}
	for i, role := range []protocol.Role{protocol.RoleInitiator, protocol.RoleResponder} {
		carrier, err := listeners[i].AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = carrier.Close() })
		done[i] = make(chan error, 1)
		if old[i] {
			client := launchLegacy(t, ctx, reference, role, done[i], "dual")
			wg.Go(func() { relayInterop(ctx, hp.StreamSignal(carrier), client) })
			continue
		}
		gate := make(chan struct{})
		gates[i] = gate
		signal := &earlySignal{Signal: hp.StreamSignal(carrier), gate: gate}
		network := fixture.Network{IP: fixture.Addr(byte(i + 1)), IPv6: fixture.Addr6(byte(i + 1)), Gate6: gate}
		wg.Go(func() { done[i] <- connectInterop(ctx, signal, role, network) })
	}
	if err := <-serverDone; err != nil {
		t.Error(err)
	}
	for i, ch := range done {
		if err := <-ch; err != nil {
			t.Errorf("side %d: %v", i, err)
		}
		if gates[i] != nil {
			select {
			case <-gates[i]:
			default:
				t.Errorf("side %d did not send the early report requested by the server", i)
			}
		}
	}
}

func relayInterop(ctx context.Context, a, b hp.Signal) {
	var wg sync.WaitGroup
	copyFrames := func(dst, src hp.Signal) {
		defer func() { _ = dst.Close(); _ = src.Close() }()
		for {
			msg, err := src.Recv(ctx)
			if err != nil || dst.Send(ctx, msg) != nil {
				return
			}
		}
	}
	wg.Go(func() { copyFrames(a, b) })
	copyFrames(b, a)
	wg.Wait()
}
