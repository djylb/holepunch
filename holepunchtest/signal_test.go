package holepunchtest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/djylb/holepunch"
	"github.com/djylb/holepunch/holepunchtest"
	"github.com/djylb/holepunch/internal/faultconn"
	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/internal/testkit"
	"github.com/djylb/holepunch/protocol"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func streamPair() (holepunch.Signal, holepunch.Signal) {
	a, b := net.Pipe()
	return holepunch.StreamSignal(a), holepunch.StreamSignal(b)
}

func TestSignalWireVectors(t *testing.T) {
	b, err := os.ReadFile("../internal/controlwire/testdata/frames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Encode []struct {
			Name string `json:"name"`
			Hex  string `json:"hex"`
		} `json:"encode"`
	}
	if err := json.Unmarshal(b, &vectors); err != nil || len(vectors.Encode) == 0 {
		t.Fatalf("empty or invalid vectors: %v", err)
	}
	for name, pair := range map[string]func() (holepunch.Signal, holepunch.Signal){
		"message": holepunchtest.SignalPair, "stream": streamPair,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			a, b := pair()
			defer func() { _ = a.Close(); _ = b.Close() }()
			for _, vec := range vectors.Encode {
				msg, err := hex.DecodeString(vec.Hex)
				if err != nil {
					t.Fatal(err)
				}
				sent := bytes.Clone(msg)
				done := make(chan error, 1)
				go func() { done <- a.Send(ctx, sent) }()
				got, err := b.Recv(ctx)
				if err != nil {
					t.Fatalf("%s recv: %v", vec.Name, err)
				}
				if err := <-done; err != nil {
					t.Fatalf("%s send: %v", vec.Name, err)
				}
				clear(sent)
				if !bytes.Equal(got, msg) {
					t.Fatalf("%s payload differs after release", vec.Name)
				}
				a, b = b, a
			}
		})
	}
}

func TestSignalCloseAndCancellation(t *testing.T) {
	for name, pair := range map[string]func() (holepunch.Signal, holepunch.Signal){
		"message": holepunchtest.SignalPair, "stream": streamPair,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			a, b := pair()
			done := make(chan error, 1)
			go func() { _, err := a.Recv(ctx); done <- err }()
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, io.EOF) {
				t.Fatalf("peer Close: %v", err)
			}
			if err := b.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Recv(ctx); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("local Close: %v", err)
			}
			_ = a.Close()

			a, b = pair()
			defer func() { _ = a.Close(); _ = b.Close() }()
			blocked, stop := context.WithCancelCause(ctx)
			go func() { _, err := a.Recv(blocked); done <- err }()
			cause := errors.New("end attempt")
			stop(cause)
			if err := <-done; !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled read: %v", err)
			}
		})
	}
}

func TestMessageBackpressureAndBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	a, b := holepunchtest.SignalPair()
	defer func() { _ = a.Close(); _ = b.Close() }()
	msg := []byte{'h', 'p', 1, 9, 0, 0, 0, 0}
	if err := a.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Send(ctx, msg) }()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close during blocked send: %v", err)
	}
	for _, invalid := range [][]byte{nil, msg[1:], append(bytes.Clone(msg), msg...), make([]byte, holepunch.MaxSignalMessage+1)} {
		a, b := holepunchtest.SignalPair()
		err := a.Send(ctx, invalid)
		_ = a.Close()
		_ = b.Close()
		if err == nil || errors.Is(err, io.EOF) {
			t.Fatalf("accepted invalid message length %d: %v", len(invalid), err)
		}
	}
}

func TestStreamRequiresCompletedDirectTLS(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	raw, peer := net.Pipe()
	defer func() { _ = peer.Close() }()
	sig := holepunch.StreamSignal(tls.Client(raw, &tls.Config{}))
	_, err := sig.Recv(ctx)
	var he *holepunch.Error
	if !errors.As(err, &he) || he.Reason != protocol.ReasonInvalidArgument {
		t.Fatalf("unhandshaken TLS: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("TLS validation exchanged bytes or kept stream open: %d, %v", n, err)
	}
	var typed *tls.Conn
	if holepunch.StreamSignal(typed) != nil || holepunch.StreamSignal(nil) != nil {
		t.Fatal("nil stream accepted")
	}
}

func TestAllowAll(t *testing.T) {
	p := holepunchtest.AllowAll()
	if err := p.AllowPair(t.Context(), holepunch.PeerID{0}, holepunch.PeerID{255}); err != nil {
		t.Fatal(err)
	}
	d, err := p.BeforeAttempt(t.Context(), holepunch.AttemptInfo{Mode: protocol.ModeBackground})
	if err != nil || d.Mode != "" {
		t.Fatalf("BeforeAttempt = %+v, %v", d, err)
	}
}

func TestSignalNilContext(t *testing.T) {
	type badContext struct{ context.Context }
	var typed *badContext
	for _, pair := range []func() (holepunch.Signal, holepunch.Signal){streamPair, holepunchtest.SignalPair} {
		a, b := pair()
		for _, ctx := range []context.Context{nil, typed} {
			for _, write := range []bool{true, false} {
				var err error
				if write {
					err = a.Send(ctx, []byte{'h', 'p', 1, 9, 0, 0, 0, 0})
				} else {
					_, err = a.Recv(ctx)
				}
				var hpErr *holepunch.Error
				if !errors.As(err, &hpErr) || hpErr.Reason != protocol.ReasonInvalidArgument {
					t.Fatalf("nil context: %v", err)
				}
			}
		}
		_ = a.Close()
		_ = b.Close()
	}
}

func TestStreamCancellationInterruptsIO(t *testing.T) {
	for _, write := range []bool{false, true} {
		a, b := net.Pipe()
		raw := faultconn.Wrap(a)
		sig := holepunch.StreamSignal(raw)
		ctx, cancel := context.WithCancelCause(t.Context())
		errs := make(chan error, 1)
		go func() {
			if write {
				errs <- sig.Send(ctx, []byte{'h', 'p', 1, 9, 0, 0, 0, 0})
			} else {
				_, err := sig.Recv(ctx)
				errs <- err
			}
		}()
		testkit.WaitFor(t, "stream I/O to begin", func() bool { return raw.Reads()+raw.Writes() > 0 })
		cause := errors.New("attempt cancelled")
		cancel(cause)
		select {
		case err := <-errs:
			if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
				t.Fatalf("stream cancellation: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("stream I/O still blocked")
		}
		_ = sig.Close()
		_ = b.Close()
	}
}
