package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/nattest"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestSchedule(t *testing.T) {
	list, err := schedule("compare", 10)
	if err != nil || len(list) != 60 {
		t.Fatal(len(list), err)
	}
	for start := 0; start < len(list); start += 6 {
		var names []string
		for _, v := range list[start : start+6] {
			names = append(names, v.Method)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"B", "T0", "T1", "T3", "T4", "U"}) {
			t.Fatal(names)
		}
	}
	idle, err := schedule("idle", 1)
	if err != nil || len(idle) != 30 {
		t.Fatal(len(idle), err)
	}
	if validStatus("arbitrary peer text") || validNetwork("unrecognized") {
		t.Fatal("unbounded report field")
	}
}

func TestRolePins(t *testing.T) {
	network := nattest.NewNetwork()
	defer func() { _ = network.Close() }()
	for _, tc := range []struct {
		server, want string
		otherRun     bool
	}{
		{"coord", "coord", false},
		{"b", "b", false},
		{"coord", "coord", true},
		{"b", "coord", false},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		a, b := network.Pipe(nattest.PipeConfig{})
		client := config{role: "a"}
		_, _ = rand.Read(client.key[:])
		server := config{role: tc.server, key: client.key}
		if tc.otherRun {
			server.key[0] ^= 1
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := server.secure(ctx, b, true, "a")
			done <- err
		}()
		_, role, err := client.secure(ctx, a, false, tc.want)
		other := <-done
		_ = a.Close()
		_ = b.Close()
		cancel()
		if tc.otherRun || tc.want != tc.server {
			if _, ok := errors.AsType[*tls.CertificateVerificationError](err); !ok || other == nil {
				t.Fatalf("expected certificate rejection for %+v, client %v server %v", tc, err, other)
			}
		} else if err != nil || other != nil || role != tc.want {
			t.Fatalf("expected %s, got %s, client %v server %v", tc.want, role, err, other)
		}
	}
}

// An unusable deadline must stop the probe before an unbounded write.
type noDeadline struct{ net.Conn }

func (noDeadline) SetDeadline(time.Time) error { return errors.ErrUnsupported }

func TestTCPProbeDeadline(t *testing.T) {
	c := config{}
	if c.probeTCP(t.Context(), noDeadline{}, trial{}) {
		t.Fatal("probe succeeded without a deadline")
	}
}
