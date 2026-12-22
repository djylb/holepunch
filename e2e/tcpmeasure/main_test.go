package main

import (
	"context"
	"crypto/rand"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/goroutines"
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
	for _, match := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		a, b := net.Pipe()
		client := config{role: "a"}
		rand.Read(client.key[:])
		server := config{role: "coord", key: client.key}
		if !match {
			server.key[0] ^= 1
		}
		done := make(chan error, 1)
		go func() {
			_, _, err := server.secure(ctx, b, true, "a")
			done <- err
		}()
		_, _, err := client.secure(ctx, a, false, "coord")
		other := <-done
		a.Close()
		b.Close()
		cancel()
		if (err == nil) != match || (other == nil) != match {
			t.Fatalf("match %t, client %v server %v", match, err, other)
		}
	}
}
