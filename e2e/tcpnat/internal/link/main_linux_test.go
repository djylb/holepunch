package main

import (
	"bytes"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/djylb/holepunch/internal/goroutines"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }

func TestForward(t *testing.T) {
	in, src, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	dst, out, err := os.Pipe()
	if err != nil {
		_ = src.Close()
		t.Fatal(err)
	}
	defer func() { _ = dst.Close() }()
	defer func() { _ = out.Close() }()
	data := []byte("frame")
	_, err = src.Write(data)
	if closeErr := src.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	forward(in, out, 0, 0, 0, &wg)
	wg.Wait()
	got := make([]byte, len(data))
	if _, err = io.ReadFull(dst, got); err != nil || !bytes.Equal(got, data) {
		t.Fatal(got, err)
	}
}
