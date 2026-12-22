package tcpsignal

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/djylb/holepunch/internal/goroutines"
	"github.com/djylb/holepunch/tcppath"
)

func TestMain(m *testing.M) { goroutines.VerifyTestMain(m) }
func TestFraming(t *testing.T) {
	var b bytes.Buffer
	want := tcppath.Message{Kind: tcppath.KindEcho, Sequence: 3}
	if err := Frame(&b, want); err != nil {
		t.Fatal(err)
	}
	var got tcppath.Message
	if err := Read(&b, &got); err != nil || got != want {
		t.Fatal(got, err)
	}
	if err := Read(bytes.NewReader([]byte{255, 255}), &got); err == nil {
		t.Fatal("unbounded frame")
	}
}

type failedRestore struct{ bytes.Buffer }

func (*failedRestore) SetDeadline(time.Time) error { return errors.ErrUnsupported }

func TestSignalRestoreFailure(t *testing.T) {
	s := New(&failedRestore{})
	msg := tcppath.Message{Kind: tcppath.KindProposal}
	if err := s.Write(t.Context(), msg); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("write lost restore failure: %v", err)
	}
	if _, err := s.Read(t.Context(), msg.Kind, 0); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("read lost restore failure: %v", err)
	}
}
