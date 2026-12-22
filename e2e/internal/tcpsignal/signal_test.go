package tcpsignal

import (
	"bytes"
	"testing"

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
