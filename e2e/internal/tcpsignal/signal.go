// Package tcpsignal implements bounded framing for the lab programs.
package tcpsignal

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/tcppath"
)

type Stream interface {
	io.ReadWriter
	SetDeadline(time.Time) error
}

// Frame carries a length-prefixed application message.
func Frame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > 4096 {
		return errors.New("oversize message")
	}
	if err := binary.Write(w, binary.BigEndian, uint16(len(data))); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}
func Read(r io.Reader, v any) error {
	var size uint16
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return err
	}
	if size > 4096 {
		return errors.New("oversize message")
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// New uses sequential reads and writes on one protected stream.
func New(c Stream) tcppath.Signal {
	return tcppath.Signal{
		Send: func(ctx context.Context, m tcppath.Message) (err error) {
			restore := life.InterruptDeadline(ctx, c.SetDeadline)
			defer func() { err = errors.Join(err, restore()) }()
			return Frame(c, m)
		},
		Receive: func(ctx context.Context) (m tcppath.Message, err error) {
			restore := life.InterruptDeadline(ctx, c.SetDeadline)
			defer func() { err = errors.Join(err, restore()) }()
			err = Read(c, &m)
			return m, err
		},
	}
}
