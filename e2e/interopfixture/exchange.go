package interopfixture

import (
	"fmt"
	"io"
)

// Exchange verifies application traffic after pinned QUIC delivery.
func Exchange(stream io.ReadWriter, initiator bool) error {
	var first, second = byte(42), byte(43)
	if !initiator {
		first, second = second, first
	}
	read := func() error {
		var b [1]byte
		if _, err := io.ReadFull(stream, b[:]); err != nil {
			return err
		}
		if b[0] != second {
			return fmt.Errorf("received byte %d, want %d", b[0], second)
		}
		return nil
	}
	write := func() error {
		_, err := stream.Write([]byte{first})
		return err
	}
	if initiator {
		if err := write(); err != nil {
			return err
		}
		return read()
	}
	if err := read(); err != nil {
		return err
	}
	return write()
}
