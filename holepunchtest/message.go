package holepunchtest

import (
	"github.com/djylb/holepunch/internal/controlwire"
	"github.com/djylb/holepunch/internal/msgframe"
	"github.com/djylb/holepunch/protocol"
)

// EncodeMessage encodes m as one message suitable for Signal.Send.
func EncodeMessage(m protocol.Message) ([]byte, error) {
	f, err := msgframe.Encode(m)
	if err != nil {
		return nil, err
	}
	return controlwire.AppendFrame(nil, f)
}

// DecodeMessage decodes one complete message from a Signal.
func DecodeMessage(raw []byte) (protocol.Message, error) {
	f, err := controlwire.ParseMessage(raw, nil)
	if err != nil {
		return nil, err
	}
	return msgframe.Decode(f)
}
