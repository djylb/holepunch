package udpwire

import (
	"slices"
	"testing"

	"github.com/djylb/holepunch/internal/testkit"
)

// TestExportedAPI pins the exported surface to its final list: 39 constants
// and 31 other
// symbols (8 types, 11 functions, 12 methods), within the ≤ 42 / ≤ 31 budget.
func TestExportedAPI(t *testing.T) {
	wantConsts := []string{
		"B0Max", "B0Min", "DefaultResidualWindow", "ErrAuth", "ErrForeign", "ErrPayload", "ErrRate",
		"ErrReplay", "ErrRole", "ErrRoute", "ErrShort", "HeaderSize", "MaxPlaintext", "MaxWrapped", "MinAckPlaintext",
		"MinExtraPlaintext", "MinPeerPacket", "MinProbePacket", "NoCand", "NonceSize", "OK",
		"PeerOuterSize", "ProbeOuterSize", "RoleInitiator", "RoleResponder", "RoleServer", "RouteSize",
		"TAccept", "THairpin", "THandoverAck", "TNominate", "TProbe", "TProbeAck", "TProbeAlt",
		"TProbeExtra", "TPunch", "TReady", "TSuccess", "TagSize",
	}
	wantOthers := []string{
		"Codec", "DecodeError", "Header", "PadPolicy", "Role", "SeqWindow", "TLVs", "Type",
		"CandID", "DropResidual", "NewCodec", "NewPadPolicy", "PacerSeed", "Precheck", "ReplyLengths", "SpraySeed", "UnmaskRoute",
		"Unwrap", "Wrapped",
		"Codec.BindPeers", "Codec.CheckRole", "Codec.NextSeq", "Codec.Now", "Codec.Open", "Codec.OpenProbe",
		"Codec.Peers", "Codec.Role", "Codec.Seal", "Codec.Wrap", "DecodeError.String", "SeqWindow.Accept",
	}
	consts, others := testkit.ExportedNames(t)
	slices.Sort(wantConsts)
	slices.Sort(wantOthers)
	if !slices.Equal(consts, wantConsts) {
		t.Errorf("exported constants (%d):\n%v\nwant (%d):\n%v", len(consts), consts, len(wantConsts), wantConsts)
	}
	if !slices.Equal(others, wantOthers) {
		t.Errorf("exported non-constants (%d):\n%v\nwant (%d):\n%v", len(others), others, len(wantOthers), wantOthers)
	}
}
