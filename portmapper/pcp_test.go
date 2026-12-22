package portmapper

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

var testNonce = [12]byte{'p', 'c', 'p', 'n', 'o', 'n', 'c', 'e', '1', '2', '3', '4'}

func TestBuildPCPMap(t *testing.T) {
	client := netip.MustParseAddr("192.168.1.10")
	pkt := buildPCPMap(client, client, testNonce, mappedPort{udp, 12345}, netip.MustParseAddrPort("203.0.113.20:54321"), 7200)
	if len(pkt) != pcpMapMsgLen {
		t.Fatalf("len = %d, want %d", len(pkt), pcpMapMsgLen)
	}
	if pkt[0] != pcpVersion || pkt[1] != pcpOpMap {
		t.Fatalf("version/opcode = %d/%d", pkt[0], pkt[1])
	}
	if got := binary.BigEndian.Uint32(pkt[4:8]); got != 7200 {
		t.Fatalf("lifetime = %d", got)
	}
	if got := netip.AddrFrom16([16]byte(pkt[8:24])).Unmap(); got != client {
		t.Fatalf("client = %s", got)
	}
	if !bytes.Equal(pkt[24:36], testNonce[:]) || pkt[36] != 17 {
		t.Fatal("nonce / protocol not encoded")
	}
	if binary.BigEndian.Uint16(pkt[40:42]) != 12345 || binary.BigEndian.Uint16(pkt[42:44]) != 54321 {
		t.Fatal("ports not encoded")
	}
	if got := netip.AddrFrom16([16]byte(pkt[44:60])); got.Unmap() != netip.MustParseAddr("203.0.113.20") {
		t.Fatalf("suggested external = %s", got)
	}

	// No suggestion: IPv4 "no preference" is ::ffff:0.0.0.0 (RFC 6887, section 11.1).
	pkt = buildPCPMap(client, client, testNonce, mappedPort{udp, 1}, netip.AddrPort{}, 0)
	if got := netip.AddrFrom16([16]byte(pkt[44:60])); !got.Is4In6() || !got.Unmap().IsUnspecified() {
		t.Fatalf("no-preference external = %s, want ::ffff:0.0.0.0", got)
	}
}

func pcpReply(code pcpResultCode, nonce [12]byte, internal, ext uint16, extIP string, lifetime uint32) []byte {
	b := make([]byte, pcpMapMsgLen)
	b[0], b[1], b[3] = pcpVersion, pcpOpMap|pcpOpReply, byte(code)
	binary.BigEndian.PutUint32(b[4:8], lifetime)
	binary.BigEndian.PutUint32(b[8:12], 42)
	copy(b[24:36], nonce[:])
	b[36] = 17
	binary.BigEndian.PutUint16(b[40:42], internal)
	binary.BigEndian.PutUint16(b[42:44], ext)
	ip := netip.MustParseAddr(extIP).As16()
	copy(b[44:60], ip[:])
	return b
}

func TestParsePCPMap(t *testing.T) {
	port := mappedPort{udp, 1000}
	resp, ok, err := parsePCPMap(pcpReply(pcpSuccess, testNonce, 1000, 54321, "198.51.100.25", 3600), testNonce, port)
	if err != nil || !ok {
		t.Fatalf("parse = %v, %v", ok, err)
	}
	if resp.lifetime != 3600 || resp.external != netip.MustParseAddrPort("198.51.100.25:54321") {
		t.Fatalf("resp = %+v", resp)
	}

	other := testNonce
	other[0] ^= 1
	for name, b := range map[string][]byte{
		"other nonce":         pcpReply(pcpSuccess, other, 1000, 1, "198.51.100.25", 1),
		"other internal port": pcpReply(pcpSuccess, testNonce, 1001, 1, "198.51.100.25", 1),
		"short":               {pcpVersion, pcpOpMap | pcpOpReply},
		"request":             buildPCPMap(netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.1"), testNonce, port, netip.AddrPort{}, 1),
		"other opcode":        append([]byte{pcpVersion, pcpOpReply}, make([]byte, 58)...),
	} {
		if _, ok, err := parsePCPMap(b, testNonce, port); ok || err != nil {
			t.Errorf("%s: ok=%v err=%v, want ignored", name, ok, err)
		}
	}

	if _, _, err := parsePCPMap(pcpReply(pcpNotAuthorized, testNonce, 1000, 0, "0.0.0.0", 0), testNonce, port); err == nil || !strings.Contains(err.Error(), "NOT_AUTHORIZED") {
		t.Fatalf("NOT_AUTHORIZED: err = %v", err)
	}
	if _, _, err := parsePCPMap(pcpReply(pcpAddressMismatch, other, 1000, 0, "0.0.0.0", 0), testNonce, port); err != nil {
		t.Fatalf("an error answer to another request must be ignored, got %v", err)
	}
	// Header-only error answer.
	hdr := pcpReply(pcpAddressMismatch, testNonce, 1000, 0, "0.0.0.0", 0)[:pcpHeaderLen]
	if _, _, err := parsePCPMap(hdr, testNonce, port); err == nil || !strings.Contains(err.Error(), "ADDRESS_MISMATCH") {
		t.Fatalf("header-only error: err = %v", err)
	}
	// A NAT-PMP-only server answers version 0.
	if _, _, err := parsePCPMap([]byte{0, 0x81, 0, 1, 0, 0, 0, 0}, testNonce, port); !errors.Is(err, errPCPUnsupported) {
		t.Fatalf("NAT-PMP answer: err = %v, want errPCPUnsupported", err)
	}
	if _, _, err := parsePCPMap(pcpReply(pcpUnsuppVersion, testNonce, 1000, 0, "0.0.0.0", 0), testNonce, port); !errors.Is(err, errPCPUnsupported) {
		t.Fatalf("UNSUPP_VERSION: err = %v", err)
	}
	if got := pcpResultCode(200).String(); got != "result(200)" {
		t.Fatalf("String() = %q", got)
	}
}

func TestValidMapping(t *testing.T) {
	for _, tc := range []struct {
		ext      string
		lifetime uint32
		ok       bool
	}{
		{"198.51.100.1:5000", 60, true},
		{"10.0.0.1:5000", 60, true}, // private external addresses are reported, callers decide
		{"0.0.0.0:5000", 60, false},
		{"198.51.100.1:0", 60, false},
		{"[2001:db8::1]:5000", 60, false},
		{"198.51.100.1:5000", 0, false},
	} {
		if err := validMapping(loopback, netip.MustParseAddrPort(tc.ext), tc.lifetime); (err == nil) != tc.ok {
			t.Errorf("validMapping(%s, %d) = %v", tc.ext, tc.lifetime, err)
		}
	}
}

func TestPCPTransport(t *testing.T) {
	port := mappedPort{tcp, 1000}
	req := buildPCPMap(loopback, loopback, testNonce, port, netip.AddrPort{}, 60)
	if req[36] != 6 {
		t.Fatalf("MAP protocol = %d, want TCP (6)", req[36])
	}
	resp := pcpReply(pcpSuccess, testNonce, port.number, 5000, loopback.String(), 60)
	if _, ok, _ := parsePCPMap(resp, testNonce, port); ok {
		t.Fatal("accepted a UDP response for TCP")
	}
	resp[36] = 6
	if _, ok, err := parsePCPMap(resp, testNonce, port); !ok || err != nil {
		t.Fatalf("TCP response: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := parsePCPMap(resp, testNonce, mappedPort{udp, port.number}); ok {
		t.Fatal("accepted a TCP response for UDP")
	}
}
