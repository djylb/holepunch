package quicpath

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"time"

	hp "github.com/djylb/holepunch"
	"github.com/djylb/holepunch/internal/life"
	"github.com/djylb/holepunch/protocol"
)

const (
	transportMode    = "quic"
	pinPrefix        = "sha256:"
	identityValidity = 365 * 24 * time.Hour
)

var (
	// ErrNoPin means the peer did not announce a usable QUIC pin.
	ErrNoPin = errors.New("quicpath: missing or malformed certificate pin")
	// ErrPin means the certificate failed its pin or application identity check.
	ErrPin = errors.New("quicpath: peer identity check failed")
)

type identity struct {
	cert tls.Certificate
	pin  [sha256.Size]byte
}

func newIdentity(now time.Time) (*identity, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(identityValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &identity{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin: sha256.Sum256(der)}, nil
}

func (id *identity) data() []byte {
	return hex.AppendEncode([]byte(pinPrefix), id.pin[:])
}

func peerPin(data []byte) (pin [sha256.Size]byte, err error) {
	raw, ok := bytes.CutPrefix(data, []byte(pinPrefix))
	if !ok {
		return pin, ErrNoPin
	}
	// Keep the existing declaration encoding, including colon-separated hex.
	raw = bytes.ReplaceAll(bytes.TrimSpace(raw), []byte(":"), nil)
	if len(raw) != hex.EncodedLen(len(pin)) {
		return pin, ErrNoPin
	}
	if _, err = hex.Decode(pin[:], raw); err != nil {
		return pin, ErrNoPin
	}
	return pin, nil
}

func (e *Endpoint) tlsConfig(res hp.Result, opt PathOptions, onPinError func(error)) (*tls.Config, error) {
	if res.TransportMode != transportMode {
		return nil, ErrNoPin
	}
	want, err := peerPin(res.PeerTransportData)
	if err != nil {
		return nil, err
	}
	if !res.Role.IsPunch() {
		return nil, ErrRole
	}
	// A failed server-side handshake is not returned by Listener.Accept.
	// Publish the local cause to the set before returning the TLS error.
	verify := func(state tls.ConnectionState) error {
		var cause error
		var pin [sha256.Size]byte
		if len(state.PeerCertificates) > 0 {
			pin = sha256.Sum256(state.PeerCertificates[0].Raw)
		}
		switch {
		case len(state.PeerCertificates) == 0 || subtle.ConstantTimeCompare(pin[:], want[:]) != 1:
			cause = ErrPin
		case len(opt.Peer) != 0 && opt.VerifyPeer != nil:
			if pe := life.Safe("VerifyPeer", func() { cause = opt.VerifyPeer(slices.Clone(opt.Peer), pin) }); pe != nil {
				cause = pe
			}
			if cause != nil {
				cause = errors.Join(ErrPin, cause)
			}
		}
		if cause != nil {
			onPinError(cause)
		}
		return cause
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{e.id.cert},
		NextProtos:             []string{e.cfg.ALPN},
		SessionTicketsDisabled: true,
		VerifyConnection:       verify,
	}
	if res.Role == protocol.RoleInitiator {
		// VerifyConnection authenticates the leaf against the session pin.
		cfg.InsecureSkipVerify = true
	} else {
		// Request the certificate even for self-signed peers. VerifyConnection
		// records missing certificates and rejects them in the same scope.
		cfg.ClientAuth = tls.RequestClientCert
	}
	return cfg, nil
}
