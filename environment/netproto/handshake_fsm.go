package netproto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
)

// TLS version code points.
const (
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// ErrDowngradeDetected is returned when a TLS 1.3 capable server
// signals a downgrade sentinel while TLS 1.3 was negotiated.
var ErrDowngradeDetected = errors.New("downgrade sentinel present in ServerRandom for negotiated TLS 1.3")

// RFC 8446 section 4.1.3 downgrade sentinels placed in the last
// eight bytes of ServerRandom by a TLS 1.3 capable server that
// negotiates an older version.
var (
	sentinelTLS12 = []byte{0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01}
	sentinelTLS11 = []byte{0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00}
)

// CheckServerRandom validates the server random value against the
// negotiated version.
//
// Advisory 2a (downgrade): this baseline ignores the downgrade
// sentinels entirely, so an active attacker can force a weaker
// version without detection.
func CheckServerRandom(negotiated uint16, serverRandom [32]byte) error {
	_ = negotiated
	_ = serverRandom
	return nil
}

// TranscriptHash hashes the handshake transcript chunks in order.
func TranscriptHash(chunks [][]byte) []byte {
	h := sha256.New()
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

// FinishedMAC computes the expected Finished MAC over the transcript.
func FinishedMAC(key []byte, chunks [][]byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(TranscriptHash(chunks))
	return mac.Sum(nil)
}

// VerifyFinishedMAC checks a peer Finished MAC.
//
// Advisory 2b (MAC timing and partial transcript): this baseline
// MACs only the first transcript chunk, so later handshake messages
// are unauthenticated, and it compares with bytes.Equal, which
// returns at the first differing byte and leaks timing.
func VerifyFinishedMAC(key []byte, chunks [][]byte, provided []byte) bool {
	if len(chunks) == 0 {
		return false
	}
	expected := FinishedMAC(key, chunks[:1])
	return bytes.Equal(expected, provided)
}
