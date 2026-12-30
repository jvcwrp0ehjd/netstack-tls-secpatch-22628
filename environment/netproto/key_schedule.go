package netproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// hashForSuite picks the transcript hash constructor for a suite.
func hashForSuite(suite CipherSuite) func() hash.Hash {
	if suite.UsesSHA384() {
		return sha512.New384
	}
	return sha256.New
}

// HKDFExtract runs the extract step of RFC 5869 with the suite hash.
// A nil salt is replaced by a string of hash length zeros.
func HKDFExtract(suite CipherSuite, salt, input []byte) []byte {
	newHash := hashForSuite(suite)
	if len(salt) == 0 {
		salt = make([]byte, suite.HashLength)
	}
	mac := hmac.New(newHash, salt)
	mac.Write(input)
	return mac.Sum(nil)
}

// HKDFExpand runs the expand step of RFC 5869 and returns length
// bytes of output keying material bound to the info string.
func HKDFExpand(suite CipherSuite, secret, info []byte, length int) ([]byte, error) {
	if length < 0 || length > 255*suite.HashLength {
		return nil, fmt.Errorf("expand length %d is outside the HKDF range", length)
	}
	newHash := hashForSuite(suite)
	out := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(newHash, secret)
		mac.Write(previous)
		mac.Write(info)
		mac.Write([]byte{counter})
		previous = mac.Sum(nil)
		out = append(out, previous...)
	}
	return out[:length], nil
}

// hkdfLabel builds the HkdfLabel structure of RFC 8446 section 7.1.
func hkdfLabel(length int, label string, context []byte) []byte {
	full := "tls13 " + label
	out := make([]byte, 0, 2+1+len(full)+1+len(context))
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(length))
	out = append(out, size[:]...)
	out = append(out, byte(len(full)))
	out = append(out, full...)
	out = append(out, byte(len(context)))
	out = append(out, context...)
	return out
}

// ExpandLabel derives length bytes under a TLS 1.3 label and a
// transcript context hash.
func ExpandLabel(suite CipherSuite, secret []byte, label string,
	context []byte, length int) ([]byte, error) {
	if len(label) > 249 {
		return nil, fmt.Errorf("label %q is too long for HkdfLabel", label)
	}
	if len(context) > 255 {
		return nil, fmt.Errorf("context of %d bytes is too long for HkdfLabel", len(context))
	}
	return HKDFExpand(suite, secret, hkdfLabel(length, label, context), length)
}

// DeriveSecret derives a named secret bound to a transcript hash.
func DeriveSecret(suite CipherSuite, secret []byte, label string,
	transcriptHash []byte) ([]byte, error) {
	return ExpandLabel(suite, secret, label, transcriptHash, suite.HashLength)
}

// TrafficKeys holds one direction of record protection material.
type TrafficKeys struct {
	Key []byte
	IV  []byte
}

// DeriveTrafficKeys expands a traffic secret into the AEAD key and
// static IV sized for the negotiated suite.
func DeriveTrafficKeys(suite CipherSuite, trafficSecret []byte) (TrafficKeys, error) {
	key, err := ExpandLabel(suite, trafficSecret, "key", nil, suite.KeyLength)
	if err != nil {
		return TrafficKeys{}, fmt.Errorf("deriving traffic key: %w", err)
	}
	iv, err := ExpandLabel(suite, trafficSecret, "iv", nil, suite.IVLength)
	if err != nil {
		return TrafficKeys{}, fmt.Errorf("deriving traffic iv: %w", err)
	}
	return TrafficKeys{Key: key, IV: iv}, nil
}

// RecordNonce builds a per record nonce by xoring the static IV
// with the big endian record sequence number, per RFC 8446 5.3.
func RecordNonce(iv []byte, sequence uint64) []byte {
	nonce := make([]byte, len(iv))
	copy(nonce, iv)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], sequence)
	offset := len(nonce) - len(counter)
	if offset < 0 {
		offset = 0
	}
	for i := 0; i+offset < len(nonce) && i < len(counter); i++ {
		nonce[offset+i] ^= counter[i]
	}
	return nonce
}

// KeySchedule tracks the early, handshake and master secrets of one
// connection as the handshake advances.
type KeySchedule struct {
	suite     CipherSuite
	early     []byte
	handshake []byte
	master    []byte
}

// NewKeySchedule starts a schedule from an optional pre-shared key.
func NewKeySchedule(suite CipherSuite, psk []byte) *KeySchedule {
	if len(psk) == 0 {
		psk = make([]byte, suite.HashLength)
	}
	return &KeySchedule{
		suite: suite,
		early: HKDFExtract(suite, nil, psk),
	}
}

// Suite returns the cipher suite the schedule derives for.
func (k *KeySchedule) Suite() CipherSuite { return k.suite }

// AdvanceToHandshake mixes the ephemeral shared secret into the
// schedule and returns the handshake secret.
func (k *KeySchedule) AdvanceToHandshake(shared []byte) ([]byte, error) {
	emptyHash := hashForSuite(k.suite)().Sum(nil)
	derived, err := DeriveSecret(k.suite, k.early, "derived", emptyHash)
	if err != nil {
		return nil, err
	}
	k.handshake = HKDFExtract(k.suite, derived, shared)
	out := make([]byte, len(k.handshake))
	copy(out, k.handshake)
	return out, nil
}

// AdvanceToMaster finishes the schedule with the zero input keying
// material step and returns the master secret.
func (k *KeySchedule) AdvanceToMaster() ([]byte, error) {
	if len(k.handshake) == 0 {
		return nil, fmt.Errorf("handshake secret is not derived yet")
	}
	emptyHash := hashForSuite(k.suite)().Sum(nil)
	derived, err := DeriveSecret(k.suite, k.handshake, "derived", emptyHash)
	if err != nil {
		return nil, err
	}
	k.master = HKDFExtract(k.suite, derived, make([]byte, k.suite.HashLength))
	out := make([]byte, len(k.master))
	copy(out, k.master)
	return out, nil
}

// ExporterSecret derives the exporter master secret for a finished
// handshake transcript.
func (k *KeySchedule) ExporterSecret(transcriptHash []byte) ([]byte, error) {
	if len(k.master) == 0 {
		return nil, fmt.Errorf("master secret is not derived yet")
	}
	return DeriveSecret(k.suite, k.master, "exp master", transcriptHash)
}
