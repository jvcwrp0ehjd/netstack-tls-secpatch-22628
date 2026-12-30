package netproto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// HandshakeType identifies one TLS handshake message kind.
type HandshakeType byte

const (
	HandshakeClientHello         HandshakeType = 1
	HandshakeServerHello         HandshakeType = 2
	HandshakeNewSessionTicket    HandshakeType = 4
	HandshakeEncryptedExtensions HandshakeType = 8
	HandshakeCertificate         HandshakeType = 11
	HandshakeCertificateVerify   HandshakeType = 15
	HandshakeFinished            HandshakeType = 20
	HandshakeKeyUpdate           HandshakeType = 24
	HandshakeMessageHash         HandshakeType = 254
)

// HandshakeTypeName returns a stable printable name for a message.
func HandshakeTypeName(kind HandshakeType) string {
	names := map[HandshakeType]string{
		HandshakeClientHello:         "client_hello",
		HandshakeServerHello:         "server_hello",
		HandshakeNewSessionTicket:    "new_session_ticket",
		HandshakeEncryptedExtensions: "encrypted_extensions",
		HandshakeCertificate:         "certificate",
		HandshakeCertificateVerify:   "certificate_verify",
		HandshakeFinished:            "finished",
		HandshakeKeyUpdate:           "key_update",
		HandshakeMessageHash:         "message_hash",
	}
	if name, ok := names[kind]; ok {
		return name
	}
	return fmt.Sprintf("handshake_%d", byte(kind))
}

// EncodeHandshakeMessage frames one handshake body with its type
// byte and three byte length.
func EncodeHandshakeMessage(kind HandshakeType, body []byte) ([]byte, error) {
	if len(body) > 0xffffff {
		return nil, fmt.Errorf("%s body of %d bytes exceeds the length field",
			HandshakeTypeName(kind), len(body))
	}
	out := make([]byte, 4, len(body)+4)
	out[0] = byte(kind)
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	return append(out, body...), nil
}

// DecodeHandshakeMessage splits the first framed message off a
// buffer and returns the remainder for the next call.
func DecodeHandshakeMessage(raw []byte) (HandshakeType, []byte, []byte, error) {
	if len(raw) < 4 {
		return 0, nil, raw, fmt.Errorf("handshake header needs four bytes, got %d", len(raw))
	}
	size := int(raw[1])<<16 | int(raw[2])<<8 | int(raw[3])
	if len(raw)-4 < size {
		return HandshakeType(raw[0]), nil, raw, fmt.Errorf(
			"%s declares %d body bytes, only %d present",
			HandshakeTypeName(HandshakeType(raw[0])), size, len(raw)-4)
	}
	return HandshakeType(raw[0]), raw[4 : 4+size], raw[4+size:], nil
}

// Transcript accumulates handshake messages in order and can report
// the running hash at any point without disturbing later writes.
type Transcript struct {
	hash     hash.Hash
	messages int
	bytes    int
	kinds    []HandshakeType
}

// NewTranscript returns an empty SHA-256 transcript.
func NewTranscript() *Transcript {
	return &Transcript{hash: sha256.New()}
}

// NewTranscriptForSuite returns a transcript using the hash that
// belongs to the negotiated cipher suite.
func NewTranscriptForSuite(suite CipherSuite) *Transcript {
	return &Transcript{hash: hashForSuite(suite)()}
}

// WriteMessage frames and absorbs one handshake message.
func (t *Transcript) WriteMessage(kind HandshakeType, body []byte) error {
	framed, err := EncodeHandshakeMessage(kind, body)
	if err != nil {
		return err
	}
	t.hash.Write(framed)
	t.messages++
	t.bytes += len(framed)
	t.kinds = append(t.kinds, kind)
	return nil
}

// WriteRaw absorbs already framed bytes, for synthetic transcripts
// built from captured message encodings.
func (t *Transcript) WriteRaw(framed []byte) {
	t.hash.Write(framed)
	t.bytes += len(framed)
}

// Sum returns the current transcript hash. The transcript stays
// usable for further messages afterwards.
func (t *Transcript) Sum() []byte {
	return t.hash.Sum(nil)
}

// Messages reports how many framed messages were absorbed.
func (t *Transcript) Messages() int { return t.messages }

// Bytes reports how many framed bytes were absorbed.
func (t *Transcript) Bytes() int { return t.bytes }

// Kinds returns a copy of the absorbed message type sequence.
func (t *Transcript) Kinds() []HandshakeType {
	out := make([]HandshakeType, len(t.kinds))
	copy(out, t.kinds)
	return out
}

// Clone returns an independent transcript with the same state, for
// evaluating a candidate message before committing to it.
func (t *Transcript) Clone() (*Transcript, error) {
	marshaler, ok := t.hash.(encodingBinaryMarshaler)
	if !ok {
		return nil, fmt.Errorf("transcript hash does not support cloning")
	}
	state, err := marshaler.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("snapshotting transcript: %w", err)
	}
	fresh := sha256.New()
	if t.hash.Size() == 48 {
		fresh = newSHA384()
	}
	unmarshaler, ok := fresh.(encodingBinaryUnmarshaler)
	if !ok {
		return nil, fmt.Errorf("transcript hash does not support restore")
	}
	if err := unmarshaler.UnmarshalBinary(state); err != nil {
		return nil, fmt.Errorf("restoring transcript: %w", err)
	}
	clone := &Transcript{hash: fresh, messages: t.messages, bytes: t.bytes}
	clone.kinds = append(clone.kinds, t.kinds...)
	return clone, nil
}

// SyntheticTranscript builds the message_hash replacement used when
// a HelloRetryRequest restarts the handshake, per RFC 8446 4.4.1.
func SyntheticTranscript(firstClientHelloHash []byte) ([]byte, error) {
	if len(firstClientHelloHash) != sha256.Size &&
		len(firstClientHelloHash) != 48 {
		return nil, fmt.Errorf("client hello hash has %d bytes", len(firstClientHelloHash))
	}
	return EncodeHandshakeMessage(HandshakeMessageHash, firstClientHelloHash)
}

// FinishedVerifyData computes the Finished body for a transcript
// under a finished key, using the suite hash throughout.
func FinishedVerifyData(suite CipherSuite, finishedKey, transcriptHash []byte) []byte {
	mac := hmacForSuite(suite, finishedKey)
	mac.Write(transcriptHash)
	return mac.Sum(nil)
}

// sequenceBytes renders a record sequence number for nonce mixing
// in diagnostics and deterministic test vectors.
func sequenceBytes(sequence uint64) [8]byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], sequence)
	return out
}

// encodingBinaryMarshaler matches the state snapshot interface the
// standard library hash implementations expose.
type encodingBinaryMarshaler interface {
	MarshalBinary() ([]byte, error)
}

// encodingBinaryUnmarshaler matches the state restore interface the
// standard library hash implementations expose.
type encodingBinaryUnmarshaler interface {
	UnmarshalBinary([]byte) error
}

// newSHA384 returns a fresh SHA-384 hash for wide suites.
func newSHA384() hash.Hash { return sha512.New384() }

// hmacForSuite builds an HMAC keyed with key under the suite hash.
func hmacForSuite(suite CipherSuite, key []byte) hash.Hash {
	return hmac.New(hashForSuite(suite), key)
}

// hashBytes hashes one buffer with the suite hash in a single call.
func hashBytes(suite CipherSuite, data []byte) []byte {
	digest := hashForSuite(suite)()
	digest.Write(data)
	return digest.Sum(nil)
}
