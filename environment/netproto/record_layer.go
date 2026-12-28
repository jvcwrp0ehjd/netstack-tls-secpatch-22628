// Package netproto is a clean-room userspace TLS 1.3 record and
// handshake helper plus an HTTP/2 framing guard, written for a
// security patching benchmark task (seed 722628). It models the wire
// invariants of RFC 8446 and RFC 9113 in memory only; it performs no
// network I/O and holds no real credentials.
package netproto

import "errors"

// TLS record content types (RFC 8446 section 5.1).
const (
	ContentTypeChangeCipherSpec byte = 20
	ContentTypeAlert            byte = 21
	ContentTypeHandshake        byte = 22
	ContentTypeApplicationData  byte = 23
)

// MaxFragmentLength is the RFC 8446 limit for a single TLSPlaintext
// fragment: 2^14 bytes.
const MaxFragmentLength = 16384

// Alert errors returned by the record layer.
var (
	ErrRecordOverflow    = errors.New("alert record_overflow: fragment exceeds 16384 bytes")
	ErrUnexpectedMessage = errors.New("alert unexpected_message: plaintext alert after encryption started")
)

// RecordLayer reassembles inbound TLS records for one connection.
type RecordLayer struct {
	encrypted bool
	buf       []byte
}

// NewRecordLayer returns an empty record layer in plaintext mode.
func NewRecordLayer() *RecordLayer { return &RecordLayer{} }

// SetEncrypted marks the point where record protection starts. After
// this point only protected records may arrive.
func (r *RecordLayer) SetEncrypted(v bool) { r.encrypted = v }

// Encrypted reports whether record protection has started.
func (r *RecordLayer) Encrypted() bool { return r.encrypted }

// Buffered reports how many payload bytes are currently reassembled.
func (r *RecordLayer) Buffered() int { return len(r.buf) }

// Reset drops all buffered payload bytes.
func (r *RecordLayer) Reset() { r.buf = r.buf[:0] }

// ProcessRecord accepts one inbound record fragment and appends its
// payload to the reassembly buffer.
//
// Advisory 1 (record overflow and smuggling): this baseline accepts
// fragments of any size and accepts plaintext alert records even
// after encryption has started, so a peer can exhaust memory with a
// single oversized fragment or smuggle a plaintext alert into a
// protected stream.
func (r *RecordLayer) ProcessRecord(contentType byte, fragment []byte) error {
	_ = contentType
	r.buf = append(r.buf, fragment...)
	return nil
}
