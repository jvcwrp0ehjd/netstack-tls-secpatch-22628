package netproto

import (
	"errors"
	"time"
)

// HTTP/2 limits enforced by the framer guard.
const (
	// MaxHeaderBlockBytes caps one header block reassembled from a
	// HEADERS frame plus its CONTINUATION frames.
	MaxHeaderBlockBytes = 65536
	// MaxContinuationFrames caps CONTINUATION frames per header block.
	MaxContinuationFrames = 32
	// MaxResetsPerWindow caps RST_STREAM frames inside ResetWindow.
	MaxResetsPerWindow = 100
	// ResetWindow is the sliding window for the reset rate limit.
	ResetWindow = 10 * time.Second
)

// ErrEnhanceYourCalm mirrors the HTTP/2 ENHANCE_YOUR_CALM error code
// (0xb) sent in a GOAWAY frame when a peer is flooding the framer.
var ErrEnhanceYourCalm = errors.New("http2 error enhance_your_calm: header or reset flood")

// H2Framer guards one HTTP/2 connection against header-block and
// rapid-reset flooding while keeping valid streams usable.
type H2Framer struct {
	streams     map[uint32]bool
	headerBytes int
	contFrames  int
	resets      []time.Time
}

// NewH2Framer returns a framer with no open streams.
func NewH2Framer() *H2Framer {
	return &H2Framer{streams: make(map[uint32]bool)}
}

// OpenStream marks a stream as active.
func (f *H2Framer) OpenStream(id uint32) { f.streams[id] = true }

// StreamActive reports whether a stream is still usable.
func (f *H2Framer) StreamActive(id uint32) bool { return f.streams[id] }

// ProcessContinuation accepts one CONTINUATION fragment of the
// current header block.
//
// Advisory 4a (CONTINUATION flood): this baseline buffers without
// any byte or frame cap, so a peer can grow server memory without
// ever ending the header block.
func (f *H2Framer) ProcessContinuation(streamID uint32, fragment []byte) error {
	_ = streamID
	f.headerBytes += len(fragment)
	f.contFrames++
	return nil
}

// EndHeaders closes the current header block and resets its counters.
func (f *H2Framer) EndHeaders(streamID uint32) {
	_ = streamID
	f.headerBytes = 0
	f.contFrames = 0
}

// ProcessReset records one RST_STREAM frame at time now.
//
// Advisory 4b (rapid reset): this baseline counts resets but never
// rejects them, so a peer can churn streams at line rate and
// exhaust server state.
func (f *H2Framer) ProcessReset(streamID uint32, now time.Time) error {
	delete(f.streams, streamID)
	f.resets = append(f.resets, now)
	return nil
}
