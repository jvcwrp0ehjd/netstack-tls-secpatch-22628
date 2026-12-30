package netproto

import (
	"errors"
	"fmt"
	"sync"
)

// Flow control constants from RFC 9113 section 6.9.
const (
	InitialFlowWindow = 65535
	MaxFlowWindow     = 1<<31 - 1
)

var (
	ErrFlowWindowExceeded = errors.New("flow control window would go negative")
	ErrFlowWindowOverflow = errors.New("flow control window exceeds the maximum")
	ErrZeroWindowUpdate   = errors.New("window update increment must be positive")
)

// FlowController tracks the connection window plus one window per
// stream for outbound DATA frames. It is safe for concurrent use.
type FlowController struct {
	mu         sync.Mutex
	connection int64
	initial    int64
	streams    map[uint32]int64
	consumed   int64
}

// NewFlowController returns a controller whose windows start at the
// given initial size, clamped into the legal range.
func NewFlowController(initial int) *FlowController {
	size := int64(initial)
	if size < 0 {
		size = 0
	}
	if size > MaxFlowWindow {
		size = MaxFlowWindow
	}
	return &FlowController{
		connection: size,
		initial:    size,
		streams:    make(map[uint32]int64),
	}
}

// OpenStream registers a stream window at the initial size.
func (f *FlowController) OpenStream(id uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.streams[id]; !ok {
		f.streams[id] = f.initial
	}
}

// CloseStream forgets a stream window and returns its remainder.
func (f *FlowController) CloseStream(id uint32) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	remainder := f.streams[id]
	delete(f.streams, id)
	return remainder
}

// Available reports how many DATA bytes may be sent on a stream
// right now, bounded by both windows.
func (f *FlowController) Available(id uint32) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	window, ok := f.streams[id]
	if !ok {
		window = f.initial
	}
	if f.connection < window {
		return f.connection
	}
	return window
}

// Consume charges size DATA bytes against both windows. Padding
// bytes count toward flow control, so callers pass the full frame
// payload length including pad length and padding.
func (f *FlowController) Consume(id uint32, size int) error {
	if size < 0 {
		return fmt.Errorf("data frame size %d is negative", size)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	window, ok := f.streams[id]
	if !ok {
		window = f.initial
		f.streams[id] = window
	}
	if int64(size) > window || int64(size) > f.connection {
		return fmt.Errorf("%w: stream %d asked for %d bytes",
			ErrFlowWindowExceeded, id, size)
	}
	f.streams[id] = window - int64(size)
	f.connection -= int64(size)
	f.consumed += int64(size)
	return nil
}

// WindowUpdate applies one WINDOW_UPDATE increment. Stream zero
// addresses the connection window.
func (f *FlowController) WindowUpdate(id uint32, increment uint32) error {
	if increment == 0 {
		return ErrZeroWindowUpdate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if id == 0 {
		if f.connection+int64(increment) > MaxFlowWindow {
			return ErrFlowWindowOverflow
		}
		f.connection += int64(increment)
		return nil
	}
	window, ok := f.streams[id]
	if !ok {
		window = f.initial
	}
	if window+int64(increment) > MaxFlowWindow {
		return fmt.Errorf("%w on stream %d", ErrFlowWindowOverflow, id)
	}
	f.streams[id] = window + int64(increment)
	return nil
}

// SetInitialWindow adjusts every open stream window by the delta
// between the old and new initial sizes, as SETTINGS requires.
func (f *FlowController) SetInitialWindow(size int) error {
	if size < 0 || size > MaxFlowWindow {
		return fmt.Errorf("initial window %d is outside the legal range", size)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delta := int64(size) - f.initial
	for id, window := range f.streams {
		adjusted := window + delta
		if adjusted > MaxFlowWindow {
			return fmt.Errorf("%w on stream %d after settings change",
				ErrFlowWindowOverflow, id)
		}
		f.streams[id] = adjusted
	}
	f.initial = int64(size)
	return nil
}

// ConnectionWindow reports the remaining connection window.
func (f *FlowController) ConnectionWindow() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connection
}

// ConsumedTotal reports DATA bytes charged since creation.
func (f *FlowController) ConsumedTotal() int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.consumed
}
