package netproto_test

import (
	"testing"

	"example.com/netstack/environment/netproto"
)

// FuzzProcessRecord checks the record-layer invariant under arbitrary
// content types and fragment sizes: the reassembly buffer never grows
// past the 16384 byte cap, and a rejected record leaves it empty.
func FuzzProcessRecord(f *testing.F) {
	f.Add(byte(23), 16384)
	f.Add(byte(21), 2)
	f.Add(byte(23), 65536)
	f.Add(byte(22), 0)
	f.Fuzz(func(t *testing.T, contentType byte, size int) {
		if size < 0 {
			size = -size
		}
		if size > 1<<20 {
			size = 1 << 20
		}
		rl := netproto.NewRecordLayer()
		rl.SetEncrypted(true)
		err := rl.ProcessRecord(contentType, make([]byte, size))
		if err != nil && rl.Buffered() != 0 {
			t.Fatalf("rejected record left %d buffered bytes", rl.Buffered())
		}
		if rl.Buffered() > netproto.MaxFragmentLength {
			t.Fatalf("buffer grew to %d bytes, cap is %d", rl.Buffered(), netproto.MaxFragmentLength)
		}
	})
}

// FuzzContinuationGuard checks that no sequence of continuation
// fragments is accepted past the header-block byte cap without an
// ErrEnhanceYourCalm rejection.
func FuzzContinuationGuard(f *testing.F) {
	f.Add(8192, 16)
	f.Add(1024, 40)
	f.Add(65536, 2)
	f.Fuzz(func(t *testing.T, size int, frames int) {
		if size < 0 {
			size = -size
		}
		if size > 1<<17 {
			size = 1 << 17
		}
		if frames < 0 {
			frames = -frames
		}
		if frames > 128 {
			frames = 128
		}
		framer := netproto.NewH2Framer()
		framer.OpenStream(1)
		accepted := 0
		for i := 0; i < frames; i++ {
			if err := framer.ProcessContinuation(1, make([]byte, size)); err != nil {
				return
			}
			accepted += size
			if accepted > netproto.MaxHeaderBlockBytes {
				t.Fatalf("accepted %d header bytes past cap %d", accepted, netproto.MaxHeaderBlockBytes)
			}
		}
	})
}
