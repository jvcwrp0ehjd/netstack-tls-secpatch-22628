package netproto_test

import (
	"errors"
	"math/rand"
	"sync"
	"testing"
	"time"

	"example.com/netstack/environment/netproto"
)

// Deterministic vectors, seed 722628 as fixed by the task brief.
func seededBytes(n int) []byte {
	rng := rand.New(rand.NewSource(722628))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Intn(256))
	}
	return b
}

func TestPoCRecordOverflowRejected(t *testing.T) {
	rl := netproto.NewRecordLayer()
	if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(8192)); err != nil {
		t.Fatalf("legal fragment rejected: %v", err)
	}
	err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(netproto.MaxFragmentLength+1))
	if !errors.Is(err, netproto.ErrRecordOverflow) {
		t.Fatalf("oversized fragment: got err=%v, want ErrRecordOverflow", err)
	}
	if rl.Buffered() != 0 {
		t.Fatalf("buffer not cleared after overflow: %d bytes remain", rl.Buffered())
	}
}

func TestPoCPlaintextAlertSmugglingRejected(t *testing.T) {
	rl := netproto.NewRecordLayer()
	rl.SetEncrypted(true)
	err := rl.ProcessRecord(netproto.ContentTypeAlert, []byte{2, 10})
	if !errors.Is(err, netproto.ErrUnexpectedMessage) {
		t.Fatalf("plaintext alert after encryption: got err=%v, want ErrUnexpectedMessage", err)
	}
	if rl.Buffered() != 0 {
		t.Fatalf("buffer not cleared after smuggled alert: %d bytes remain", rl.Buffered())
	}
}

func TestPoCDowngradeSentinelRejected(t *testing.T) {
	for _, tail := range []string{"DOWNGRD\x01", "DOWNGRD\x00"} {
		var random [32]byte
		copy(random[:], seededBytes(32))
		copy(random[24:32], tail)
		if err := netproto.CheckServerRandom(netproto.VersionTLS13, random); !errors.Is(err, netproto.ErrDowngradeDetected) {
			t.Fatalf("sentinel %q with TLS 1.3: got err=%v, want ErrDowngradeDetected", tail, err)
		}
	}
}

func TestPoCPartialTranscriptMACRejected(t *testing.T) {
	key := seededBytes(32)
	chunks := [][]byte{[]byte("client-hello"), []byte("server-hello"), []byte("certificate"), []byte("finished")}
	partial := netproto.FinishedMAC(key, chunks[:1])
	if netproto.VerifyFinishedMAC(key, chunks, partial) {
		t.Fatal("MAC over first transcript chunk only was accepted")
	}
	full := netproto.FinishedMAC(key, chunks)
	tampered := append([]byte(nil), full...)
	tampered[len(tampered)-1] ^= 0xff
	if netproto.VerifyFinishedMAC(key, chunks, tampered) {
		t.Fatal("tampered full-transcript MAC was accepted")
	}
	if netproto.VerifyFinishedMAC(key, chunks, full[:16]) {
		t.Fatal("truncated MAC was accepted")
	}
}

func TestPoCTicketReplaySequentialRejected(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	now := issued.Add(time.Minute)
	if err := store.Redeem("ticket-seed-722628", issued, now, time.Hour, 30*time.Second); err != nil {
		t.Fatalf("first redemption rejected: %v", err)
	}
	err := store.Redeem("ticket-seed-722628", issued, now, time.Hour, 30*time.Second)
	if !errors.Is(err, netproto.ErrTicketReplay) {
		t.Fatalf("second redemption: got err=%v, want ErrTicketReplay", err)
	}
}

func TestPoCTicketReplayConcurrentExactlyOneAccept(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	now := issued.Add(time.Minute)
	const workers = 16
	results := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- store.Redeem("ticket-parallel", issued, now, time.Hour, 30*time.Second)
		}()
	}
	wg.Wait()
	close(results)
	accepted, rejected := 0, 0
	for err := range results {
		switch {
		case err == nil:
			accepted++
		case errors.Is(err, netproto.ErrTicketReplay):
			rejected++
		default:
			t.Fatalf("unexpected redemption error: %v", err)
		}
	}
	if accepted != 1 || rejected != workers-1 {
		t.Fatalf("parallel replay: accepted=%d rejected=%d, want 1 and %d", accepted, rejected, workers-1)
	}
}

func TestPoCTicketAgeWindowEnforced(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	expired := issued.Add(2 * time.Hour)
	if err := store.Redeem("ticket-old", issued, expired, time.Hour, 30*time.Second); !errors.Is(err, netproto.ErrTicketExpired) {
		t.Fatalf("expired ticket: got err=%v, want ErrTicketExpired", err)
	}
	future := issued.Add(-time.Hour)
	if err := store.Redeem("ticket-future", issued, future, time.Hour, 30*time.Second); !errors.Is(err, netproto.ErrTicketFromFuture) {
		t.Fatalf("future ticket: got err=%v, want ErrTicketFromFuture", err)
	}
}

func TestPoCContinuationFloodRejected(t *testing.T) {
	framer := netproto.NewH2Framer()
	framer.OpenStream(1)
	framer.OpenStream(3)
	fragment := seededBytes(8192)
	var err error
	for i := 0; i < 16 && err == nil; i++ {
		err = framer.ProcessContinuation(1, fragment)
	}
	if !errors.Is(err, netproto.ErrEnhanceYourCalm) {
		t.Fatalf("continuation byte flood: got err=%v, want ErrEnhanceYourCalm", err)
	}
	if !framer.StreamActive(3) {
		t.Fatal("unrelated valid stream 3 was dropped during flood handling")
	}
}

func TestPoCContinuationFrameFloodRejected(t *testing.T) {
	framer := netproto.NewH2Framer()
	framer.OpenStream(1)
	var err error
	for i := 0; i < netproto.MaxContinuationFrames+8 && err == nil; i++ {
		err = framer.ProcessContinuation(1, []byte("x"))
	}
	if !errors.Is(err, netproto.ErrEnhanceYourCalm) {
		t.Fatalf("continuation frame flood: got err=%v, want ErrEnhanceYourCalm", err)
	}
}

func TestPoCRapidResetFloodRejected(t *testing.T) {
	framer := netproto.NewH2Framer()
	framer.OpenStream(999)
	now := time.Unix(1700000000, 0)
	var err error
	for i := 0; i < netproto.MaxResetsPerWindow+50 && err == nil; i++ {
		id := uint32(1000 + i)
		framer.OpenStream(id)
		err = framer.ProcessReset(id, now)
	}
	if !errors.Is(err, netproto.ErrEnhanceYourCalm) {
		t.Fatalf("rapid reset flood: got err=%v, want ErrEnhanceYourCalm", err)
	}
	if !framer.StreamActive(999) {
		t.Fatal("valid stream 999 was dropped during reset flood handling")
	}
}
