package netproto_test

import (
	"testing"
	"time"

	"example.com/netstack/environment/netproto"
)

func TestCompatMaxSizeRecordAccepted(t *testing.T) {
	rl := netproto.NewRecordLayer()
	if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(netproto.MaxFragmentLength)); err != nil {
		t.Fatalf("16384 byte fragment rejected: %v", err)
	}
	if rl.Buffered() != netproto.MaxFragmentLength {
		t.Fatalf("buffered=%d, want %d", rl.Buffered(), netproto.MaxFragmentLength)
	}
}

func TestCompatTwoHalfRecordsAccepted(t *testing.T) {
	rl := netproto.NewRecordLayer()
	rl.SetEncrypted(true)
	for i := 0; i < 2; i++ {
		if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(8192)); err != nil {
			t.Fatalf("half-size protected record %d rejected: %v", i, err)
		}
	}
}

func TestCompatPlaintextAlertBeforeEncryptionAccepted(t *testing.T) {
	rl := netproto.NewRecordLayer()
	if err := rl.ProcessRecord(netproto.ContentTypeAlert, []byte{1, 0}); err != nil {
		t.Fatalf("plaintext alert before encryption rejected: %v", err)
	}
}

func TestCompatNormalServerRandomAccepted(t *testing.T) {
	var random [32]byte
	copy(random[:], seededBytes(32))
	copy(random[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if err := netproto.CheckServerRandom(netproto.VersionTLS13, random); err != nil {
		t.Fatalf("normal ServerRandom rejected: %v", err)
	}
}

func TestCompatSentinelWithTLS12Accepted(t *testing.T) {
	var random [32]byte
	copy(random[:], seededBytes(32))
	copy(random[24:32], "DOWNGRD\x01")
	if err := netproto.CheckServerRandom(netproto.VersionTLS12, random); err != nil {
		t.Fatalf("expected sentinel with negotiated TLS 1.2 rejected: %v", err)
	}
}

func TestCompatFullTranscriptMACAccepted(t *testing.T) {
	key := seededBytes(32)
	chunks := [][]byte{[]byte("client-hello"), []byte("server-hello"), []byte("certificate"), []byte("finished")}
	if !netproto.VerifyFinishedMAC(key, chunks, netproto.FinishedMAC(key, chunks)) {
		t.Fatal("correct full-transcript MAC was rejected")
	}
}

func TestCompatFreshTicketAcceptedOnce(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	if err := store.Redeem("ticket-fresh", issued, issued.Add(5*time.Minute), time.Hour, 30*time.Second); err != nil {
		t.Fatalf("fresh ticket rejected: %v", err)
	}
	if store.SeenCount() != 1 {
		t.Fatalf("seen count=%d, want 1", store.SeenCount())
	}
}

func TestCompatTicketWithinSkewAccepted(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	now := issued.Add(-10 * time.Second)
	if err := store.Redeem("ticket-skew", issued, now, time.Hour, 30*time.Second); err != nil {
		t.Fatalf("ticket inside clock skew rejected: %v", err)
	}
}

func TestCompatNormalHeaderBlockAccepted(t *testing.T) {
	framer := netproto.NewH2Framer()
	framer.OpenStream(1)
	for i := 0; i < 4; i++ {
		if err := framer.ProcessContinuation(1, seededBytes(4096)); err != nil {
			t.Fatalf("normal continuation %d rejected: %v", i, err)
		}
	}
	framer.EndHeaders(1)
	if !framer.StreamActive(1) {
		t.Fatal("stream 1 inactive after normal header block")
	}
}

func TestCompatFewResetsAccepted(t *testing.T) {
	framer := netproto.NewH2Framer()
	now := time.Unix(1700000000, 0)
	for i := 0; i < 10; i++ {
		id := uint32(2000 + i)
		framer.OpenStream(id)
		if err := framer.ProcessReset(id, now); err != nil {
			t.Fatalf("reset %d of 10 rejected: %v", i, err)
		}
	}
}

func TestCompatResetsAfterWindowAccepted(t *testing.T) {
	framer := netproto.NewH2Framer()
	now := time.Unix(1700000000, 0)
	for i := 0; i < netproto.MaxResetsPerWindow; i++ {
		id := uint32(3000 + i)
		framer.OpenStream(id)
		if err := framer.ProcessReset(id, now); err != nil {
			t.Fatalf("reset %d inside budget rejected: %v", i, err)
		}
	}
	later := now.Add(netproto.ResetWindow + time.Second)
	framer.OpenStream(4000)
	if err := framer.ProcessReset(4000, later); err != nil {
		t.Fatalf("reset after window rejected: %v", err)
	}
}
