package netproto_test

import (
	"errors"
	"testing"
	"time"

	"example.com/netstack/environment/netproto"
)

func TestPoCCumulativeRecordOverflowRejected(t *testing.T) {
	rl := netproto.NewRecordLayer()
	if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(8192)); err != nil {
		t.Fatalf("first half fragment rejected: %v", err)
	}
	err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(8193))
	if !errors.Is(err, netproto.ErrRecordOverflow) {
		t.Fatalf("cumulative overflow: got err=%v, want ErrRecordOverflow", err)
	}
	if rl.Buffered() != 0 {
		t.Fatalf("buffer not cleared: %d bytes remain", rl.Buffered())
	}
}

func TestPoCMACWrongKeyAndEmptyTranscriptRejected(t *testing.T) {
	key := seededBytes(32)
	other := seededBytes(32)
	other[0] ^= 0xff
	chunks := [][]byte{[]byte("client-hello"), []byte("server-hello")}
	if netproto.VerifyFinishedMAC(other, chunks, netproto.FinishedMAC(key, chunks)) {
		t.Fatal("MAC verified under the wrong key")
	}
	if netproto.VerifyFinishedMAC(key, nil, netproto.FinishedMAC(key, chunks)) {
		t.Fatal("MAC verified for an empty transcript")
	}
}

func TestPoCSecondResetBurstInsideWindowRejected(t *testing.T) {
	framer := netproto.NewH2Framer()
	now := time.Unix(1700000000, 0)
	for i := 0; i < netproto.MaxResetsPerWindow; i++ {
		id := uint32(5000 + i)
		framer.OpenStream(id)
		if err := framer.ProcessReset(id, now); err != nil {
			t.Fatalf("reset %d inside budget rejected: %v", i, err)
		}
	}
	framer.OpenStream(6000)
	err := framer.ProcessReset(6000, now.Add(50 * time.Millisecond))
	if !errors.Is(err, netproto.ErrEnhanceYourCalm) {
		t.Fatalf("reset past budget inside window: got err=%v, want ErrEnhanceYourCalm", err)
	}
}

func TestCompatDistinctTicketsBothAccepted(t *testing.T) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	now := issued.Add(time.Minute)
	for _, id := range []string{"ticket-a", "ticket-b", "ticket-c"} {
		if err := store.Redeem(id, issued, now, time.Hour, 30*time.Second); err != nil {
			t.Fatalf("distinct ticket %s rejected: %v", id, err)
		}
	}
	if store.SeenCount() != 3 {
		t.Fatalf("seen count=%d, want 3", store.SeenCount())
	}
}

func TestCompatSecondHeaderBlockAfterEndHeadersAccepted(t *testing.T) {
	framer := netproto.NewH2Framer()
	framer.OpenStream(1)
	for block := 0; block < 3; block++ {
		for i := 0; i < 8; i++ {
			if err := framer.ProcessContinuation(1, seededBytes(4096)); err != nil {
				t.Fatalf("block %d continuation %d rejected: %v", block, i, err)
			}
		}
		framer.EndHeaders(1)
	}
}

func TestCompatPlaintextHandshakeSequenceAccepted(t *testing.T) {
	rl := netproto.NewRecordLayer()
	steps := []struct {
		ct   byte
		size int
	}{
		{netproto.ContentTypeHandshake, 512},
		{netproto.ContentTypeChangeCipherSpec, 1},
		{netproto.ContentTypeAlert, 2},
	}
	for i, step := range steps {
		if err := rl.ProcessRecord(step.ct, seededBytes(step.size)); err != nil {
			t.Fatalf("plaintext step %d rejected: %v", i, err)
		}
	}
	rl.SetEncrypted(true)
	rl.Reset()
	if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, seededBytes(1024)); err != nil {
		t.Fatalf("protected application data rejected: %v", err)
	}
}
