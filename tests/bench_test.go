package netproto_test

import (
	"fmt"
	"testing"
	"time"

	"example.com/netstack/environment/netproto"
)

func BenchmarkProcessRecord16KiB(b *testing.B) {
	fragment := seededBytes(netproto.MaxFragmentLength)
	b.SetBytes(int64(len(fragment)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rl := netproto.NewRecordLayer()
		rl.SetEncrypted(true)
		if err := rl.ProcessRecord(netproto.ContentTypeApplicationData, fragment); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyFinishedMAC(b *testing.B) {
	key := seededBytes(32)
	chunks := [][]byte{seededBytes(512), seededBytes(512), seededBytes(1024), seededBytes(64)}
	mac := netproto.FinishedMAC(key, chunks)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !netproto.VerifyFinishedMAC(key, chunks, mac) {
			b.Fatal("valid MAC rejected")
		}
	}
}

func BenchmarkTicketRedeem(b *testing.B) {
	store := netproto.NewTicketStore()
	issued := time.Unix(1700000000, 0)
	now := issued.Add(time.Minute)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := fmt.Sprintf("ticket-%d", i)
		if err := store.Redeem(id, issued, now, time.Hour, 30*time.Second); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkContinuationGuard(b *testing.B) {
	fragment := seededBytes(4096)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		framer := netproto.NewH2Framer()
		framer.OpenStream(1)
		for j := 0; j < 8; j++ {
			if err := framer.ProcessContinuation(1, fragment); err != nil {
				b.Fatal(err)
			}
		}
		framer.EndHeaders(1)
	}
}
