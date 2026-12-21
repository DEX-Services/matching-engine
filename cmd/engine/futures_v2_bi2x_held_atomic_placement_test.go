package main

import (
	"strings"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func TestBI2XAtomicRestingViewRequiresNewExactWalletFIFOAndReserve(t *testing.T) {
	r := wallet.BI2XHeldOpeningEvidenceRequest{Symbol: standardV2BI2XContract, ReleaseRef: "fixture-atomic-release", ReleaseEpoch: 11,
		WriterGeneration: 15, CheckpointRef: "original-checkpoint", CheckpointSequence: 5, SnapshotDigest: strings.Repeat("a", 64),
		Account: "fixture-owner", ClientID: "fixture-client", IntentID: "fixture-intent", Side: "LONG", PriceRaw: 700000000,
		QtyRaw: 100000000, Leverage: 5, MarkDigest: strings.Repeat("b", 64)}
	r.OrderID = standardV2OrderID(futuresV2Scope{Symbol: r.Symbol, Release: r.ReleaseRef}, futuresV2Request{Account: r.Account, ClientID: r.ClientID})
	r.CandidateDigest = r.Digest()
	in := wallet.BI2XHeldAtomicRestingRequest{Request: r, Authority: wallet.BI2XHeldAtomicRestingAuthority{Writer: "fixture-writer", ReserveDigest: strings.Repeat("c", 64)}}
	initial := func() wallet.BI2XHeldRecoverySnapshot {
		return wallet.BI2XHeldRecoverySnapshot{Symbol: r.Symbol, Release: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Writer: in.Authority.Writer,
			WriterGeneration: r.WriterGeneration, Checkpoint: "next-checkpoint", Sequence: 6, Digest: strings.Repeat("d", 64),
			Orders: []wallet.RecoveryOrder{{ID: r.OrderID, Account: r.Account, ClientID: r.ClientID, Side: r.Side,
				PriceRaw: r.PriceRaw, QtyRaw: r.QtyRaw, Leverage: r.Leverage, Version: 1, HeldRaw: 22_000_000, CreatedNS: 1800000000000000010}},
			Effects: []wallet.RecoveryEffect{{Kind: "reserve", ID: "reserve-" + r.OrderID, Digest: in.Authority.ReserveDigest}}}
	}
	if !bi2xAtomicRestingNativeSnapshotMatches(initial(), in) {
		t.Fatal("original exact RESTING native projected order refused")
	}
	for _, x := range []struct {
		name string
		edit func(*wallet.BI2XHeldRecoverySnapshot)
	}{
		{"same-sequence", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Sequence = r.CheckpointSequence }},
		{"same-checkpoint", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Checkpoint = r.CheckpointRef }},
		{"same-snapshot", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Digest = r.SnapshotDigest }},
		{"later-version", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Orders[0].Version++ }},
		{"made-up-FIFO", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Orders[0].CreatedNS = 0 }},
		{"later-fill", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Orders[0].FilledRaw = 1 }},
		{"alien-owner", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Orders[0].Account = "fixture-other-owner" }},
		{"unrelated-reserve", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Effects[0].Digest = strings.Repeat("e", 64) }},
		{"no-reserve", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Effects = nil }},
		{"duplicate-order", func(s *wallet.BI2XHeldRecoverySnapshot) { s.Orders = append(s.Orders, s.Orders[0]) }},
	} {
		t.Run(x.name, func(t *testing.T) {
			s := initial()
			x.edit(&s)
			if bi2xAtomicRestingNativeSnapshotMatches(s, in) {
				t.Fatal("unverified or stale view was promoted to exact resting placement")
			}
		})
	}
}
