package main

import (
	"bytes"
	"context"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

type syntheticCrossNativeCurrentReaderV6 struct {
	raw          wallet.CrossNativeReadbackV6
	scope        wallet.CrossScopeV1
	head         wallet.CrossSymbolHeadV1
	calls        int
	changeSecond bool
}

func (r *syntheticCrossNativeCurrentReaderV6) ReadCrossNativeCurrent(ctx context.Context, l wallet.CrossNativeReadLeaseV6) (wallet.CrossNativeReadbackV6, error) {
	if ctx.Err() != nil || !l.Matches(r.scope, r.head.Symbol, r.head) {
		return wallet.CrossNativeReadbackV6{}, wallet.ErrUnknown
	}
	r.calls++
	raw := wallet.CrossNativeReadbackV6{RosterBytes: bytes.Clone(r.raw.RosterBytes), HeadBytes: bytes.Clone(r.raw.HeadBytes)}
	if r.changeSecond && r.calls == 2 {
		raw.HeadBytes = append(raw.HeadBytes, ' ')
	}
	return raw, nil
}
func TestCrossNativeCurrentReadBindingV6(t *testing.T) {
	now := time.Now().UnixMilli()
	d := strings.Repeat("a", 64)
	token := strings.Repeat("a", 43)
	lh := v3RecoveryTestDigest([]byte(token))
	scope := wallet.CrossScopeV1{ReleaseRef: "cross-release", Lane: "STOCK_NINE", Asset: "BI2XUSD", OwnerID: "cross-owner", CustodyRef: "cross-custody", FundingEvidenceRef: "funding", FundingEvidenceSHA256: d, CustodySourceSHA256: d, ReleaseEpoch: 5}
	w := wallet.CrossCustodyWitnessV1{Version: 1, Scope: scope, CustodySHA256: d, CompleteRosterSHA256: d, Revision: 1, ObservedMS: now - 10, ExpiresMS: now + 2500, TotalRaw: "10000", HeldRaw: "0", Sources: []wallet.CrossSymbolHeadV1{}, Orders: []wallet.CrossOrderHoldV1{}, Lots: []wallet.CrossLotHoldV1{}, FundingHolds: []wallet.CrossFundingHoldV1{}}
	heads := []any{}
	target := "BTC-BI2XUSD"
	var targetHead wallet.CrossSymbolHeadV1
	for _, sym := range []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"} {
		h := wallet.CrossSymbolHeadV1{Symbol: sym, WriterID: "cross-writer", CheckpointRef: "cp-" + sym, SourceSHA256: d, BookSHA256: d, LeaseSHA256: lh, PolicyRef: "policy-" + sym, PolicySHA256: d, WriterGeneration: 2, SourceSequence: 4, BookSequence: 3, CustodyRevision: 1}
		if sym == target {
			h.MarkFrameSHA256 = d
			h.MarkProofSHA256 = d
			h.PriceRaw = 10000000000
			h.MaintenanceRateRaw8 = 500000
			h.SourceMS = now - 100
			h.ObservedMS = now - 50
			h.ExpiresMS = now + 2500
			targetHead = h
		}
		w.Sources = append(w.Sources, h)
		heads = append(heads, map[string]any{"Symbol": h.Symbol, "WriterID": h.WriterID, "WriterGeneration": h.WriterGeneration, "LeaseSHA256": h.LeaseSHA256, "SourceSequence": h.SourceSequence, "BookSequence": h.BookSequence, "SourceSHA256": h.SourceSHA256, "BookSHA256": h.BookSHA256})
	}
	rawWitness := v3RecoveryTestJSON(t, w)
	pin := wallet.CrossWitnessPinV1{SnapshotSHA256: v3RecoveryTestDigest(rawWitness), CompleteRosterSHA256: w.CompleteRosterSHA256, CustodySHA256: w.CustodySHA256, Scope: w.Scope, Revision: w.Revision, ExpiresMS: w.ExpiresMS}
	raw := wallet.CrossNativeReadbackV6{RosterBytes: v3RecoveryTestJSON(t, map[string]any{"Version": 1, "Scope": scope, "CustodySHA256": w.CustodySHA256, "CompleteRosterSHA256": w.CompleteRosterSHA256, "Revision": w.Revision, "TotalRaw": w.TotalRaw, "HeldRaw": w.HeldRaw, "Orders": w.Orders, "Lots": w.Lots, "FundingHolds": w.FundingHolds}), HeadBytes: v3RecoveryTestJSON(t, heads)}
	l, e := wallet.NewCrossNativeReadLeaseV6(scope, target, targetHead.WriterID, targetHead.WriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	r := &syntheticCrossNativeCurrentReaderV6{raw: raw, scope: scope, head: targetHead}
	b, e := bindCrossNativeCurrentV6(l, r, rawWitness, pin, target, wallet.CrossNativeReservePurposeV6)
	if e != nil {
		t.Fatal("exact expected target", e)
	}
	v, e := b.readVerified(t.Context())
	if e != nil || r.calls != 2 {
		t.Fatal("two complete actual synthetic readbacks", e)
	}
	eq, ok := v.ReserveEquity()
	if !ok || eq.FreeRaw != "10000" {
		t.Fatal("read-only equity result", eq)
	}
	r.calls = 0
	r.changeSecond = true
	if _, e = b.readVerified(t.Context()); e == nil || r.calls != 2 {
		t.Fatal("different actual native head bytes accepted")
	}
	wrong, e := wallet.NewCrossNativeReadLeaseV6(scope, target, targetHead.WriterID, targetHead.WriterGeneration, strings.Repeat("b", 43))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = bindCrossNativeCurrentV6(wrong, r, rawWitness, pin, target, wallet.CrossNativeReservePurposeV6); e == nil || r.calls != 2 {
		t.Fatal("wrong lease reached reader")
	}
	if _, e = bindCrossNativeCurrentV6(l, (*syntheticCrossNativeCurrentReaderV6)(nil), rawWitness, pin, target, wallet.CrossNativeReservePurposeV6); e == nil {
		t.Fatal("typed nil current role")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = b.readVerified(ctx); e == nil || r.calls != 2 {
		t.Fatal("canceled current read")
	}
}
