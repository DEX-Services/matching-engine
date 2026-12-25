package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type historicalSyntheticReader struct {
	raw     []byte
	binding standardHistoricalReleaseBinding
	digest  string
	calls   int
	change  bool
}

func (r *historicalSyntheticReader) ReadOriginalHistoricalRelease(ctx context.Context, l wallet.HistoricalReleaseLeaseV1, digest string) ([]byte, error) {
	b := r.binding
	if ctx.Err() != nil || digest != r.digest || !l.Matches(b.lane, b.release, b.symbol, b.authority, b.writer, b.epoch, b.generation) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	q := bytes.Clone(r.raw)
	if r.change && r.calls == 2 {
		q = append(q, ' ')
	}
	return q, nil
}
func historicalCleanupTestAttempt(t *testing.T, historical, change bool) (*standardHistoricalReleaseRecoveryAttempt, *historicalSyntheticReader, []byte) {
	t.Helper()
	now := time.Now().Unix()
	s := standardExecutionScope()
	d := strings.Repeat("a", 64)
	after := strings.Repeat("b", 64)
	token := strings.Repeat("c", 43)
	p := wallet.HistoricalReleasePlanV1{Version: 1, Lane: wallet.NativeStockPlanLaneV1, ActionRef: "historical-action", EffectID: "historical-effect", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, OwnerID: "fixture-owner", ClientID: "fixture-client", OrderVersion: 2, OriginalPlanSHA256: d, OriginalReserveReceiptSHA256: after, OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d, RemainingQtyRaw: 5, RiskRaw: 2, PositionFeeRaw: 1, Asset: "BI2XUSD", CustodyRef: "fixture-custody", CustodyVersion: 1, CustodySHA256: d, TotalRaw: "20", HeldRaw: "10", OriginalWriterID: s.Writer, OriginalWriterGeneration: s.Epoch, SourceSequence: 1, BookSequence: 1, SourceSHA256: d, BookSHA256: d, ReleaseAuthorityRef: "old-release-only", ReleaseAuthoritySHA256: d, CancelWriterID: "old-cancel-writer", CancelWriterGeneration: 1, CancelLeaseSHA256: d, CheckpointRef: "old-cancel-checkpoint", ObservedUnix: now - 30, ExpiresUnix: now - 20}
	p.OrderID = wallet.OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
	plan, e := wallet.EncodeHistoricalReleasePlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	ph := v3RecoveryTestDigest(plan)
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	release := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	rk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	originalPin := wallet.HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner", ReleaseSignerRef: "release", CheckpointSignerRef: "checkpoint", Owner: owner.Public().(ed25519.PublicKey), Release: release.Public().(ed25519.PublicKey), Checkpoint: ck.Public().(ed25519.PublicKey), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, WriterGeneration: p.CancelWriterGeneration, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, LatestExpiryUnix: p.ExpiresUnix}
	proof := wallet.HistoricalReleaseProofV1{OwnerSignature: ed25519.Sign(owner, append([]byte(wallet.HistoricalReleaseDomainV1+"owner\n"), plan...)), ReleaseSignature: ed25519.Sign(release, append([]byte(wallet.HistoricalReleaseDomainV1+"release\n"), plan...)), CheckpointSignature: ed25519.Sign(ck, append([]byte(wallet.HistoricalReleaseDomainV1+"checkpoint\n"), plan...))}
	receipt := v3RecoveryTestJSON(t, wallet.HistoricalReleaseReceiptV1{Version: 1, Lane: p.Lane, PlanSHA256: ph, ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: after, TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: "7", CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, Status: "CANCELED"})
	rh := v3RecoveryTestDigest(receipt)
	row := wallet.OwnerModeRecoveryBookRowV3{ID: wallet.OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, "survivor", "survivor-client"), Account: "survivor", ClientID: "survivor-client", Side: "SHORT", PriceRaw: 101, MaxPriceRaw: 101, QtyRaw: 1, RemainingRaw: 1, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 123, Version: 1, PolicyRef: "prior-policy", PolicySHA256: d, CustodyRef: "survivor-custody", CustodyVersion: 1, CustodySHA256: d}
	b := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": 9, "symbol": p.Symbol, "bookSequence": 2, "orders": []wallet.OwnerModeRecoveryBookRowV3{row}})
	bh := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": 9, "symbol": p.Symbol, "writerId": p.OriginalWriterID, "writerGeneration": p.OriginalWriterGeneration, "sourceSequence": 2, "bookSequence": 2, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": p.OwnerID, "custodyRef": p.CustodyRef, "version": 2, "custodySha256": after}, map[string]any{"ownerId": row.Account, "custodyRef": row.CustodyRef, "version": 1, "custodySha256": d}}, "positions": []any{}, "effects": []any{map[string]any{"effectId": "reserve-original", "planSha256": p.OriginalPlanSHA256, "receiptSha256": p.OriginalReserveReceiptSHA256}, map[string]any{"effectId": p.EffectID, "planSha256": ph, "receiptSha256": rh}}, "outcomes": []any{map[string]any{"planSha256": p.OriginalPlanSHA256, "outcomeSha256": d}, map[string]any{"planSha256": ph, "outcomeSha256": rh}}, "outbox": []any{map[string]any{"planSha256": p.OriginalPlanSHA256, "eventSha256": after}, map[string]any{"planSha256": ph, "eventSha256": d}}})
	sh := v3RecoveryTestDigest(src)
	pin := wallet.HistoricalReleaseRecoveryPinV1{Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, OwnerID: p.OwnerID, OrderID: p.OrderID, ActionRef: p.ActionRef, ReleaseEpoch: p.ReleaseEpoch, AuthorityRef: "current-release-only", CancelWriterID: "current-cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: v3RecoveryTestDigest([]byte(token)), CurrentCheckpointRef: "current-release-checkpoint", CurrentSourceSequence: 2, CurrentBookSequence: 2, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, RecoverySignerRef: "recovery", CurrentCheckpointSignerRef: "current-cp", CurrentCheckpointSignerSHA256: d, CurrentReleaseSignerRef: "current-release", CurrentReleaseSignerSHA256: after, RecoverySigner: rk.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}
	if historical {
		pin.CurrentSourceSequence = 3
		pin.CurrentSourceSHA256 = strings.Repeat("e", 64)
	}
	raw := v3RecoveryTestJSON(t, map[string]any{"version": 1, "lane": p.Lane, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "authorityRef": pin.AuthorityRef, "cancelWriterId": pin.CancelWriterID, "cancelWriterGeneration": pin.CancelWriterGeneration, "actionRef": p.ActionRef, "effectId": p.EffectID, "planSha256": ph, "receiptSha256": rh, "receiptBytes": base64.StdEncoding.EncodeToString(receipt), "preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d, "postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": sh, "postBookSha256": bh, "postSourceBytes": base64.StdEncoding.EncodeToString(src), "postBookBytes": base64.StdEncoding.EncodeToString(b), "currentSourceSequence": pin.CurrentSourceSequence, "currentBookSequence": 2, "currentSourceSha256": pin.CurrentSourceSHA256, "currentBookSha256": bh})
	m := v3RecoveryTestJSON(t, wallet.HistoricalReleaseRecoveryManifestV1{Version: 1, Lane: p.Lane, SignerRef: pin.RecoverySignerRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, OwnerID: p.OwnerID, OrderID: p.OrderID, ActionRef: p.ActionRef, EffectID: p.EffectID, OriginalAuthorityRef: p.ReleaseAuthorityRef, OriginalCancelWriterID: p.CancelWriterID, OriginalCancelWriterGeneration: p.CancelWriterGeneration, OriginalWriterID: p.OriginalWriterID, OriginalWriterGeneration: p.OriginalWriterGeneration, AuthorityRef: pin.AuthorityRef, CancelWriterID: pin.CancelWriterID, CancelWriterGeneration: pin.CancelWriterGeneration, CancelLeaseSHA256: pin.CancelLeaseSHA256, CurrentCheckpointRef: pin.CurrentCheckpointRef, PlanSHA256: ph, ReceiptSHA256: rh, ReaderSHA256: v3RecoveryTestDigest(raw), PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d, PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: sh, PostBookSHA256: bh, CurrentSourceSequence: pin.CurrentSourceSequence, CurrentBookSequence: 2, CurrentSourceSHA256: pin.CurrentSourceSHA256, CurrentBookSHA256: bh, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(rk, append([]byte(wallet.HistoricalReleaseRecoveryDomainV1), m...))
	lease, e := wallet.NewHistoricalReleaseLeaseV1(pin.Lane, pin.ReleaseRef, pin.Symbol, pin.AuthorityRef, pin.CancelWriterID, pin.ReleaseEpoch, pin.CancelWriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	r := &historicalSyntheticReader{raw: raw, digest: ph, change: change}
	binding := standardHistoricalReleaseBinding{p.Lane, p.ReleaseRef, p.Symbol, pin.AuthorityRef, pin.CancelWriterID, p.ReleaseEpoch, pin.CancelWriterGeneration, lease, r}
	r.binding = binding
	a, e := newStandardHistoricalReleaseRecoveryAttempt(binding, pin, originalPin, proof, plan, m, sig)
	if e != nil {
		t.Fatal(e)
	}
	return a, r, receipt
}
func TestHistoricalReleaseCleanupPrivateCurrentAndOriginalOnly(t *testing.T) {
	a, r, original := historicalCleanupTestAttempt(t, false, false)
	m, e := a.restoreCurrentReleaseCleanup(t.Context())
	if e != nil || m == nil || r.calls != 2 {
		t.Fatal("verified cleanup view", e)
	}
	defer m.Close()
	rows := m.ref.AllOrders()
	if len(rows) != 1 || rows[0].AccountID != "survivor" {
		t.Fatal("canceled order still present")
	}
	got, ok := m.OriginalReceipt()
	if !ok || !bytes.Equal(got, original) {
		t.Fatal("exact native original")
	}
	h, _, expect := historicalCleanupTestAttempt(t, true, false)
	if view, e := h.restoreCurrentReleaseCleanup(t.Context()); e == nil || view != nil {
		t.Fatal("historical original adopted")
	}
	if original, e := h.originalReplay(t.Context()); e != nil || !bytes.Equal(original, expect) {
		t.Fatal("historical original unavailable", e)
	}
	changed, _, _ := historicalCleanupTestAttempt(t, false, true)
	if view, e := changed.restoreCurrentReleaseCleanup(t.Context()); e == nil || view != nil {
		t.Fatal("changed second current view adopted")
	}
}
