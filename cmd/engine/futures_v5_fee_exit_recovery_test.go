package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

type feeExitRecoveryTestReaderV5 struct{ feeRecoveryTestReaderV5 }

func (r *feeExitRecoveryTestReaderV5) ReadOriginalOwnerFeeExit(ctx context.Context, l wallet.OwnerFeeRecoveryLeaseV5, d string) ([]byte, error) {
	return r.ReadOriginalOwnerFee(ctx, l, d)
}
func feeExitRecoveryAttemptFixtureV5(t *testing.T, stale, changed bool) (*standardFeeExitRecoveryAttempt, *feeExitRecoveryTestReaderV5, []byte) {
	t.Helper()
	s := standardExecutionScope()
	now := time.Now().UTC().Unix()
	d := strings.Repeat("a", 64)
	after := strings.Repeat("b", 64)
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewOwnerFeeRecoveryLeaseV5(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	l := wallet.AtomicV3ExitLeg{OwnerID: "fixture-owner", OrderID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-owner", "fixture-client"), Side: "LONG", Version: 1, QtyRaw: 100000000, RiskRaw: 10000000, FeeRaw: 2000000, CustodyRef: "fixture-custody", CustodyVersion: 2, CustodySHA256: d, PolicyRef: "fixture-policy", PolicySHA256: d}
	i := wallet.AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture-fee", EffectID: "exit-fixture-fee-effect", Kind: "CANCEL", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, ApprovalRef: "fixture-approval", ApprovalSHA256: d, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: d, BookSHA256: d, ObservedUnix: now - 3, ExpiresUnix: now + 30, First: l}
	inner, e := wallet.EncodeAtomicV3ExitPlan(i)
	if e != nil {
		t.Fatal(e)
	}
	innerSHA := v3RecoveryTestDigest(inner)
	plan, e := wallet.EncodeOwnerFeeExitPlanV1(wallet.OwnerFeeExitPlanV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, InnerExitPlan: inner, InnerExitPlanSHA256: innerSHA, CancelOriginalTermsSHA256: d, CancelOpeningFeeRaw: 1000})
	if e != nil {
		t.Fatal(e)
	}
	outer := v3RecoveryTestDigest(plan)
	leg := wallet.OwnerFeeExitLegReceiptV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, OuterPlanSHA256: outer, ActionRef: i.ActionRef, EffectID: i.EffectID, OwnerID: l.OwnerID, OrderID: l.OrderID, Role: "CANCEL", TermsSHA256: d, QtyRaw: l.QtyRaw, RiskReleasedRaw: l.RiskRaw, PositionFeeReleasedRaw: l.FeeRaw, OpeningFeeReleasedRaw: 1000, CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: d, CustodySHA256After: after, TotalBeforeRaw: "50000000", TotalAfterRaw: "50000000", HeldBeforeRaw: "12001000", HeldAfterRaw: "0"}
	lb := v3RecoveryTestJSON(t, leg)
	lh := v3RecoveryTestDigest(lb)
	out := v3RecoveryTestJSON(t, wallet.OwnerFeeExitReceiptV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, Kind: i.Kind, ActionRef: i.ActionRef, EffectID: i.EffectID, OuterPlanSHA256: outer, InnerPlanSHA256: innerSHA, Status: "COMMITTED", WriterGeneration: s.Epoch, DecisionUnix: now - 2, QtyRaw: l.QtyRaw, CanceledOrderID: l.OrderID, CanceledVersion: 2, CancelHeldReleased: 12001000, Legs: []wallet.OwnerFeeOriginalV1{{OriginalBytes: lb, OriginalSHA256: lh}}, Postings: []wallet.OwnerFeeOriginalV1{}})
	receiptSHA := v3RecoveryTestDigest(out)
	locked := map[string]any{"owner_id": l.OwnerID, "order_id": l.OrderID, "lot_id": "", "side": l.Side, "version": l.Version, "qty_raw": l.QtyRaw, "risk_raw": l.RiskRaw, "fee_raw": l.FeeRaw, "entry_notional_raw": 0, "policy_ref": l.PolicyRef, "policy_digest": `\x` + d, "custody_ref": l.CustodyRef, "custody_digest": `\x` + d, "custody_version": l.CustodyVersion, "total_before": 50000000, "held_before": 12001000}
	cust := func(rev, held int64) map[string]any {
		return map[string]any{"release_ref": s.Release, "release_epoch": 9, "owner_id": l.OwnerID, "asset": "BI2XUSD", "custody_ref": l.CustodyRef, "independent_funding_evidence_ref": "fixture-funding", "total_raw": 50000000, "held_raw": held, "revision": rev}
	}
	canceled := map[string]any{"order_id": l.OrderID, "plan_ref": "fixture-original-plan", "release_ref": s.Release, "release_epoch": 9, "symbol": s.Symbol, "owner_id": l.OwnerID, "client_id": "fixture-client", "side": l.Side, "policy_ref": l.PolicyRef, "policy_digest": `\x` + d, "time_in_force": "GTC", "limit_raw": 100, "max_price_raw": 100, "leverage": 10, "qty_raw": l.QtyRaw, "filled_raw": 0, "remaining_raw": 0, "canceled_raw": l.QtyRaw, "risk_raw": 0, "fee_raw": 0, "created_ns": 1, "version": 2, "state": "CANCELED", "opening_fee_raw": 0}
	w := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "kind": i.Kind, "outerPlanSha256": outer, "innerPlanSha256": innerSHA, "receiptSha256": receiptSHA, "legs": []any{map[string]any{"originalSha256": lh, "lockedLeg": locked, "allocatedLeg": locked, "custodyBefore": cust(2, 12001000), "custodyAfter": cust(3, 0), "actualRemainingLot": nil, "actualCanceledOrder": canceled}}, "postings": []any{}, "recipientHeads": []any{}, "recipientTails": []any{}, "currentRecipientProofBytes": nil, "currentRecipientProofSha256": nil, "currentRecipientSignerRef": nil, "currentRecipientSignerKeySha256": nil, "currentRecipientSignature": nil})
	wSHA := v3RecoveryTestDigest(w)
	row := wallet.OwnerFeeRecoveryBookRowV5{OwnerModeRecoveryBookRowV3: wallet.OwnerModeRecoveryBookRowV3{ID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "survivor", "survive"), Account: "survivor", ClientID: "survive", Side: "SHORT", PriceRaw: 100, MaxPriceRaw: 100, QtyRaw: 100, RemainingRaw: 100, Leverage: 10, HeldRaw: json.Number("1"), HeldRiskRaw: 1, CreatedNS: 1, Version: 1, PolicyRef: "survivor-policy", PolicySHA256: d, CustodyRef: "survivor-custody", CustodyVersion: 1, CustodySHA256: d}, OpeningFeeTermsSHA256: d}
	book := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2, "orders": []wallet.OwnerFeeRecoveryBookRowV5{row}})
	bSHA := v3RecoveryTestDigest(book)
	source := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 2, "bookSequence": 2, "bookSha256": bSHA, "custody": []any{map[string]any{"ownerId": l.OwnerID, "custodyRef": l.CustodyRef, "version": 3, "custodySha256": after}, map[string]any{"ownerId": row.Account, "custodyRef": row.CustodyRef, "version": 1, "custodySha256": d}}, "positions": []any{}, "feeRecipients": []any{}, "effects": []any{map[string]any{"effectId": i.EffectID, "kind": "exit-cancel", "role": "", "outerPlanSha256": outer, "receiptSha256": receiptSHA}}, "feePostings": []any{}, "outcomes": []any{map[string]any{"outerPlanSha256": outer, "outcomeSha256": receiptSHA}}, "outbox": []any{map[string]any{"outerPlanSha256": outer, "eventSha256": d}}})
	srcSHA := v3RecoveryTestDigest(source)
	currentSeq := int64(2)
	currentSHA := srcSHA
	if stale {
		currentSeq = 3
		currentSHA = strings.Repeat("c", 64)
	}
	enc := base64.StdEncoding.EncodeToString
	read := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "actionRef": i.ActionRef, "effectId": i.EffectID, "kind": i.Kind, "outerPlanSha256": outer, "innerPlanSha256": innerSHA, "receiptSha256": receiptSHA, "receiptBytes": enc(out), "preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d, "postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": srcSHA, "postBookSha256": bSHA, "postSourceBytes": enc(source), "postBookBytes": enc(book), "currentSourceSequence": currentSeq, "currentBookSequence": 2, "currentSourceSha256": currentSHA, "currentBookSha256": bSHA, "conservationBytes": enc(w), "conservationSha256": wSHA})
	s.Checkpoint = "fixture-new-post-checkpoint"
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{19}, 32))
	pin := wallet.OwnerFeeExitRecoveryPinV5{OwnerFeeRecoveryPinV5: wallet.OwnerFeeRecoveryPinV5{Lane: wallet.OwnerFeeLaneV1, OwnerModeRecoveryPinV3: wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, CurrentSourceSequence: currentSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSHA, CurrentBookSHA256: bSHA, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), RecoverySignerRef: "fixture-recovery", CheckpointSignerRef: "fixture-precheck", CheckpointSignerSHA256: d, RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}}}
	manifest := v3RecoveryTestJSON(t, wallet.OwnerFeeExitRecoveryManifestV5{Version: 5, Lane: wallet.OwnerFeeLaneV1, SignerRef: pin.RecoverySignerRef, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, ActionRef: i.ActionRef, EffectID: i.EffectID, Kind: i.Kind, OuterPlanSHA256: outer, InnerPlanSHA256: innerSHA, ReceiptSHA256: receiptSHA, ConservationSHA256: wSHA, ReaderSHA256: v3RecoveryTestDigest(read), PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d, PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: srcSHA, PostBookSHA256: bSHA, CurrentSourceSequence: currentSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSHA, CurrentBookSHA256: bSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(key, append([]byte(wallet.OwnerFeeExitRecoveryDomainV5), manifest...))
	reader := &feeExitRecoveryTestReaderV5{feeRecoveryTestReaderV5{raw: read, scope: s, planDigest: outer, changeSecond: changed}}
	a, e := newStandardFeeExitRecoveryAttempt(standardFeeExitRecoveryBinding{s, 9, lease, reader}, pin, plan, manifest, sig)
	if e != nil {
		t.Fatal(e)
	}
	return a, reader, out
}
func TestFeeExitRecoveryPrivateReadbackV5(t *testing.T) {
	ctx := context.Background()
	a, reader, want := feeExitRecoveryAttemptFixtureV5(t, false, false)
	v, e := a.restoreCurrent(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	rows := v.ref.AllOrders()
	if len(rows) != 1 || rows[0].AccountID != "survivor" || reader.calls != 2 {
		t.Fatal("private current Book")
	}
	o, ok := v.OriginalReceipt()
	if !ok || !bytes.Equal(o, want) {
		t.Fatal("receipt drift")
	}
	for _, mode := range []string{"historical", "second-read-change", "typed-nil", "wrong-lease"} {
		t.Run(mode, func(t *testing.T) {
			b, _, want := feeExitRecoveryAttemptFixtureV5(t, mode == "historical", mode == "second-read-change")
			if mode == "typed-nil" {
				b.binding.reader = (*feeExitRecoveryTestReaderV5)(nil)
			}
			if mode == "wrong-lease" {
				b.pin.LeaseSHA256 = strings.Repeat("d", 64)
			}
			v, e := b.restoreCurrent(ctx)
			if v != nil || !errors.Is(e, wallet.ErrUnknown) {
				if v != nil {
					v.Close()
				}
				t.Fatal("unverified current view adopted", e)
			}
			if mode == "historical" {
				o, e := b.originalReplay(ctx)
				if e != nil || !bytes.Equal(o, want) {
					t.Fatal("original replay", e)
				}
			}
		})
	}
}
