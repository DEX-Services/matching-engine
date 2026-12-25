package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func feeCurrentRecipientRecoveryTestAttemptV5(t *testing.T, stale, changeSecond bool) (*standardFeeCurrentRecipientRecoveryAttempt, *feeRecoveryTestReaderV5, []byte) {
	return feeCurrentRecipientRecoveryTestModeV5(t, stale, changeSecond, false)
}
func feeCurrentRecipientRecoveryTestModeV5(t *testing.T, stale, changeSecond, cumulative bool) (*standardFeeCurrentRecipientRecoveryAttempt, *feeRecoveryTestReaderV5, []byte) {
	t.Helper()
	now := time.Now().UTC().Unix()
	s := standardExecutionScope()
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewOwnerFeeRecoveryLeaseV5(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	i := wallet.OwnerModeIntentV3{Version: 3, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9,
		OwnerID: "synthetic-owner", ClientID: "fixture-client", IntentRef: "fixture-intent", PolicyRef: "fixture-policy", PolicySHA256: d,
		CustodyRef: "fixture-custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED",
		QtyRaw: 100000000, Leverage: 10, LimitPriceRaw: 10000000000, MaxPriceRaw: 10000000000, PostOnly: true, NotBeforeUnix: now - 10, ExpiresUnix: now + 40}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	intentSHA, e := wallet.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	p := wallet.OwnerModePlanV3{Version: 3, PlanRef: "fixture-plan", Intent: i, IntentSHA256: intentSHA, ApprovalRef: "fixture-approval", ApprovalSHA256: d,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, CheckpointSequence: 1,
		SourceHeadSHA256: d, BookHeadSHA256: d, BookSequence: 1, ObservedUnix: now - 3, ExpiresUnix: now + 30,
		Reserve: &wallet.OwnerModeEffectV3{EffectID: "fixture-reserve", CommandSHA256: d}, Fills: []wallet.OwnerModeFillV3{}}
	plan, e := wallet.EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	recipient := wallet.OwnerFeeRecipientV1{RecipientID: "fixture-treasury", CustodyRef: "fixture-recipient-custody", CustodyVersion: 1, CustodySHA256: d, ApprovalRef: "fixture-recipient-approval", ApprovalSHA256: d}
	terms := wallet.OwnerFeeTermsV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, OwnerID: i.OwnerID, PolicyRef: i.PolicyRef, PolicySHA256: i.PolicySHA256, ConfigurationRef: "fixture-config", ConfigurationSHA256: d, GlobalMakerRateRaw8: 45000, GlobalTakerRateRaw8: 90000, AccountClass: "NORMAL", AccountClassRef: "fixture-normal", AccountClassSHA256: d, DiscountRaw8: 50000000, DiscountRef: "fixture-discount", DiscountSHA256: d, ReferralRef: "fixture-no-referral", ReferralSHA256: d, Treasury: recipient, ObservedUnix: now - 5, ExpiresUnix: now + 40}
	tr, e := wallet.EncodeOwnerFeeTermsV1(terms)
	if e != nil {
		t.Fatal(e)
	}
	innerSHA := v3RecoveryTestDigest(plan)
	plan, e = wallet.EncodeOwnerFeePlanV1(wallet.OwnerFeePlanV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, InnerPlan: plan, InnerPlanSHA256: innerSHA, TakerTerms: tr, TakerTermsSHA256: v3RecoveryTestDigest(tr), OpeningFeeReserveRaw: 45000, Fills: []wallet.OwnerFeeFillV1{}})
	if e != nil {
		t.Fatal(e)
	}
	planSHA := v3RecoveryTestDigest(plan)
	termSHA := v3RecoveryTestDigest(tr)
	afterSHA := strings.Repeat("b", 64)
	before := map[string]any{"orderVersion": 0, "custodyVersion": 1, "custodySha256": d, "totalRaw": "50000000", "heldRaw": "0", "remainingRaw": 0, "riskRaw": 0, "positionFeeRaw": 0, "openingRaw": 0}
	after := map[string]any{"orderVersion": 1, "custodyVersion": 2, "custodySha256": afterSHA, "totalRaw": "50000000", "heldRaw": "12045000", "remainingRaw": 100000000, "riskRaw": 10000000, "positionFeeRaw": 2000000, "openingRaw": 45000}
	policy := map[string]any{"orderId": i.OrderID, "ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "side": i.Side, "policyRef": i.PolicyRef, "policySha256": i.PolicySHA256, "termsSha256": termSHA, "limitPriceRaw": i.LimitPriceRaw, "ceilingRaw": i.MaxPriceRaw, "leverage": i.Leverage, "positionReserveRateRaw8": 2000000}
	stored := v3RecoveryTestJSON(t, map[string]any{"version": 1, "lane": wallet.OwnerFeeLaneV1, "outerPlanSha256": planSHA, "effectId": p.Reserve.EffectID, "kind": "reserve", "termsSha256": termSHA, "orderId": i.OrderID, "ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "qtyRaw": i.QtyRaw, "priceRaw": i.MaxPriceRaw, "orderVersionBefore": 0, "orderVersionAfter": 1, "custodyVersionBefore": 1, "custodyVersionAfter": 2, "custodySha256Before": d, "custodySha256After": afterSHA, "totalBeforeRaw": "50000000", "totalAfterRaw": "50000000", "heldBeforeRaw": "0", "heldAfterRaw": "12045000", "remainingBeforeRaw": 0, "remainingAfterRaw": 100000000, "ceilingRaw": i.MaxPriceRaw, "leverage": i.Leverage, "positionReserveRateRaw8": 2000000, "riskBeforeRaw": 0, "riskAfterRaw": 10000000, "positionFeeBeforeRaw": 0, "positionFeeAfterRaw": 2000000, "openingBeforeRaw": 0, "openingAfterRaw": 45000, "feeRaw": 0, "referralRaw": 0, "treasuryRaw": 0})
	storedSHA := v3RecoveryTestDigest(stored)
	out := v3RecoveryTestJSON(t, wallet.OwnerFeeOutcomeV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, OuterPlanSHA256: planSHA, InnerPlanSHA256: innerSHA, Outcome: "COMMITTED", DecisionUnix: now - 2, WriterGeneration: s.Epoch, RestingRaw: i.QtyRaw, Reserve: &wallet.OwnerFeeOriginalV1{OriginalBytes: stored, OriginalSHA256: storedSHA}, Fills: []wallet.OwnerFeeOriginalV1{}, AtomicCommitRef: "fee-atomic-" + planSHA, DecisionEvidenceSHA256: d})
	outSHA := v3RecoveryTestDigest(out)
	row := wallet.OwnerFeeRecoveryBookRowV5{OwnerModeRecoveryBookRowV3: wallet.OwnerModeRecoveryBookRowV3{ID: i.OrderID, Account: i.OwnerID, ClientID: i.ClientID, Side: i.Side, PriceRaw: i.LimitPriceRaw, MaxPriceRaw: i.MaxPriceRaw, QtyRaw: i.QtyRaw, RemainingRaw: i.QtyRaw, Leverage: i.Leverage, HeldRaw: json.Number("12045000"), HeldRiskRaw: 10000000, HeldFeeRaw: 2000000, CreatedNS: 123, Version: 1, PolicyRef: i.PolicyRef, PolicySHA256: i.PolicySHA256, CustodyRef: i.CustodyRef, CustodyVersion: 2, CustodySHA256: afterSHA}, HeldOpeningFeeRaw: 45000, OpeningFeeTermsSHA256: termSHA}
	b := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2, "orders": []wallet.OwnerFeeRecoveryBookRowV5{row}})
	bSHA := v3RecoveryTestDigest(b)
	currentRecipient := recipient
	currentRecipient.CustodyVersion = 5
	currentRecipient.CustodySHA256 = strings.Repeat("c", 64)
	originalRecipientKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, 32))
	originalRecipientSigner := wallet.OwnerFeeSignerPinV1{Ref: "original-recipient-authority", Key: originalRecipientKey.Public().(ed25519.PublicKey)}
	originalLease := strings.Repeat("e", 64)
	recipientProof := wallet.OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, SignerRef: originalRecipientSigner.Ref, OuterPlanSHA256: planSHA, InnerPlanSHA256: innerSHA, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, LeaseSHA256: originalLease, CheckpointRef: p.CheckpointRef, SourceSequence: p.CheckpointSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceHeadSHA256, BookSHA256: p.BookHeadSHA256, ObservedUnix: now - 3, ExpiresUnix: now - 1, Recipients: []wallet.OwnerFeeCurrentRecipientV1{{RecipientID: currentRecipient.RecipientID, CustodyRef: currentRecipient.CustodyRef, ApprovalRef: currentRecipient.ApprovalRef, ApprovalSHA256: currentRecipient.ApprovalSHA256, CustodyVersion: currentRecipient.CustodyVersion, CustodySHA256: currentRecipient.CustodySHA256, CreditedRaw: "1000", TermsSHA256s: []string{termSHA}}}}
	proofRaw, e := wallet.EncodeOwnerFeeCurrentRecipientProofV1(recipientProof)
	if e != nil {
		t.Fatal(e)
	}
	proofSig := ed25519.Sign(originalRecipientKey, append([]byte(wallet.OwnerFeeCurrentRecipientDomainV1), proofRaw...))
	srcImage := map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 2, "bookSequence": 2, "bookSha256": bSHA, "custody": []any{map[string]any{"ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "version": 2, "custodySha256": afterSHA}}, "positions": []any{}, "feeRecipients": []any{map[string]any{"symbol": s.Symbol, "recipientId": recipient.RecipientID, "custodyRef": recipient.CustodyRef, "approvalRef": recipient.ApprovalRef, "approvalSha256": recipient.ApprovalSHA256, "creditedRaw": "1000", "version": currentRecipient.CustodyVersion, "custodySha256": currentRecipient.CustodySHA256}}, "effects": []any{map[string]any{"effectId": p.Reserve.EffectID, "kind": "reserve", "role": "", "outerPlanSha256": planSHA, "receiptSha256": storedSHA}}, "feePostings": []any{}, "outcomes": []any{map[string]any{"outerPlanSha256": planSHA, "outcomeSha256": outSHA}}, "outbox": []any{map[string]any{"outerPlanSha256": planSHA, "eventSha256": d}}}
	if cumulative {
		oldOuter, oldReceipt, oldPost := strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64)
		srcImage["effects"] = append(srcImage["effects"].([]any), map[string]any{"effectId": "exit-before-opening", "kind": "exit-close", "role": "", "outerPlanSha256": oldOuter, "receiptSha256": oldReceipt})
		srcImage["outcomes"] = append(srcImage["outcomes"].([]any), map[string]any{"outerPlanSha256": oldOuter, "outcomeSha256": oldReceipt})
		srcImage["outbox"] = append(srcImage["outbox"].([]any), map[string]any{"outerPlanSha256": oldOuter, "eventSha256": d})
		srcImage["feePostings"] = []any{map[string]any{"effectId": "exit-before-opening", "role": "MAKER", "kind": "TREASURY", "recipientId": currentRecipient.RecipientID, "custodyRef": currentRecipient.CustodyRef, "creditRaw": 1, "versionAfter": currentRecipient.CustodyVersion, "outerPlanSha256": oldOuter, "postingSha256": oldPost}}
	}
	src := v3RecoveryTestJSON(t, srcImage)
	srcSHA := v3RecoveryTestDigest(src)
	heads := []any{map[string]any{"recipient": currentRecipient, "creditedRaw": "1000"}}
	witness := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "outerPlanSha256": planSHA, "outcomeSha256": outSHA, "orderEffects": []any{map[string]any{"originalSha256": storedSHA, "kind": "reserve", "policy": policy, "before": before, "after": after}}, "legs": []any{}, "postings": []any{}, "recipientHeads": heads, "recipientTails": heads, "currentRecipientProofVersion": 1, "currentRecipientProofBytes": base64.StdEncoding.EncodeToString(proofRaw), "currentRecipientProofSha256": v3RecoveryTestDigest(proofRaw), "currentRecipientSignerRef": originalRecipientSigner.Ref, "currentRecipientSignerKeySha256": v3RecoveryTestDigest(originalRecipientSigner.Key), "currentRecipientSignature": base64.StdEncoding.EncodeToString(proofSig)})
	wSHA := v3RecoveryTestDigest(witness)
	currentSourceSeq := int64(2)
	currentSourceSHA := srcSHA
	if stale {
		currentSourceSeq = 3
		currentSourceSHA = strings.Repeat("c", 64)
	}
	readRaw := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch,
		"outerPlanSha256": planSHA, "outcomeSha256": outSHA, "outcomeBytes": base64.StdEncoding.EncodeToString(out),
		"preSourceSequence": 1, "preBookSequence": 1, "preSourceSha256": d, "preBookSha256": d,
		"postSourceSequence": 2, "postBookSequence": 2, "postSourceSha256": srcSHA, "postBookSha256": bSHA,
		"postSourceBytes": base64.StdEncoding.EncodeToString(src), "postBookBytes": base64.StdEncoding.EncodeToString(b),
		"currentSourceSequence": currentSourceSeq, "currentBookSequence": 2, "currentSourceSha256": currentSourceSHA, "currentBookSha256": bSHA, "conservationBytes": base64.StdEncoding.EncodeToString(witness), "conservationSha256": wSHA})
	s.Checkpoint = "fixture-new-post-checkpoint"
	seed := sha256.Sum256([]byte("isolated synthetic engine recovery fixture only"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := wallet.OwnerFeeCurrentRecipientRecoveryPinV5{OriginalRecipientSigner: originalRecipientSigner, OriginalLeaseSHA256: originalLease, OwnerFeeRecoveryPinV5: wallet.OwnerFeeRecoveryPinV5{Lane: wallet.OwnerFeeLaneV1, OwnerModeRecoveryPinV3: wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch,
		CurrentCheckpointRef: s.Checkpoint, CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA,
		LeaseSHA256: v3RecoveryTestDigest([]byte(token)), RecoverySignerRef: "fixture-recovery", CheckpointSignerRef: "fixture-precheck", CheckpointSignerSHA256: d,
		RecoverySigner: key.Public().(ed25519.PublicKey), ExpiresUnix: now + 40}}}
	manifest := v3RecoveryTestJSON(t, wallet.OwnerFeeRecoveryManifestV5{Version: 5, Lane: wallet.OwnerFeeLaneV1, SignerRef: pin.RecoverySignerRef, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol,
		WriterID: s.Writer, WriterGeneration: s.Epoch, CurrentCheckpointRef: s.Checkpoint, OrderID: i.OrderID, OuterPlanSHA256: planSHA, InnerPlanSHA256: innerSHA, ConservationSHA256: wSHA, OutcomeSHA256: outSHA,
		ReaderSHA256: v3RecoveryTestDigest(readRaw), PreSourceSequence: 1, PreBookSequence: 1, PreSourceSHA256: d, PreBookSHA256: d,
		PostSourceSequence: 2, PostBookSequence: 2, PostSourceSHA256: srcSHA, PostBookSHA256: bSHA,
		CurrentSourceSequence: currentSourceSeq, CurrentBookSequence: 2, CurrentSourceSHA256: currentSourceSHA, CurrentBookSHA256: bSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	sig := ed25519.Sign(key, append([]byte(wallet.OwnerFeeRecoveryDomainV5), manifest...))
	reader := &feeRecoveryTestReaderV5{raw: readRaw, scope: s, planDigest: planSHA, changeSecond: changeSecond}
	var a *standardFeeCurrentRecipientRecoveryAttempt
	if cumulative {
		a, e = newStandardFeeCumulativeRecoveryAttempt(standardFeeV5RecoveryBinding{s, 9, lease, reader}, pin, plan, manifest, sig)
	} else {
		a, e = newStandardFeeCurrentRecipientRecoveryAttempt(standardFeeV5RecoveryBinding{s, 9, lease, reader}, pin, plan, manifest, sig)
	}
	if e != nil {
		t.Fatal(e)
	}
	return a, reader, out
}
func TestFeeCurrentRecipientV5RecoveryAdoptsOnlyVerifiedCurrentReadback(t *testing.T) {
	ctx := context.Background()
	a, reader, want := feeCurrentRecipientRecoveryTestAttemptV5(t, false, false)
	got, e := a.restoreCurrent(ctx)
	if e != nil || got == nil {
		t.Fatal("verified current restore", e)
	}
	defer got.Close()
	rows := got.ref.AllOrders()
	if len(rows) != 1 || rows[0].AccountID != "synthetic-owner" || rows[0].Quantity != 100000000 || rows[0].Filled != 0 || reader.calls != 2 || reader.deadline.IsZero() || time.Until(reader.deadline) > 5*time.Second {
		t.Fatal("actual restored Book readback differs")
	}
	orig, ok := got.OriginalOutcome()
	if !ok || !bytes.Equal(orig, want) {
		t.Fatal("original outcome changed")
	}
	got.signed.ExpiresUnix = time.Now().UTC().Unix()
	if _, ok := got.OriginalOutcome(); ok {
		t.Fatal("expired view exposed original as current verified observation")
	}
	for _, mode := range []string{"historical", "second read changed", "wrong lease", "typed nil reader", "canceled second read"} {
		t.Run(mode, func(t *testing.T) {
			x, reader, want := feeCurrentRecipientRecoveryTestAttemptV5(t, mode == "historical", mode == "second read changed")
			if mode == "wrong lease" {
				x.pin.LeaseSHA256 = strings.Repeat("d", 64)
			}
			if mode == "typed nil reader" {
				x.binding.reader = (*feeRecoveryTestReaderV5)(nil)
			}
			recoveryCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if mode == "canceled second read" {
				reader.cancelSecond = cancel
			}
			m, e := x.restoreCurrent(recoveryCtx)
			if m != nil || !errors.Is(e, wallet.ErrUnknown) {
				if m != nil {
					m.Close()
				}
				t.Fatal("unproved or stale image adopted", e)
			}
			if mode == "historical" {
				original, e := x.originalReplay(ctx)
				if e != nil || !bytes.Equal(original, want) {
					t.Fatal("original read-only replay unavailable", e)
				}
			}
		})
	}
}

func TestFeeCumulativeOpeningRecoveryCurrentOnlyV5(t *testing.T) {
	ctx := context.Background()
	a, r, want := feeCurrentRecipientRecoveryTestModeV5(t, false, false, true)
	old := *a
	old.cumulative = false
	if v, e := old.restoreCurrent(ctx); e == nil || v != nil {
		if v != nil {
			v.Close()
		}
		t.Fatal("legacy current-recipient recovery widened")
	}
	r.calls = 0
	v, e := a.restoreCurrent(ctx)
	if e != nil || v == nil || r.calls != 2 {
		t.Fatal("explicit cumulative private readback", e)
	}
	defer v.Close()
	if orig, ok := v.OriginalOutcome(); !ok || !bytes.Equal(orig, want) {
		t.Fatal("original changed")
	}
	for _, stale := range []bool{true, false} {
		b, _, want := feeCurrentRecipientRecoveryTestModeV5(t, stale, !stale, true)
		if v, e := b.restoreCurrent(ctx); e == nil || v != nil {
			if v != nil {
				v.Close()
			}
			t.Fatal("stale or changed second read adopted")
		}
		if stale {
			got, e := b.originalReplay(ctx)
			if e != nil || !bytes.Equal(got, want) {
				t.Fatal("original historical evidence", e)
			}
		}
	}
}
