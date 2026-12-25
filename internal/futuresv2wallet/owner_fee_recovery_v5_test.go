package futuresv2wallet

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func feeRecoveryTestRawV5(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func feeRecoveryTestStateV5(s OwnerFeeLegStateV1) map[string]any {
	return map[string]any{"orderVersion": s.OrderVersion, "custodyVersion": s.CustodyVersion, "custodySha256": s.CustodySHA256, "totalRaw": s.TotalRaw, "heldRaw": s.HeldRaw, "remainingRaw": s.RemainingRaw, "riskRaw": s.RiskRaw, "positionFeeRaw": s.PositionFeeRaw, "openingRaw": s.OpeningRaw}
}
func feeRecoveryTestPolicyV5(p OwnerFeeLegPolicyV1) map[string]any {
	return map[string]any{"orderId": p.OrderID, "ownerId": p.OwnerID, "custodyRef": p.CustodyRef, "side": p.Side, "policyRef": p.PolicyRef, "policySha256": p.PolicySHA256, "termsSha256": p.TermsSHA256, "limitPriceRaw": p.LimitPriceRaw, "ceilingRaw": p.CeilingRaw, "leverage": p.Leverage, "positionReserveRateRaw8": p.PositionReserveRateRaw8}
}
func feeRecoveryTestOrderV5(t *testing.T, outer, id, kind string, q, p int64, pol OwnerFeeLegPolicyV1, b, a OwnerFeeLegStateV1) (OwnerFeeOriginalV1, map[string]any) {
	t.Helper()
	raw := feeRecoveryTestRawV5(t, map[string]any{"version": 1, "lane": OwnerFeeLaneV1, "outerPlanSha256": outer, "effectId": id, "kind": kind, "termsSha256": pol.TermsSHA256, "orderId": pol.OrderID, "ownerId": pol.OwnerID, "custodyRef": pol.CustodyRef, "qtyRaw": q, "priceRaw": p, "orderVersionBefore": b.OrderVersion, "orderVersionAfter": a.OrderVersion, "custodyVersionBefore": b.CustodyVersion, "custodyVersionAfter": a.CustodyVersion, "custodySha256Before": b.CustodySHA256, "custodySha256After": a.CustodySHA256, "totalBeforeRaw": b.TotalRaw, "totalAfterRaw": a.TotalRaw, "heldBeforeRaw": b.HeldRaw, "heldAfterRaw": a.HeldRaw, "remainingBeforeRaw": b.RemainingRaw, "remainingAfterRaw": a.RemainingRaw, "ceilingRaw": pol.CeilingRaw, "leverage": pol.Leverage, "positionReserveRateRaw8": pol.PositionReserveRateRaw8, "riskBeforeRaw": b.RiskRaw, "riskAfterRaw": a.RiskRaw, "positionFeeBeforeRaw": b.PositionFeeRaw, "positionFeeAfterRaw": a.PositionFeeRaw, "openingBeforeRaw": b.OpeningRaw, "openingAfterRaw": a.OpeningRaw, "feeRaw": 0, "referralRaw": 0, "treasuryRaw": 0})
	h := ownerModeDigestV3(raw)
	return OwnerFeeOriginalV1{raw, h}, map[string]any{"originalSha256": h, "kind": kind, "policy": feeRecoveryTestPolicyV5(pol), "before": feeRecoveryTestStateV5(b), "after": feeRecoveryTestStateV5(a)}
}

// Synthetic exact reserve, paired fill, four fee postings and terminal
// remainder; independently constructed same-XID-style facts and source image.
func TestFeeRecoveryExactV5(t *testing.T) {
	f := feeMakeConservationFixtureV1(t)
	i := f.inner
	outer := ownerModeDigestV3(f.rawPlan)
	m, taker := f.proofs[0], f.proofs[1]
	before := OwnerFeeLegStateV1{0, i.Intent.CustodyVersion, i.Intent.CustodySHA256, "100000000", "0", 0, 0, 0, 0}
	reserve, resFact := feeRecoveryTestOrderV5(t, outer, i.Reserve.EffectID, "reserve", i.Intent.QtyRaw, i.Intent.MaxPriceRaw, taker.Policy, before, taker.Before)
	terminal := OwnerFeeLegStateV1{3, taker.After.CustodyVersion + 1, feeReceiptFixtureDigestV1("taker-final"), "99955000", "12000000", 0, 0, 0, 0}
	cancel, canFact := feeRecoveryTestOrderV5(t, outer, i.Remainder.EffectID, "cancel", 200000000, 0, taker.Policy, taker.After, terminal)
	posting := []OwnerFeeOriginalV1{}
	postFacts := []map[string]any{}
	srcPost := []ownerFeeImagePostingV5{}
	for k, b := range f.postings {
		h := f.postingPins[k]
		posting = append(posting, OwnerFeeOriginalV1{b, h})
		postFacts = append(postFacts, map[string]any{"originalSha256": h})
		var p OwnerFeeRecipientPostingV1
		if json.Unmarshal(b, &p) != nil {
			t.Fatal("posting fixture")
		}
		srcPost = append(srcPost, ownerFeeImagePostingV5{EffectID: p.EffectID, Role: p.Role, Kind: p.Kind, RecipientID: p.RecipientID, CustodyRef: p.CustodyRef, CreditRaw: p.CreditRaw, VersionAfter: p.CustodyVersionAfter, OuterPlanSHA256: outer, PostingSHA256: h})
	}
	effect := OwnerFeeEffectReceiptV1{1, OwnerFeeLaneV1, outer, i.Fills[0].Effect.EffectID, i.Fills[0].Effect.CommandSHA256, OwnerFeeOriginalV1{f.legs[0], m.OriginalSHA256}, OwnerFeeOriginalV1{f.legs[1], taker.OriginalSHA256}, posting}
	effectRaw := feeRecoveryTestRawV5(t, effect)
	outcome := OwnerFeeOutcomeV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: outer, InnerPlanSHA256: f.plan.InnerPlanSHA256, Outcome: "COMMITTED", DecisionUnix: 110, WriterGeneration: i.WriterGeneration, FilledRaw: 100000000, CanceledRaw: 200000000, Reserve: &reserve, Fills: []OwnerFeeOriginalV1{{effectRaw, ownerModeDigestV3(effectRaw)}}, Remainder: &cancel, AtomicCommitRef: "fee-atomic-" + outer, DecisionEvidenceSHA256: feeReceiptFixtureDigestV1("decision")}
	outRaw := feeRecoveryTestRawV5(t, outcome)
	if _, e := DecodeOwnerFeeOutcomeV1(outRaw, f.rawPlan); e != nil {
		t.Fatal("original outcome fixture", e)
	}
	legs := []map[string]any{}
	lots := []map[string]any{}
	for _, p := range f.proofs {
		legs = append(legs, map[string]any{"originalSha256": p.OriginalSHA256, "policy": feeRecoveryTestPolicyV5(p.Policy), "before": feeRecoveryTestStateV5(p.Before), "after": feeRecoveryTestStateV5(p.After), "lotId": p.LotID, "lotVersionAfter": p.LotVersionAfter, "lotEntryNotionalRaw": p.LotEntryNotionalRaw, "lotRiskRaw": p.LotRiskRaw, "lotFeeRaw": p.LotFeeRaw})
		lots = append(lots, map[string]any{"id": p.LotID, "account": p.Policy.OwnerID, "side": p.Policy.Side, "qtyRaw": i.Fills[0].QtyRaw, "entryPriceRaw": i.Fills[0].PriceRaw, "entryNotionalRaw": p.LotEntryNotionalRaw, "riskRaw": p.LotRiskRaw, "feeRaw": p.LotFeeRaw, "version": p.LotVersionAfter, "originOrderId": p.Policy.OrderID})
	}
	heads, tails := []map[string]any{}, []map[string]any{}
	recipients := []ownerFeeImageRecipientV5{}
	for _, v := range f.heads {
		heads = append(heads, map[string]any{"recipient": v.Recipient, "creditedRaw": v.CreditedRaw})
	}
	for _, v := range f.tails {
		tails = append(tails, map[string]any{"recipient": v.Recipient, "creditedRaw": v.CreditedRaw})
		r := v.Recipient
		recipients = append(recipients, ownerFeeImageRecipientV5{Symbol: i.Intent.Symbol, RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CreditedRaw: v.CreditedRaw, Version: r.CustodyVersion, CustodySHA256: r.CustodySHA256})
	}
	witness := map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "outerPlanSha256": outer, "outcomeSha256": ownerModeDigestV3(outRaw), "orderEffects": []map[string]any{resFact, canFact}, "legs": legs, "postings": postFacts, "recipientHeads": heads, "recipientTails": tails}
	bRaw := feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.Intent.ReleaseRef, "releaseEpoch": i.Intent.ReleaseEpoch, "symbol": i.Intent.Symbol, "bookSequence": i.BookSequence + 1, "orders": []any{}})
	src := map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.Intent.ReleaseRef, "releaseEpoch": i.Intent.ReleaseEpoch, "symbol": i.Intent.Symbol, "writerId": i.WriterID, "writerGeneration": i.WriterGeneration, "sourceSequence": i.CheckpointSequence + 1, "bookSequence": i.BookSequence + 1, "bookSha256": ownerModeDigestV3(bRaw),
		"custody": []ownerModeRecoveryCustodyV3{{m.Policy.OwnerID, m.Policy.CustodyRef, m.After.CustodyVersion, m.After.CustodySHA256}, {taker.Policy.OwnerID, taker.Policy.CustodyRef, terminal.CustodyVersion, terminal.CustodySHA256}}, "positions": lots, "feeRecipients": recipients,
		"effects": []ownerFeeImageEffectV5{{EffectID: i.Reserve.EffectID, Kind: "reserve", OuterPlanSHA256: outer, ReceiptSHA256: reserve.OriginalSHA256}, {EffectID: effect.EffectID, Kind: "execute", Role: "MAKER", OuterPlanSHA256: outer, ReceiptSHA256: m.OriginalSHA256}, {EffectID: effect.EffectID, Kind: "execute", Role: "TAKER", OuterPlanSHA256: outer, ReceiptSHA256: taker.OriginalSHA256}, {EffectID: i.Remainder.EffectID, Kind: "cancel", OuterPlanSHA256: outer, ReceiptSHA256: cancel.OriginalSHA256}}, "feePostings": srcPost,
		"outcomes": []ownerFeeImageOutcomeV5{{outer, ownerModeDigestV3(outRaw)}}, "outbox": []ownerFeeImageEventV5{{outer, feeReceiptFixtureDigestV1("event")}}}
	pub, signer, _ := ed25519.GenerateKey(nil)
	build := func(historical bool) (OwnerFeeRecoveryPinV5, []byte, []byte, []byte) {
		w, s := feeRecoveryTestRawV5(t, witness), feeRecoveryTestRawV5(t, src)
		r := ownerFeeRecoveryReadV5{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, OuterPlanSHA256: outer, OutcomeSHA256: ownerModeDigestV3(outRaw), OutcomeBytes: base64.StdEncoding.EncodeToString(outRaw), PreSourceSequence: i.CheckpointSequence, PreBookSequence: i.BookSequence, PreSourceSHA256: i.SourceHeadSHA256, PreBookSHA256: i.BookHeadSHA256, PostSourceSequence: i.CheckpointSequence + 1, PostBookSequence: i.BookSequence + 1, PostSourceSHA256: ownerModeDigestV3(s), PostBookSHA256: ownerModeDigestV3(bRaw), PostSourceBytes: base64.StdEncoding.EncodeToString(s), PostBookBytes: base64.StdEncoding.EncodeToString(bRaw), ConservationBytes: base64.StdEncoding.EncodeToString(w), ConservationSHA256: ownerModeDigestV3(w)}
		r.CurrentSourceSequence, r.CurrentBookSequence, r.CurrentSourceSHA256, r.CurrentBookSHA256 = r.PostSourceSequence, r.PostBookSequence, r.PostSourceSHA256, r.PostBookSHA256
		if historical {
			r.CurrentSourceSequence++
			r.CurrentSourceSHA256 = feeReceiptFixtureDigestV1("later")
		}
		rr := feeRecoveryTestRawV5(t, r)
		pin := OwnerFeeRecoveryPinV5{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, Symbol: r.Symbol, WriterID: r.WriterID, ReleaseEpoch: r.ReleaseEpoch, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: "current-checkpoint", CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, LeaseSHA256: feeReceiptFixtureDigestV1("lease"), RecoverySignerRef: "recovery", CheckpointSignerRef: "checkpoint", CheckpointSignerSHA256: feeReceiptFixtureDigestV1("checkpoint"), RecoverySigner: pub, ExpiresUnix: 140}, Lane: OwnerFeeLaneV1}
		manifest := OwnerFeeRecoveryManifestV5{Version: 5, Lane: r.Lane, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, OrderID: i.Intent.OrderID, OuterPlanSHA256: outer, InnerPlanSHA256: f.plan.InnerPlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ConservationSHA256: r.ConservationSHA256, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: 119, ExpiresUnix: 135}
		raw := feeRecoveryTestRawV5(t, manifest)
		return pin, rr, raw, ed25519.Sign(signer, append([]byte(OwnerFeeRecoveryDomainV5), raw...))
	}
	verify := func(historical bool, want bool) {
		t.Helper()
		p, r, s, sig := build(historical)
		v, e := VerifyOwnerFeeRecoveryV5(p, f.rawPlan, r, s, sig, 120)
		if (e == nil) != want {
			t.Fatalf("receipt verification historical=%v expected=%v err=%v", historical, want, e)
		}
		if want {
			_, rows, current := v.CurrentBook()
			if current == historical || len(rows) != 0 {
				t.Fatal("historical/current distinction")
			}
			got, ok := v.OriginalOutcome()
			if !ok || ownerModeDigestV3(got) != ownerModeDigestV3(outRaw) {
				t.Fatal("original receipt")
			}
		}
	}
	verify(false, true)
	verify(true, true)
	// Even a synthetically valid observation signature cannot authorize altered
	// native source/witness facts that contradict the exact original receipts.
	witness["recipientTails"] = heads
	verify(false, false)
	witness["recipientTails"] = tails
	legs[0]["lotRiskRaw"] = m.LotRiskRaw + 1
	verify(false, false)
	legs[0]["lotRiskRaw"] = m.LotRiskRaw
	src["lane"] = "STOCK"
	verify(false, false)
	src["lane"] = OwnerFeeLaneV1
	src["feePostings"] = srcPost[:3]
	verify(false, false)
	src["feePostings"] = srcPost
	p, r, s, sig := build(false)
	if _, e := VerifyOwnerFeeRecoveryV5(p, f.rawPlan, r, s, sig, 135); e == nil {
		t.Fatal("expiry accepted")
	}
	sig[0] ^= 1
	if _, e := VerifyOwnerFeeRecoveryV5(p, f.rawPlan, r, s, sig, 120); e == nil {
		t.Fatal("wrong signature accepted")
	}
}
