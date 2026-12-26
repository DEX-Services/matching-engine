package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type stockV5PriorFixtureD1 struct {
	Source, Book, PriorPlan, PriorOutcome, PriorEvent []byte
	Effect                                            ownerFeeImageEffectV5
	Outcome                                           ownerFeeImageOutcomeV5
	Event                                             ownerFeeImageEventV5
}

// Actual-shaped synthetic prestate and native old OWNER reserve. No network,
// database, role, physical commit or production authorization is asserted.
func stockV5BeforeD1(t *testing.T, f *feeConservationFixtureV1, makerClient string) stockV5PriorFixtureD1 {
	t.Helper()
	p := f.inner
	m := f.proofs[0]
	taker := f.proofs[1]
	rec := []ownerFeeImageRecipientV5{}
	for _, h := range f.heads {
		z := h.Recipient
		rec = append(rec, ownerFeeImageRecipientV5{Symbol: p.Intent.Symbol, RecipientID: z.RecipientID, CustodyRef: z.CustodyRef, ApprovalRef: z.ApprovalRef, ApprovalSHA256: z.ApprovalSHA256, CreditedRaw: h.CreditedRaw, Version: z.CustodyVersion, CustodySHA256: z.CustodySHA256})
	}
	mkBeforeHash := feeReceiptFixtureDigestV1("prior-maker-custody-before-reserve")
	prior := p
	prior.PlanRef = "synthetic-prior-maker-plan"
	prior.ApprovalRef = "synthetic-prior-maker-approval"
	prior.Intent.OwnerID = m.Policy.OwnerID
	prior.Intent.ClientID = makerClient
	prior.Intent.OrderID = m.Policy.OrderID
	prior.Intent.IntentRef = "synthetic-prior-maker-intent"
	prior.Intent.PolicyRef = m.Policy.PolicyRef
	prior.Intent.PolicySHA256 = m.Policy.PolicySHA256
	prior.Intent.CustodyRef = m.Policy.CustodyRef
	prior.Intent.CustodyVersion = m.Before.CustodyVersion - 1
	prior.Intent.CustodySHA256 = mkBeforeHash
	prior.Intent.QtyRaw = m.Before.RemainingRaw
	prior.Intent.OrderType = "LIMIT"
	prior.Intent.TimeInForce = "GTC"
	prior.Intent.Side = m.Policy.Side
	prior.Intent.PostOnly = true
	prior.Intent.ReduceOnly = false
	prior.Intent.LimitPriceRaw = m.Policy.LimitPriceRaw
	prior.Intent.MaxPriceRaw = m.Policy.CeilingRaw
	prior.Intent.MarketWorstPriceRaw = 0
	prior.MatchableQtyRaw = 0
	prior.BestOpposingPriceRaw = 0
	prior.RefusalReason = ""
	prior.Fills = []OwnerModeFillV3{}
	prior.Reserve = &OwnerModeEffectV3{EffectID: "synthetic-prior-maker-reserve", CommandSHA256: feeReceiptFixtureDigestV1("prior-maker-reserve-command")}
	prior.Remainder = nil
	prior.CheckpointRef = "synthetic-prior-checkpoint"
	prior.CheckpointSequence = p.CheckpointSequence - 1
	prior.BookSequence = p.BookSequence - 1
	priorBook := feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.Intent.ReleaseRef, "releaseEpoch": p.Intent.ReleaseEpoch, "symbol": p.Intent.Symbol, "bookSequence": prior.BookSequence, "orders": []any{}})
	priorSource := feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.Intent.ReleaseRef, "releaseEpoch": p.Intent.ReleaseEpoch, "symbol": p.Intent.Symbol, "writerId": p.WriterID, "writerGeneration": p.WriterGeneration, "sourceSequence": prior.CheckpointSequence, "bookSequence": prior.BookSequence, "bookSha256": ownerModeDigestV3(priorBook), "custody": []ownerModeRecoveryCustodyV3{{m.Policy.OwnerID, m.Policy.CustodyRef, prior.Intent.CustodyVersion, mkBeforeHash}, {p.Intent.OwnerID, taker.Policy.CustodyRef, p.Intent.CustodyVersion, p.Intent.CustodySHA256}}, "positions": []any{}, "feeRecipients": rec, "effects": []any{}, "feePostings": []any{}, "outcomes": []any{}, "outbox": []any{}})
	prior.SourceHeadSHA256, prior.BookHeadSHA256 = ownerModeDigestV3(priorSource), ownerModeDigestV3(priorBook)
	modeFixtureBindIntentV3(t, &prior)
	inner, err := EncodeOwnerModePlanV3(prior)
	if err != nil {
		t.Fatal("prior maker plan", err)
	}
	terms := f.plan.Fills[0].MakerTerms
	priorOuter := OwnerFeePlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: terms, TakerTermsSHA256: ownerModeDigestV3(terms), OpeningFeeReserveRaw: m.Before.OpeningRaw, Fills: []OwnerFeeFillV1{}}
	priorRaw, err := EncodeOwnerFeePlanV1(priorOuter)
	if err != nil {
		t.Fatal("prior maker full fee plan", err)
	}
	priorSHA := ownerModeDigestV3(priorRaw)
	b := OwnerFeeLegStateV1{0, prior.Intent.CustodyVersion, mkBeforeHash, m.Before.TotalRaw, "0", 0, 0, 0, 0}
	receipt, _ := feeRecoveryTestOrderV5(t, priorSHA, prior.Reserve.EffectID, "reserve", prior.Intent.QtyRaw, prior.Intent.MaxPriceRaw, m.Policy, b, m.Before)
	if !CheckOwnerFeeOrderOnlyV1("reserve", prior.Intent.QtyRaw, f.maker, m.Policy, b, m.Before, 0, 0, 0) {
		t.Fatal("actual prior reserve economics")
	}
	out := OwnerFeeOutcomeV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: priorSHA, InnerPlanSHA256: priorOuter.InnerPlanSHA256, Outcome: "COMMITTED", DecisionUnix: prior.ObservedUnix, WriterGeneration: prior.WriterGeneration, RestingRaw: prior.Intent.QtyRaw, Reserve: &receipt, Fills: []OwnerFeeOriginalV1{}, AtomicCommitRef: "fee-atomic-" + priorSHA, DecisionEvidenceSHA256: feeReceiptFixtureDigestV1("prior-maker-decision")}
	outRaw := feeRecoveryTestRawV5(t, out)
	if _, err := DecodeOwnerFeeOutcomeV1(outRaw, priorRaw); err != nil {
		t.Fatal("prior OWNER outcome", err)
	}
	ev := feeFixtureJSONBLikeV1(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "kind": "owner-fee-mode-outcome", "releaseRef": p.Intent.ReleaseRef, "releaseEpoch": p.Intent.ReleaseEpoch, "symbol": p.Intent.Symbol, "destination": "synthetic-v5-topic", "outerPlanSha256": priorSHA, "outcomeSha256": ownerModeDigestV3(outRaw), "writerId": p.WriterID, "writerGeneration": p.WriterGeneration})
	old := stockV5PriorFixtureD1{PriorPlan: priorRaw, PriorOutcome: outRaw, PriorEvent: ev, Effect: ownerFeeImageEffectV5{EffectID: prior.Reserve.EffectID, Kind: "reserve", OuterPlanSHA256: priorSHA, ReceiptSHA256: receipt.OriginalSHA256}, Outcome: ownerFeeImageOutcomeV5{priorSHA, ownerModeDigestV3(outRaw)}, Event: ownerFeeImageEventV5{priorSHA, ownerModeDigestV3(ev)}}
	makerRow := OwnerFeeRecoveryBookRowV5{OwnerModeRecoveryBookRowV3: OwnerModeRecoveryBookRowV3{ID: m.Policy.OrderID, Account: m.Policy.OwnerID, ClientID: makerClient, Side: m.Policy.Side, PriceRaw: m.Policy.LimitPriceRaw, MaxPriceRaw: m.Policy.CeilingRaw, QtyRaw: m.Before.RemainingRaw, RemainingRaw: m.Before.RemainingRaw, Leverage: m.Policy.Leverage, HeldRaw: json.Number(m.Before.HeldRaw), HeldRiskRaw: m.Before.RiskRaw, HeldFeeRaw: m.Before.PositionFeeRaw, CreatedNS: 1, Version: m.Before.OrderVersion, PolicyRef: m.Policy.PolicyRef, PolicySHA256: m.Policy.PolicySHA256, CustodyRef: m.Policy.CustodyRef, CustodyVersion: m.Before.CustodyVersion, CustodySHA256: m.Before.CustodySHA256}, HeldOpeningFeeRaw: m.Before.OpeningRaw, OpeningFeeTermsSHA256: m.Policy.TermsSHA256}
	old.Book = feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.Intent.ReleaseRef, "releaseEpoch": p.Intent.ReleaseEpoch, "symbol": p.Intent.Symbol, "bookSequence": p.BookSequence, "orders": []OwnerFeeRecoveryBookRowV5{makerRow}})
	old.Source = feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": p.Intent.ReleaseRef, "releaseEpoch": p.Intent.ReleaseEpoch, "symbol": p.Intent.Symbol, "writerId": p.WriterID, "writerGeneration": p.WriterGeneration, "sourceSequence": p.CheckpointSequence, "bookSequence": p.BookSequence, "bookSha256": ownerModeDigestV3(old.Book), "custody": []ownerModeRecoveryCustodyV3{{m.Policy.OwnerID, m.Policy.CustodyRef, m.Before.CustodyVersion, m.Before.CustodySHA256}, {p.Intent.OwnerID, taker.Policy.CustodyRef, p.Intent.CustodyVersion, p.Intent.CustodySHA256}}, "positions": []any{}, "feeRecipients": rec, "effects": []ownerFeeImageEffectV5{old.Effect}, "feePostings": []any{}, "outcomes": []ownerFeeImageOutcomeV5{old.Outcome}, "outbox": []ownerFeeImageEventV5{old.Event}})
	return old
}

func TestStockFeeBotPositiveTerminalEconomicFixtureD1(t *testing.T) {
	current := true
	f := feeMakeConservationFixtureV1(t)
	const makerClient = "synthetic-v5-prior-maker"
	f.inner.Intent.OrderType = "MARKET"
	f.inner.Intent.MarketWorstPriceRaw = f.inner.Intent.MaxPriceRaw
	f.inner.Intent.LimitPriceRaw = 0
	f.inner.Intent.ClientID = feeReceiptFixtureDigestV1("v5-bot-child-client")
	f.inner.Intent.OrderID = OwnerModeOrderIDV3(f.inner.Intent.Symbol, f.inner.Intent.ReleaseRef, f.inner.Intent.OwnerID, f.inner.Intent.ClientID)
	f.inner.Fills[0].MakerOrderID = OwnerModeOrderIDV3(f.inner.Intent.Symbol, f.inner.Intent.ReleaseRef, f.inner.Fills[0].MakerOwnerID, makerClient)
	f.inner.Fills[0].MakerOrderVersion = 1
	f.proofs[0].Policy.OrderID = f.inner.Fills[0].MakerOrderID
	f.proofs[0].Before.OrderVersion = 1
	f.proofs[0].After.OrderVersion = 2
	f.proofs[1].Policy.OrderID = f.inner.Intent.OrderID
	f.proofs[1].Policy.LimitPriceRaw = 0
	modeFixtureBindIntentV3(t, &f.inner)
	var prior stockV5PriorFixtureD1
	var recipientRaw, recipientSig []byte
	key := func(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)) }
	policyKey, ownerKey, makerKey, cpKey, grantKey, bindingKey, recoveryKey := key(1), key(2), key(3), key(4), key(6), key(7), key(11)
	pin := func(ref string, k ed25519.PrivateKey) OwnerFeeSignerPinV1 {
		return OwnerFeeSignerPinV1{Ref: ref, Key: k.Public().(ed25519.PublicKey)}
	}
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	var currentSigner OwnerFeeSignerPinV1
	var currentKey ed25519.PrivateKey
	originalLease := ownerModeDigestV3([]byte(strings.Repeat("z", 40)))
	if current {
		// Separate actual later posting preheads, independently witnessed.
		// Existing immutable maker terms may retain an older different revision.
		for j := range f.heads {
			f.heads[j].Recipient.CustodyVersion += 5
			f.heads[j].Recipient.CustodySHA256 = feeReceiptFixtureDigestV1("later actual recipient " + f.heads[j].Recipient.RecipientID)
			f.heads[j].CreditedRaw = "10000"
		}
		feeRepeatedMakerSealV1(t, &f)
		f.maker.Treasury.CustodyVersion += 1
		f.maker.Treasury.CustodySHA256 = feeReceiptFixtureDigestV1("different original maker head")
		mr, e := EncodeOwnerFeeTermsV1(f.maker)
		if e != nil {
			t.Fatal(e)
		}
		f.plan.Fills[0].MakerTerms = mr
		f.plan.Fills[0].MakerTermsSHA256 = ownerModeDigestV3(mr)
		f.proofs[0].Policy.TermsSHA256 = f.plan.Fills[0].MakerTermsSHA256
		prior = stockV5BeforeD1(t, &f, makerClient)
		f.inner.SourceHeadSHA256, f.inner.BookHeadSHA256 = ownerModeDigestV3(prior.Source), ownerModeDigestV3(prior.Book)
		modifiedInner, er := EncodeOwnerModePlanV3(f.inner)
		if er != nil {
			t.Fatal("coherent V5 market plan", er)
		}
		f.plan.InnerPlan, f.plan.InnerPlanSHA256 = modifiedInner, ownerModeDigestV3(modifiedInner)
		f.rawPlan, e = EncodeOwnerFeeCurrentRecipientPlanProposalV1(f.plan)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = DecodeOwnerFeePlanV1(f.rawPlan); e == nil {
			t.Fatal("legacy plan accepted original head drift")
		}
		f.proofs[0].Policy.TermsSHA256 = f.plan.Fills[0].MakerTermsSHA256
		outer := ownerModeDigestV3(f.rawPlan)
		for k, role := range []string{"MAKER", "TAKER"} {
			alloc := f.plan.Fills[0].MakerAllocation
			if k == 1 {
				alloc = f.plan.Fills[0].TakerAllocation
			}
			raw := feeFixtureJSONBLikeV1(t, feeTestLegReceiptV1(outer, role, f.inner.Fills[0], alloc, f.proofs[k]))
			f.legs[k] = raw
			f.proofs[k].OriginalSHA256 = ownerModeDigestV3(raw)
		}
		for k, b := range f.postings {
			var post OwnerFeeRecipientPostingV1
			if json.Unmarshal(b, &post) != nil {
				t.Fatal("post fixture")
			}
			post.OuterPlanSHA256 = outer
			raw := feeFixtureJSONBLikeV1(t, post)
			f.postings[k] = raw
			f.postingPins[k] = ownerModeDigestV3(raw)
		}
		currentKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, 32))
		currentSigner = OwnerFeeSignerPinV1{Ref: "original-current-recipient", Key: currentKey.Public().(ed25519.PublicKey)}
	}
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
	if _, e := decodeOwnerFeeOutcomeRecipientModeV1(outRaw, f.rawPlan, current); e != nil {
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
	if current {
		roster, ok := feeOriginalRecipientRosterForPlanV1(f.plan)
		if !ok {
			t.Fatal("original terms roster")
		}
		proof := OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: OwnerFeeLaneV1, SignerRef: currentSigner.Ref, OuterPlanSHA256: outer, InnerPlanSHA256: f.plan.InnerPlanSHA256, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, LeaseSHA256: originalLease, CheckpointRef: i.CheckpointRef, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: i.ObservedUnix, ExpiresUnix: i.ExpiresUnix}
		for _, h := range f.heads {
			r := h.Recipient
			entry := OwnerFeeCurrentRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, CreditedRaw: h.CreditedRaw}
			for d := range roster[r.RecipientID].terms {
				entry.TermsSHA256s = append(entry.TermsSHA256s, d)
			}
			sort.Strings(entry.TermsSHA256s)
			proof.Recipients = append(proof.Recipients, entry)
		}
		sort.Slice(proof.Recipients, func(a, b int) bool { return proof.Recipients[a].RecipientID < proof.Recipients[b].RecipientID })
		pb, e := EncodeOwnerFeeCurrentRecipientProofV1(proof)
		if e != nil {
			t.Fatal(e)
		}
		sig := ed25519.Sign(currentKey, append([]byte(OwnerFeeCurrentRecipientDomainV1), pb...))
		recipientRaw, recipientSig = pb, sig
		witness["currentRecipientProofVersion"] = 1
		witness["currentRecipientProofBytes"] = base64.StdEncoding.EncodeToString(pb)
		witness["currentRecipientProofSha256"] = ownerModeDigestV3(pb)
		witness["currentRecipientSignerRef"] = currentSigner.Ref
		witness["currentRecipientSignerKeySha256"] = ownerModeDigestV3(currentSigner.Key)
		witness["currentRecipientSignature"] = base64.StdEncoding.EncodeToString(sig)
	}
	// Actual signed native plan, current recipient and CP: root/child registry
	// values are explicitly prospective synthetic independent scope fixture,
	// not durable V5 BOT enrollment or native actor admission.
	cp := OwnerFeeCheckpointManifestV5{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: i.CheckpointRef, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: i.ObservedUnix, ExpiresUnix: i.ExpiresUnix}
	cpRaw := feeRecoveryTestRawV5(t, cp)
	cpSig := sign(cpKey, OwnerFeeCheckpointDomainV5, cpRaw)
	preReader := nativePlanPrestateReadV1{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, SourceBytes: base64.StdEncoding.EncodeToString(prior.Source), BookBytes: base64.StdEncoding.EncodeToString(prior.Book)}
	preReaderRaw := feeRecoveryTestRawV5(t, preReader)
	prePin := NativePlanPrestatePinV1{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, CheckpointRef: i.CheckpointRef, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, LeaseSHA256: originalLease, CheckpointSignerRef: "checkpoint", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: i.ExpiresUnix}
	if _, err := VerifyNativeFeeCumulativePrestateV1(prePin, preReaderRaw, cpRaw, cpSig, 110); err != nil {
		t.Fatal("actual signed native pre-state", err)
	}
	req := AtomicFeeV5CurrentOpenRequest{Symbol: i.Intent.Symbol, Plan: f.rawPlan, InnerOwnerSignature: sign(ownerKey, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", f.plan.InnerPlan), InnerPolicySignature: sign(policyKey, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", f.plan.InnerPlan), CheckpointManifest: cpRaw, CheckpointSignature: cpSig, InnerMakers: []AtomicV3MakerSignature{}, OuterOwnerSignature: sign(ownerKey, OwnerFeeOwnerDomainV1, f.rawPlan), OuterPolicySignature: sign(policyKey, OwnerFeePlanDomainV1, f.rawPlan), TakerTermsSignature: sign(policyKey, OwnerFeeTermsDomainV1, f.plan.TakerTerms), FeeMakers: []OwnerFeeMakerProofV1{}, CurrentRecipientProof: recipientRaw, CurrentRecipientSignature: recipientSig}
	for n, fill := range i.Fills {
		req.InnerMakers = append(req.InnerMakers, AtomicV3MakerSignature{EffectID: fill.Effect.EffectID, Signature: sign(makerKey, "BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+fill.Effect.EffectID+"\n"+fill.MakerOwnerID+"\n", f.plan.InnerPlan)})
		req.FeeMakers = append(req.FeeMakers, OwnerFeeMakerProofV1{EffectID: fill.Effect.EffectID, TermsSignature: sign(policyKey, OwnerFeeTermsDomainV1, f.plan.Fills[n].MakerTerms), ConsentSignature: sign(makerKey, OwnerFeeMakerDomainV1+fill.Effect.EffectID+"\n", f.rawPlan)})
	}
	reqRaw := feeRecoveryTestRawV5(t, req)
	root := BotNativePriorRootIdentityV1{BotID: "synthetic-v5-bot", OwnerID: i.Intent.OwnerID, Symbol: i.Intent.Symbol, SpecSHA256: feeReceiptFixtureDigestV1("v5-bot-spec"), ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch}
	root.RootSHA256 = ownerModeDigestV3(feeRecoveryTestRawV5(t, []any{"bitdx-futures-bot-dynamic-root-v1", root.BotID, root.OwnerID, root.Symbol, root.SpecSHA256, root.ReleaseRef, root.ReleaseEpoch}))
	scope := StockFeeBotOpenScopeV5{Root: root, Strategy: "futures_dca", Head: ConditionalProtectionHeadV1{ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, LeaseSHA256: originalLease, CheckpointRef: i.CheckpointRef, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256}, LaneEnrollmentSHA256: feeReceiptFixtureDigestV1("synthetic-V5-independent-enrollment-fixture"), InceptionEvidenceSHA256: feeReceiptFixtureDigestV1("synthetic-inception-scope"), ChildPlanSHA256: ownerModeDigestV3(f.plan.InnerPlan), CycleBindingSHA256: feeReceiptFixtureDigestV1("synthetic-cycle-binding"), ChildEvidenceSHA256: feeReceiptFixtureDigestV1("synthetic-child-evidence"), ChildRegisteredUnix: 99, WorkerID: "synthetic-worker", WorkerGeneration: 1, WorkerLeaseSHA256: feeReceiptFixtureDigestV1("synthetic-worker-lease"), WorkerEvidenceSHA256: feeReceiptFixtureDigestV1("synthetic-worker-evidence"), WorkerRegisteredUnix: 98, RegistryWindowRef: "synthetic-window", RegistryReaderApprovalRef: "synthetic-reader-approval", RegistrySnapshotSHA256: feeReceiptFixtureDigestV1("synthetic-registry-snapshot"), RegistryReadProofSHA256: feeReceiptFixtureDigestV1("synthetic-registry-read-proof"), RegistryReadExpiresUnix: 120, ClientID: i.Intent.ClientID, OrderID: i.Intent.OrderID}
	grantPin, bindingPin := pin("grant", grantKey), pin("binding", bindingKey)
	grant := StockFeeBotOpenGrantV5{Version: 5, Lane: OwnerFeeLaneV1, Role: StockFeeBotGrantRoleV5, SignerRef: grantPin.Ref, SignerKeySHA256: ownerModeDigestV3(grantPin.Key), ApprovalRef: "synthetic-grant-approval", GrantRef: "synthetic-grant", Nonce: "synthetic-grant-nonce", Scope: scope, Bytes: StockFeeBotOpeningBytesV5(reqRaw, req, f.plan), IssuedUnix: 101, ExpiresUnix: 115}
	grantRaw := feeRecoveryTestRawV5(t, grant)
	grantSig := sign(grantKey, StockFeeBotGrantDomainV5, grantRaw)
	grantSHA := StockFeeBotSignedEvidenceV5(StockFeeBotGrantDomainV5, grantRaw, grantSig)
	binding := StockFeeBotOpenBindingV5{Version: 5, Lane: OwnerFeeLaneV1, Role: StockFeeBotBindingRoleV5, SignerRef: bindingPin.Ref, SignerKeySHA256: ownerModeDigestV3(bindingPin.Key), ApprovalRef: "synthetic-binding-approval", BindingRef: "synthetic-binding", Nonce: "synthetic-binding-nonce", Scope: scope, Bytes: grant.Bytes, GrantEvidenceSHA256: grantSHA, IssuedUnix: 102, ExpiresUnix: 114}
	bindingRaw := feeRecoveryTestRawV5(t, binding)
	bindingSig := sign(bindingKey, StockFeeBotBindingDomainV5, bindingRaw)
	bindingSHA := StockFeeBotSignedEvidenceV5(StockFeeBotBindingDomainV5, bindingRaw, bindingSig)
	bindingPins := StockFeeBotOpenBindingPinsV5{Scope: scope, Grant: grantPin, Binding: bindingPin, GrantApprovalRef: grant.ApprovalRef, BindingApprovalRef: binding.ApprovalRef}
	if _, err := VerifyStockFeeBotOpenBindingV5(bindingPins, reqRaw, grantRaw, grantSig, bindingRaw, bindingSig, 110); err != nil {
		t.Fatal("signed prospective V5 BOT binding", err)
	}
	eventRaw := feeFixtureJSONBLikeV1(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "custodyLane": "STOCK_NINE", "kind": "stock-fee-v5-bot-open-outcome", "actorKind": "STOCK_FEE_V5_BOT", "releaseRef": i.Intent.ReleaseRef, "releaseEpoch": i.Intent.ReleaseEpoch, "symbol": i.Intent.Symbol, "destination": "synthetic-v5-topic", "grantEpoch": 1, "dispatchNo": 2, "planRef": i.PlanRef, "outerPlanSha256": outer, "outcomeSha256": ownerModeDigestV3(outRaw), "grantEvidenceSha256": grantSHA, "bindingEvidenceSha256": bindingSHA, "writerId": i.WriterID, "writerGeneration": i.WriterGeneration})
	bRaw := feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.Intent.ReleaseRef, "releaseEpoch": i.Intent.ReleaseEpoch, "symbol": i.Intent.Symbol, "bookSequence": i.BookSequence + 1, "orders": []any{}})
	src := map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.Intent.ReleaseRef, "releaseEpoch": i.Intent.ReleaseEpoch, "symbol": i.Intent.Symbol, "writerId": i.WriterID, "writerGeneration": i.WriterGeneration, "sourceSequence": i.CheckpointSequence + 1, "bookSequence": i.BookSequence + 1, "bookSha256": ownerModeDigestV3(bRaw),
		"custody": []ownerModeRecoveryCustodyV3{{m.Policy.OwnerID, m.Policy.CustodyRef, m.After.CustodyVersion, m.After.CustodySHA256}, {taker.Policy.OwnerID, taker.Policy.CustodyRef, terminal.CustodyVersion, terminal.CustodySHA256}}, "positions": lots, "feeRecipients": recipients,
		"effects": []ownerFeeImageEffectV5{prior.Effect, {EffectID: i.Reserve.EffectID, Kind: "reserve", OuterPlanSHA256: outer, ReceiptSHA256: reserve.OriginalSHA256}, {EffectID: effect.EffectID, Kind: "execute", Role: "MAKER", OuterPlanSHA256: outer, ReceiptSHA256: m.OriginalSHA256}, {EffectID: effect.EffectID, Kind: "execute", Role: "TAKER", OuterPlanSHA256: outer, ReceiptSHA256: taker.OriginalSHA256}, {EffectID: i.Remainder.EffectID, Kind: "cancel", OuterPlanSHA256: outer, ReceiptSHA256: cancel.OriginalSHA256}}, "feePostings": srcPost,
		"outcomes": []ownerFeeImageOutcomeV5{prior.Outcome, {outer, ownerModeDigestV3(outRaw)}}, "outbox": []ownerFeeImageEventV5{prior.Event, {outer, ownerModeDigestV3(eventRaw)}}}
	signer := recoveryKey
	pub := signer.Public().(ed25519.PublicKey)
	build := func(historical bool) (OwnerFeeRecoveryPinV5, []byte, []byte, []byte) {
		w, s := feeRecoveryTestRawV5(t, witness), feeRecoveryTestRawV5(t, src)
		r := ownerFeeRecoveryReadV5{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, OuterPlanSHA256: outer, OutcomeSHA256: ownerModeDigestV3(outRaw), OutcomeBytes: base64.StdEncoding.EncodeToString(outRaw), PreSourceSequence: i.CheckpointSequence, PreBookSequence: i.BookSequence, PreSourceSHA256: i.SourceHeadSHA256, PreBookSHA256: i.BookHeadSHA256, PostSourceSequence: i.CheckpointSequence + 1, PostBookSequence: i.BookSequence + 1, PostSourceSHA256: ownerModeDigestV3(s), PostBookSHA256: ownerModeDigestV3(bRaw), PostSourceBytes: base64.StdEncoding.EncodeToString(s), PostBookBytes: base64.StdEncoding.EncodeToString(bRaw), ConservationBytes: base64.StdEncoding.EncodeToString(w), ConservationSHA256: ownerModeDigestV3(w)}
		r.CurrentSourceSequence, r.CurrentBookSequence, r.CurrentSourceSHA256, r.CurrentBookSHA256 = r.PostSourceSequence, r.PostBookSequence, r.PostSourceSHA256, r.PostBookSHA256
		if historical {
			r.CurrentSourceSequence++
			r.CurrentSourceSHA256 = feeReceiptFixtureDigestV1("later")
		}
		rr := feeRecoveryTestRawV5(t, r)
		pin := OwnerFeeRecoveryPinV5{OwnerModeRecoveryPinV3: OwnerModeRecoveryPinV3{ReleaseRef: r.ReleaseRef, Symbol: r.Symbol, WriterID: r.WriterID, ReleaseEpoch: r.ReleaseEpoch, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: "current-checkpoint", CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, LeaseSHA256: feeReceiptFixtureDigestV1("lease"), RecoverySignerRef: "recovery", CheckpointSignerRef: "checkpoint", CheckpointSignerSHA256: ownerModeDigestV3(cpKey.Public().(ed25519.PublicKey)), RecoverySigner: pub, ExpiresUnix: 140}, Lane: OwnerFeeLaneV1}
		manifest := OwnerFeeRecoveryManifestV5{Version: 5, Lane: r.Lane, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, OrderID: i.Intent.OrderID, OuterPlanSHA256: outer, InnerPlanSHA256: f.plan.InnerPlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ConservationSHA256: r.ConservationSHA256, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: 119, ExpiresUnix: 135}
		raw := feeRecoveryTestRawV5(t, manifest)
		return pin, rr, raw, ed25519.Sign(signer, append([]byte(OwnerFeeRecoveryDomainV5), raw...))
	}
	verify := func(historical bool, want bool) {
		t.Helper()
		p, r, s, sig := build(historical)
		var v OwnerFeeVerifiedRecoveryV5
		var e error
		if current {
			v, e = VerifyOwnerFeeCurrentRecipientRecoveryV5(OwnerFeeCurrentRecipientRecoveryPinV5{p, currentSigner, originalLease}, f.rawPlan, r, s, sig, 120)
		} else {
			v, e = VerifyOwnerFeeRecoveryV5(p, f.rawPlan, r, s, sig, 120)
		}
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
	// Independently signed readback cannot skip actual postings or overstate
	// actual child lot/fee. Re-sign each synthetic historical challenge.
	witness["recipientTails"] = heads
	verify(false, false)
	witness["recipientTails"] = tails
	legs[1]["lotRiskRaw"] = taker.LotRiskRaw + 1
	verify(false, false)
	legs[1]["lotRiskRaw"] = taker.LotRiskRaw
	recoveryPin, recoveryRaw, recoveryManifest, recoverySig := build(false)
	currentRecoveryPin := OwnerFeeCurrentRecipientRecoveryPinV5{recoveryPin, currentSigner, originalLease}
	ma, ta := f.plan.Fills[0].MakerAllocation, f.plan.Fills[0].TakerAllocation
	wraw, sraw := feeRecoveryTestRawV5(t, witness), feeRecoveryTestRawV5(t, src)
	term := feeFixtureJSONBLikeV1(t, map[string]any{"version": 5, "kind": "STOCK_FEE_V5_BOT_OPEN_TERMINAL", "lane": OwnerFeeLaneV1, "custodyLane": "STOCK_NINE", "actorKind": "STOCK_FEE_V5_BOT", "planRef": i.PlanRef, "scope": scope, "grantEvidenceSha256": grantSHA, "bindingEvidenceSha256": bindingSHA, "currentRecipientSha256": ownerModeDigestV3(recipientRaw),
		"requestedRaw": i.Intent.QtyRaw, "filledRaw": i.MatchableQtyRaw, "canceledRaw": i.Intent.QtyRaw - i.MatchableQtyRaw,
		"paidFeeRaw": strconv.FormatInt(ma.FeeRaw+ta.FeeRaw, 10), "referralPaidRaw": strconv.FormatInt(ma.ReferralRaw+ta.ReferralRaw, 10), "treasuryPaidRaw": strconv.FormatInt(ma.TreasuryRaw+ta.TreasuryRaw, 10),
		"childPaidFeeRaw": strconv.FormatInt(ta.FeeRaw, 10), "childReferralPaidRaw": strconv.FormatInt(ta.ReferralRaw, 10), "childTreasuryPaidRaw": strconv.FormatInt(ta.TreasuryRaw, 10),
		"childLots":     []map[string]any{{"effectId": effect.EffectID, "lotId": taker.LotID, "orderId": taker.Policy.OrderID, "ownerId": taker.Policy.OwnerID, "side": taker.Policy.Side, "qtyRaw": i.MatchableQtyRaw, "entryPriceRaw": i.Fills[0].PriceRaw, "entryNotionalRaw": strconv.FormatInt(taker.LotEntryNotionalRaw, 10), "riskRaw": taker.LotRiskRaw, "feeRaw": taker.LotFeeRaw}},
		"outcomeSha256": ownerModeDigestV3(outRaw), "eventSha256": ownerModeDigestV3(eventRaw), "conservationSha256": ownerModeDigestV3(wraw), "preSourceSha256": ownerModeDigestV3(prior.Source), "preBookSha256": ownerModeDigestV3(prior.Book), "postSourceSha256": ownerModeDigestV3(sraw), "postBookSha256": ownerModeDigestV3(bRaw), "preDispatch": 1, "dispatchNo": 2, "nativeTxId": "501", "decisionUnix": 110, "expiresUnix": 114})
	typedBinding, e := VerifyStockFeeBotOpenBindingV5(bindingPins, reqRaw, grantRaw, grantSig, bindingRaw, bindingSig, 110)
	if e != nil {
		t.Fatal(e)
	}
	typedEconomics, e := VerifyOwnerFeeCurrentRecipientRecoveryV5(currentRecoveryPin, f.rawPlan, recoveryRaw, recoveryManifest, recoverySig, 120)
	if e != nil {
		t.Fatal(e)
	}
	match := func(terminalBytes, ev, pre []byte) error {
		return MatchStockFeeBotPositiveTerminalEconomicsV5(typedBinding, typedEconomics, f.rawPlan, recoveryRaw, pre, ev, terminalBytes)
	}
	if e = match(term, eventRaw, prior.Source); e != nil {
		t.Fatal("actual V5 positive terminal economics", e)
	}
	for name, value := range map[string]any{"paidFeeRaw": "67501", "referralPaidRaw": "22498", "childPaidFeeRaw": "45001", "childReferralPaidRaw": "14999", "currentRecipientSha256": feeReceiptFixtureDigestV1("unproved-recipient"), "actorKind": "OWNER", "preDispatch": 0, "dispatchNo": 3, "eventSha256": feeReceiptFixtureDigestV1("wrong-event"), "preSourceSha256": feeReceiptFixtureDigestV1("wrong-source"), "postSourceSha256": feeReceiptFixtureDigestV1("wrong-postsource")} {
		var obj map[string]any
		if json.Unmarshal(term, &obj) != nil {
			t.Fatal("term")
		}
		obj[name] = value
		if e = match(feeFixtureJSONBLikeV1(t, obj), eventRaw, prior.Source); e == nil {
			t.Fatal("wrong typed terminal accepted", name)
		}
	}
	var extra map[string]any
	if json.Unmarshal(term, &extra) != nil {
		t.Fatal("term")
	}
	childLots := extra["childLots"].([]any)
	extra["childLots"] = append(childLots, childLots[0])
	if e = match(feeFixtureJSONBLikeV1(t, extra), eventRaw, prior.Source); e == nil {
		t.Fatal("extra child lot")
	}
	if e = match(term, prior.PriorEvent, prior.Source); e == nil {
		t.Fatal("old OWNER event")
	}
	if e = match(term, eventRaw, append(bytes.Clone(prior.Source), ' ')); e == nil {
		t.Fatal("mutated actual before source")
	}

}
