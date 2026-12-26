package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
)

type feeExitFixtureV5 struct {
	plan            []byte
	r               ownerFeeExitRecoveryReadV5
	pin             OwnerFeeExitRecoveryPinV5
	key             ed25519.PrivateKey
	witness, source map[string]any
}

func feeExitB64V5(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }
func feeExitHeadFactV5(h OwnerFeeRecipientHeadV1) map[string]any {
	return map[string]any{"recipient": h.Recipient, "creditedRaw": h.CreditedRaw}
}
func feeExitHeadFactsV5(hs []OwnerFeeRecipientHeadV1) []map[string]any {
	out := make([]map[string]any, 0, len(hs))
	for _, h := range hs {
		out = append(out, feeExitHeadFactV5(h))
	}
	return out
}
func newFeeExitFixtureV5(t *testing.T, kind string) feeExitFixtureV5 {
	return newFeeExitFixtureAtV5(t, kind, 100, 120)
}
func newFeeExitFixtureAtV5(t *testing.T, kind string, observed, expiry int64, prepin ...func(*AtomicV3ExitPlan)) feeExitFixtureV5 {
	return newFeeExitFixtureAtWithCancelTermsV5(t, kind, observed, expiry, "", prepin...)
}
func newFeeExitFixtureAtWithCancelTermsV5(t *testing.T, kind string, observed, expiry int64, cancelTermsDigest string, prepin ...func(*AtomicV3ExitPlan)) feeExitFixtureV5 {
	t.Helper()
	f := newExitRecoveryFixtureAtV3(t, kind, observed, expiry)
	i, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	h := modeFixtureHashV3("a")
	var oldBook ownerModeRecoveryBookImageV3
	var oldSource ownerModeRecoverySourceImageV3
	if json.Unmarshal(mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), &oldBook) != nil || json.Unmarshal(mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), &oldSource) != nil {
		t.Fatal("fixture shapes")
	}
	bookRows := []OwnerFeeRecoveryBookRowV5{}
	for _, raw := range oldBook.Orders {
		var row OwnerModeRecoveryBookRowV3
		if json.Unmarshal(raw, &row) != nil {
			t.Fatal("row")
		}
		bookRows = append(bookRows, OwnerFeeRecoveryBookRowV5{row, 0, h})
	}
	book := feeRecoveryTestRawV5(t, map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "bookSequence": f.r.PostBookSequence, "orders": bookRows})
	if i.Kind != "CANCEL" {
		i.BookSHA256 = ownerModeDigestV3(book)
	}
	if len(prepin) == 1 {
		prepin[0](&i)
	}
	inner, e := EncodeAtomicV3ExitPlan(i)
	if e != nil {
		t.Fatal(e)
	}
	p := OwnerFeeExitPlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerExitPlan: inner, InnerExitPlanSHA256: ownerModeDigestV3(inner)}
	var first, second OwnerFeeTermsV1
	if i.Kind == "CANCEL" {
		p.CancelOriginalTermsSHA256 = h
		if cancelTermsDigest != "" {
			p.CancelOriginalTermsSHA256 = cancelTermsDigest
		}
		p.CancelOpeningFeeRaw = 1000
	} else {
		first, second = feeExitTermsFixtureV1(i, i.First), feeExitTermsFixtureV1(i, *i.Second)
		a, b, ok := ComputeOwnerFeeExitAllocationsV1(i, first, second)
		if !ok {
			t.Fatal("allocation")
		}
		p.FirstAllocation, p.SecondAllocation = &a, &b
		p.FirstTerms, _ = EncodeOwnerFeeTermsV1(first)
		p.SecondTerms, _ = EncodeOwnerFeeTermsV1(second)
		p.FirstTermsSHA256 = ownerModeDigestV3(p.FirstTerms)
		p.SecondTermsSHA256 = ownerModeDigestV3(p.SecondTerms)
	}
	plan, e := EncodeOwnerFeeExitPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	outer := ownerModeDigestV3(plan)
	ord := f.receipt
	receipt := OwnerFeeExitReceiptV1{Version: 1, Lane: OwnerFeeLaneV1, Kind: i.Kind, ActionRef: i.ActionRef, EffectID: i.EffectID, OuterPlanSHA256: outer, InnerPlanSHA256: p.InnerExitPlanSHA256, Status: "COMMITTED", WriterGeneration: i.WriterGeneration, DecisionUnix: i.ObservedUnix, QtyRaw: ord.QtyRaw, CanceledOrderID: ord.CanceledOrderID, CanceledVersion: ord.CanceledVersion, CancelHeldReleased: ord.CancelHeldReleased + p.CancelOpeningFeeRaw, LongLotID: ord.LongLotID, ShortLotID: ord.ShortLotID, TradeID: ord.TradeID, LongPnLRaw: ord.LongPnLRaw, ShortPnLRaw: ord.ShortPnLRaw, LongHeldReleased: ord.LongHeldReleased, ShortHeldReleased: ord.ShortHeldReleased, PoolPrincipalAfter: ord.PoolPrincipalAfter, PoolSurplusAfter: ord.PoolSurplusAfter, PoolVersionAfter: ord.PoolVersionAfter, Slice: ord.Slice, Legs: []OwnerFeeOriginalV1{}, Postings: []OwnerFeeOriginalV1{}}
	legFacts := []map[string]any{}
	postFacts := []map[string]any{}
	heads, tails := []OwnerFeeRecipientHeadV1{}, []OwnerFeeRecipientHeadV1{}
	imageRecipients := []ownerFeeImageRecipientV5{}
	postings := []ownerFeeImagePostingV5{}
	mkLeg := func(l AtomicV3ExitLeg, a OwnerFeeExitAllocationV1, terms string, opening int64, afterSHA string) {
		totalBefore := "1000000000"
		heldBefore := "50000000"
		var total, held string
		var ok bool
		if i.Kind == "CANCEL" {
			total, held, ok = OwnerFeeExitCancelPostingV1(totalBefore, heldBefore, l, opening)
		} else {
			total, held, ok = OwnerFeeExitPostingV1(totalBefore, heldBefore, a)
		}
		if !ok {
			t.Fatal("leg arithmetic")
		}
		leg := OwnerFeeExitLegReceiptV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: outer, ActionRef: i.ActionRef, EffectID: i.EffectID, OwnerID: l.OwnerID, OrderID: l.OrderID, LotID: l.LotID, Role: a.Role, TermsSHA256: terms, QtyRaw: a.QtyRaw, EntryNotionalRaw: a.EntryNotionalRaw, PnLRaw: a.PnLRaw, RiskReleasedRaw: a.RiskReleasedRaw, PositionFeeReleasedRaw: a.PositionFeeReleasedRaw, OpeningFeeReleasedRaw: opening, NotionalRaw: a.Fee.NotionalRaw, EffectiveRateRaw8: a.Fee.EffectiveRateRaw8, FeeRaw: a.Fee.FeeRaw, ReferralRaw: a.Fee.ReferralRaw, TreasuryRaw: a.Fee.TreasuryRaw, CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: l.CustodySHA256, CustodySHA256After: afterSHA, TotalBeforeRaw: totalBefore, TotalAfterRaw: total, HeldBeforeRaw: heldBefore, HeldAfterRaw: held}
		raw := feeRecoveryTestRawV5(t, leg)
		digest := ownerModeDigestV3(raw)
		receipt.Legs = append(receipt.Legs, OwnerFeeOriginalV1{raw, digest})
		receipt.ExecutionFeeRaw += leg.FeeRaw
		receipt.ReferralRaw += leg.ReferralRaw
		receipt.TreasuryRaw += leg.TreasuryRaw
		locked := func(q, b, r, f int64) map[string]any {
			return map[string]any{"owner_id": l.OwnerID, "order_id": l.OrderID, "lot_id": l.LotID, "side": l.Side, "version": l.Version, "qty_raw": q, "risk_raw": r, "fee_raw": f, "entry_notional_raw": b, "policy_ref": l.PolicyRef, "policy_digest": `\x` + l.PolicySHA256, "custody_ref": l.CustodyRef, "custody_digest": `\x` + l.CustodySHA256, "custody_version": l.CustodyVersion, "total_before": json.Number(totalBefore), "held_before": json.Number(heldBefore)}
		}
		cust := func(rev int64, t, h string) map[string]any {
			return map[string]any{"release_ref": i.ReleaseRef, "release_epoch": i.ReleaseEpoch, "owner_id": l.OwnerID, "asset": "BI2XUSD", "custody_ref": l.CustodyRef, "independent_funding_evidence_ref": "fixture-funding", "total_raw": json.Number(t), "held_raw": json.Number(h), "revision": rev}
		}
		fact := map[string]any{"originalSha256": digest, "lockedLeg": locked(l.QtyRaw, l.EntryNotionalRaw, l.RiskRaw, l.FeeRaw), "allocatedLeg": locked(a.QtyRaw, a.EntryNotionalRaw, a.RiskReleasedRaw, a.PositionFeeReleasedRaw), "custodyBefore": cust(l.CustodyVersion, totalBefore, heldBefore), "custodyAfter": cust(l.CustodyVersion+1, total, held), "actualRemainingLot": nil, "actualCanceledOrder": nil}
		if i.Kind == "CANCEL" {
			fact["actualCanceledOrder"] = map[string]any{"order_id": l.OrderID, "plan_ref": "original-order-plan", "release_ref": i.ReleaseRef, "release_epoch": i.ReleaseEpoch, "symbol": i.Symbol, "owner_id": l.OwnerID, "client_id": "long", "side": l.Side, "policy_ref": l.PolicyRef, "policy_digest": `\x` + l.PolicySHA256, "time_in_force": "GTC", "limit_raw": 100, "max_price_raw": 100, "leverage": 10, "qty_raw": l.QtyRaw + 1, "filled_raw": 1, "remaining_raw": 0, "canceled_raw": l.QtyRaw, "risk_raw": 0, "fee_raw": 0, "created_ns": 1, "version": l.Version + 1, "state": "CANCELED", "opening_fee_raw": 0}
		}
		if i.Kind == "PARTIAL_PAIRED_CLOSE" {
			s := ord.Slice.Long
			if l.Side == "SHORT" {
				s = ord.Slice.Short
			}
			fact["actualRemainingLot"] = map[string]any{"lot_id": l.LotID, "origin_order_id": l.OrderID, "effect_id": nil, "release_ref": i.ReleaseRef, "release_epoch": i.ReleaseEpoch, "symbol": i.Symbol, "owner_id": l.OwnerID, "side": l.Side, "qty_raw": s.QuantityAfter, "entry_price_raw": int64(10000000000), "entry_notional_raw": s.BasisAfter, "risk_raw": s.RiskAfter, "fee_raw": s.FeeAfter, "version": s.LotVersionAfter}
		}
		legFacts = append(legFacts, fact)
	}
	var originalSigner OwnerFeeSignerPinV1
	var originalLease string
	var proofRaw, proofSig []byte
	if i.Kind == "CANCEL" {
		mkLeg(i.First, OwnerFeeExitAllocationV1{QtyRaw: i.First.QtyRaw, RiskReleasedRaw: i.First.RiskRaw, PositionFeeReleasedRaw: i.First.FeeRaw, Role: "CANCEL"}, p.CancelOriginalTermsSHA256, p.CancelOpeningFeeRaw, modeFixtureHashV3("b"))
	} else {
		mkLeg(i.First, *p.FirstAllocation, p.FirstTermsSHA256, 0, modeFixtureHashV3("b"))
		mkLeg(*i.Second, *p.SecondAllocation, p.SecondTermsSHA256, 0, modeFixtureHashV3("c"))
		seed := sha256.Sum256([]byte("synthetic separate fee exit recipient proof"))
		key := ed25519.NewKeyFromSeed(seed[:])
		originalSigner = OwnerFeeSignerPinV1{Ref: "synthetic-recipient", Key: key.Public().(ed25519.PublicKey)}
		originalLease = modeFixtureHashV3("e")
		a := first.Treasury
		a.CustodyVersion = 5
		a.CustodySHA256 = modeFixtureHashV3("e")
		head := OwnerFeeRecipientHeadV1{a, "1000"}
		heads = append(heads, head)
		terms := []string{p.FirstTermsSHA256, p.SecondTermsSHA256}
		if terms[0] > terms[1] {
			terms[0], terms[1] = terms[1], terms[0]
		}
		cm := OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: OwnerFeeLaneV1, SignerRef: originalSigner.Ref, OuterPlanSHA256: outer, InnerPlanSHA256: p.InnerExitPlanSHA256, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, LeaseSHA256: originalLease, CheckpointRef: i.CheckpointRef, SourceSequence: i.SourceSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceSHA256, BookSHA256: i.BookSHA256, ObservedUnix: i.ObservedUnix, ExpiresUnix: i.ExpiresUnix, Recipients: []OwnerFeeCurrentRecipientV1{{RecipientID: a.RecipientID, CustodyRef: a.CustodyRef, ApprovalRef: a.ApprovalRef, ApprovalSHA256: a.ApprovalSHA256, CustodyVersion: a.CustodyVersion, CustodySHA256: a.CustodySHA256, CreditedRaw: head.CreditedRaw, TermsSHA256s: terms}}}
		proofRaw, e = EncodeOwnerFeeCurrentRecipientProofV1(cm)
		if e != nil {
			t.Fatal(e)
		}
		proofSig = ed25519.Sign(key, append([]byte(OwnerFeeExitCurrentRecipientDomainV1), proofRaw...))
		live := head
		for k, x := range []OwnerFeeExitAllocationV1{*p.FirstAllocation, *p.SecondAllocation} {
			n, _ := strconv.ParseInt(live.CreditedRaw, 10, 64)
			next := live
			next.CreditedRaw = strconv.FormatInt(n+x.Fee.TreasuryRaw, 10)
			if x.Fee.TreasuryRaw > 0 {
				next.Recipient.CustodyVersion++
				next.Recipient.CustodySHA256 = feeReceiptFixtureDigestV1("exit posting " + strconv.Itoa(k))
			}
			z := OwnerFeeRecipientPostingV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: outer, EffectID: i.EffectID, Role: x.Role, Kind: "TREASURY", RecipientID: a.RecipientID, CustodyRef: a.CustodyRef, ApprovalRef: a.ApprovalRef, ApprovalSHA256: a.ApprovalSHA256, CustodyVersionBefore: live.Recipient.CustodyVersion, CustodyVersionAfter: next.Recipient.CustodyVersion, CustodySHA256Before: live.Recipient.CustodySHA256, CustodySHA256After: next.Recipient.CustodySHA256, CreditedBeforeRaw: live.CreditedRaw, CreditedAfterRaw: next.CreditedRaw, CreditRaw: x.Fee.TreasuryRaw}
			raw := feeRecoveryTestRawV5(t, z)
			digest := ownerModeDigestV3(raw)
			receipt.Postings = append(receipt.Postings, OwnerFeeOriginalV1{raw, digest})
			postFacts = append(postFacts, map[string]any{"originalSha256": digest, "recipientBefore": feeExitHeadFactV5(live), "recipientAfter": feeExitHeadFactV5(next)})
			postings = append(postings, ownerFeeImagePostingV5{EffectID: i.EffectID, Role: z.Role, Kind: z.Kind, RecipientID: z.RecipientID, CustodyRef: z.CustodyRef, CreditRaw: z.CreditRaw, VersionAfter: z.CustodyVersionAfter, OuterPlanSHA256: outer, PostingSHA256: digest})
			live = next
		}
		tails = append(tails, live)
		q := live.Recipient
		imageRecipients = append(imageRecipients, ownerFeeImageRecipientV5{i.Symbol, q.RecipientID, q.CustodyRef, q.ApprovalRef, q.ApprovalSHA256, live.CreditedRaw, q.CustodyVersion, q.CustodySHA256})
	}
	out := feeRecoveryTestRawV5(t, receipt)
	digest := ownerModeDigestV3(out)
	w := map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "kind": i.Kind, "outerPlanSha256": outer, "innerPlanSha256": p.InnerExitPlanSHA256, "receiptSha256": digest, "legs": legFacts, "postings": postFacts, "recipientHeads": feeExitHeadFactsV5(heads), "recipientTails": feeExitHeadFactsV5(tails), "currentRecipientProofBytes": nil, "currentRecipientProofSha256": nil, "currentRecipientSignerRef": nil, "currentRecipientSignerKeySha256": nil, "currentRecipientSignature": nil}
	if i.Kind != "CANCEL" {
		w["currentRecipientProofBytes"] = feeExitB64V5(proofRaw)
		w["currentRecipientProofSha256"] = ownerModeDigestV3(proofRaw)
		w["currentRecipientSignerRef"] = originalSigner.Ref
		w["currentRecipientSignerKeySha256"] = ownerModeDigestV3(originalSigner.Key)
		w["currentRecipientSignature"] = feeExitB64V5(proofSig)
	}
	k := "exit-close"
	if i.Kind == "CANCEL" {
		k = "exit-cancel"
	}
	source := map[string]any{"version": 5, "lane": OwnerFeeLaneV1, "releaseRef": i.ReleaseRef, "releaseEpoch": i.ReleaseEpoch, "symbol": i.Symbol, "writerId": i.WriterID, "writerGeneration": i.WriterGeneration, "sourceSequence": f.r.PostSourceSequence, "bookSequence": f.r.PostBookSequence, "bookSha256": ownerModeDigestV3(book), "custody": oldSource.Custody, "positions": oldSource.Positions, "feeRecipients": imageRecipients, "effects": []ownerFeeImageEffectV5{{EffectID: i.EffectID, Kind: k, OuterPlanSHA256: outer, ReceiptSHA256: digest}}, "feePostings": postings, "outcomes": []ownerFeeImageOutcomeV5{{outer, digest}}, "outbox": []ownerFeeImageEventV5{{outer, h}}}
	r := ownerFeeExitRecoveryReadV5{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, ActionRef: i.ActionRef, EffectID: i.EffectID, Kind: i.Kind, OuterPlanSHA256: outer, InnerPlanSHA256: p.InnerExitPlanSHA256, ReceiptSHA256: digest, ReceiptBytes: feeExitB64V5(out), PreSourceSequence: i.SourceSequence, PreBookSequence: i.BookSequence, PreSourceSHA256: i.SourceSHA256, PreBookSHA256: i.BookSHA256, PostSourceSequence: i.SourceSequence + 1, PostBookSequence: f.r.PostBookSequence, PostBookSHA256: ownerModeDigestV3(book), PostBookBytes: feeExitB64V5(book)}
	return feeExitFixtureV5{plan, r, OwnerFeeExitRecoveryPinV5{OwnerFeeRecoveryPinV5{f.pin, OwnerFeeLaneV1}, originalSigner, originalLease}, f.key, w, source}
}
func (f feeExitFixtureV5) seal(t *testing.T, historical bool) (OwnerFeeExitRecoveryPinV5, []byte, []byte, []byte) {
	r, p := f.r, f.pin
	w, s := feeRecoveryTestRawV5(t, f.witness), feeRecoveryTestRawV5(t, f.source)
	r.ConservationBytes, r.ConservationSHA256 = feeExitB64V5(w), ownerModeDigestV3(w)
	r.PostSourceBytes, r.PostSourceSHA256 = feeExitB64V5(s), ownerModeDigestV3(s)
	r.CurrentSourceSequence, r.CurrentBookSequence = r.PostSourceSequence, r.PostBookSequence
	r.CurrentSourceSHA256, r.CurrentBookSHA256 = r.PostSourceSHA256, r.PostBookSHA256
	if historical {
		r.CurrentSourceSequence++
		r.CurrentSourceSHA256 = modeFixtureHashV3("f")
	}
	p.CurrentSourceSequence, p.CurrentBookSequence = r.CurrentSourceSequence, r.CurrentBookSequence
	p.CurrentSourceSHA256, p.CurrentBookSHA256 = r.CurrentSourceSHA256, r.CurrentBookSHA256
	raw := feeRecoveryTestRawV5(t, r)
	m := OwnerFeeExitRecoveryManifestV5{Version: 5, Lane: OwnerFeeLaneV1, SignerRef: p.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: p.CurrentCheckpointRef, ActionRef: r.ActionRef, EffectID: r.EffectID, Kind: r.Kind, OuterPlanSHA256: r.OuterPlanSHA256, InnerPlanSHA256: r.InnerPlanSHA256, ReceiptSHA256: r.ReceiptSHA256, ConservationSHA256: r.ConservationSHA256, ReaderSHA256: ownerModeDigestV3(raw), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: 125, ExpiresUnix: 135}
	mr := feeRecoveryTestRawV5(t, m)
	return p, raw, mr, ed25519.Sign(f.key, append([]byte(OwnerFeeExitRecoveryDomainV5), mr...))
}
func TestFeeExitRecoveryExactV5(t *testing.T) {
	for _, kind := range []string{"CANCEL", "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE", "FINAL_AFTER_TWO_PARTIALS"} {
		t.Run(kind, func(t *testing.T) {
			f := newFeeExitFixtureV5(t, kind)
			p, r, m, s := f.seal(t, false)
			v, e := VerifyOwnerFeeExitRecoveryV5(p, f.plan, r, m, s, 130)
			if e != nil {
				t.Fatal("exact native-style synthetic proof", e)
			}
			b, ok := v.OriginalReceipt()
			if !ok || !bytes.Equal(b, mustDecodeRecoveryFixtureV3(f.r.ReceiptBytes)) {
				t.Fatal("original drift")
			}
			if _, rows, ok := v.CurrentBook(); !ok || len(rows) != 1 {
				t.Fatal("current private Book")
			}
			p, r, m, s = f.seal(t, true)
			v, e = VerifyOwnerFeeExitRecoveryV5(p, f.plan, r, m, s, 130)
			if e != nil {
				t.Fatal("historical original", e)
			}
			if _, _, ok = v.CurrentBook(); ok {
				t.Fatal("stale Book adoption")
			}
			if kind != "CANCEL" {
				wrong := p
				wrong.OriginalLeaseSHA256 = modeFixtureHashV3("1")
				if _, e = VerifyOwnerFeeExitRecoveryV5(wrong, f.plan, r, m, s, 130); e == nil {
					t.Fatal("wrong original lease")
				}
			}
			facts := f.witness["legs"].([]map[string]any)
			facts[0]["allocatedLeg"].(map[string]any)["risk_raw"] = 1
			p, r, m, s = f.seal(t, false)
			if _, e = VerifyOwnerFeeExitRecoveryV5(p, f.plan, r, m, s, 130); e == nil {
				t.Fatal("authenticated contradictory locked fact accepted")
			}
		})
	}
}

func TestFeeExitCumulativeSourceExplicitOnlyV5(t *testing.T) {
	f := newFeeExitFixtureV5(t, "CANCEL")
	priorOuter, priorReceipt, priorPost := modeFixtureHashV3("4"), modeFixtureHashV3("5"), modeFixtureHashV3("6")
	head := ownerFeeImageRecipientV5{Symbol: f.r.Symbol, RecipientID: "prior-recipient", CustodyRef: "prior-custody", ApprovalRef: "prior-approval", ApprovalSHA256: modeFixtureHashV3("a"), CreditedRaw: "20", Version: 2, CustodySHA256: modeFixtureHashV3("b")}
	f.source["feeRecipients"] = []ownerFeeImageRecipientV5{head}
	f.source["effects"] = append(f.source["effects"].([]ownerFeeImageEffectV5), ownerFeeImageEffectV5{EffectID: "exit-prior", Kind: "exit-close", OuterPlanSHA256: priorOuter, ReceiptSHA256: priorReceipt})
	f.source["feePostings"] = []ownerFeeImagePostingV5{{EffectID: "exit-prior", Role: "TAKER", Kind: "TREASURY", RecipientID: head.RecipientID, CustodyRef: head.CustodyRef, CreditRaw: 10, VersionAfter: 2, OuterPlanSHA256: priorOuter, PostingSHA256: priorPost}}
	f.source["outcomes"] = append(f.source["outcomes"].([]ownerFeeImageOutcomeV5), ownerFeeImageOutcomeV5{priorOuter, priorReceipt})
	f.source["outbox"] = append(f.source["outbox"].([]ownerFeeImageEventV5), ownerFeeImageEventV5{priorOuter, modeFixtureHashV3("7")})
	p, r, m, s := f.seal(t, false)
	if _, e := VerifyOwnerFeeExitRecoveryV5(p, f.plan, r, m, s, 130); e != nil {
		t.Fatal("explicit cumulative exit source", e)
	}
	i := OwnerModePlanV3{Intent: OwnerModeIntentV3{ReleaseRef: f.r.ReleaseRef, ReleaseEpoch: f.r.ReleaseEpoch, Symbol: f.r.Symbol}, WriterID: f.r.WriterID, WriterGeneration: f.r.WriterGeneration}
	img := ownerFeeRecoveryReadV5{OuterPlanSHA256: f.r.OuterPlanSHA256, OutcomeSHA256: f.r.ReceiptSHA256, PostSourceSequence: f.r.PostSourceSequence, PostBookSequence: f.r.PostBookSequence, PostBookSHA256: f.r.PostBookSHA256}
	if _, ok := readOwnerFeeNativeImagesV5(i, img, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), feeRecoveryTestRawV5(t, f.source), true); ok {
		t.Fatal("prior strict opening source widened")
	}
	f.source["effects"].([]ownerFeeImageEffectV5)[1].Kind = "exit-cancel"
	p, r, m, s = f.seal(t, false)
	if _, e := VerifyOwnerFeeExitRecoveryV5(p, f.plan, r, m, s, 130); e == nil {
		t.Fatal("historical cancel fee posting accepted")
	}
}

func TestFeeExitRecoveryReadBoundV5(t *testing.T) {
	f := newFeeExitFixtureV5(t, "CANCEL")
	p, _, m, s := f.seal(t, false)
	if _, e := VerifyOwnerFeeExitRecoveryV5(p, f.plan, make([]byte, OwnerFeeExitRecoveryReadMaxV5+1), m, s, 130); e == nil {
		t.Fatal("oversize original reader accepted")
	}
}
