package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

// Synthetic scoped V7 originals: no store, wall clock, network, claim, or
// configured signer. Closure recomputes enclosing fixture digests only.
type paidFixtureV7 struct {
	f            rnTrialV1
	e            RiskIncidentOriginalEntryV7
	q            RiskIncidentEntryReviewPinV7
	p            RiskNativePaidFundedReviewPinV7
	pre, post    riskDeferredSourceV7
	read         riskNativePaidFeeReadbackV7
	terms        riskNativePaidFeeTermsV7
	key          ed25519.PrivateKey
	paid, unpaid string
}

func newPaidFixtureV7(t *testing.T, resolution string) paidFixtureV7 {
	t.Helper()
	f := rnTrial(t)
	f.start.Debtor.FeeRaw = 8
	f.start.Debtor.Custody.HeldRaw = "508"
	f.start.EffectiveBankruptcyRateRaw8 = 500000
	r, x := &f.receipts[0], &f.facts[0]
	s := r.Scope
	d := rnTestReduce(f.start.Debtor, 7, 350, 5, "1400", "600", "645", "153", "350", "0", "5", "2", "0")
	wl := rnTestLot(s, "paid-willing-lot", "paid-willing", "SHORT", 8, 400, 16, "1600", "1000", "416")
	w := rnTestReduce(wl, 7, 350, 14, "1400", "200", "1350", "52", "0", "350", "0", "0", "0")
	x.Debtor = &d
	x.EffectiveBankruptcyRateRaw8 = f.start.EffectiveBankruptcyRateRaw8
	r.ExecutionPriceRaw = 1500000000000
	r.ActualTradingLossRaw, r.DebtorTradingPaidRaw, r.TradingDeficitAddedRaw, r.DeficitAfterRaw = "350", "350", "0", "0"
	r.UnpaidFeeAddedRaw, r.UnpaidFeeAfterRaw = "2", "2"

	var e RiskIncidentOriginalEntryV7
	var q RiskIncidentEntryReviewPinV7
	e.EffectID, e.Sequence, e.Kind, e.NativeTxID = r.EffectID, r.Sequence, r.Kind, x.NativeTxID
	q.EffectID = r.EffectID
	e.PreBook = rnTestJSON(t, map[string]any{"version": 7, "lane": s.Lane, "releaseRef": s.ReleaseRef, "releaseEpoch": s.ReleaseEpoch, "symbol": s.Symbol, "bookSequence": x.BeforeHead.BookSequence, "orders": []any{}})
	e.PostBook = bytes.Clone(e.PreBook)
	x.BeforeHead.BookSHA256 = ownerModeDigestV3(e.PreBook)
	x.AfterHead.BookSequence, x.AfterHead.BookSHA256 = x.BeforeHead.BookSequence, x.BeforeHead.BookSHA256
	source := func(after bool) riskDeferredSourceV7 {
		a, b := d.Before, w.Before
		n, di, v, cl := x.BeforeHead.SourceSequence, int64(0), int64(1), "clearing-before"
		if after {
			a, b = d.After, w.After
			n++
			di++
			v++
			cl = "clearing-after"
		}
		return riskDeferredSourceV7{Version: 7, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, SourceSequence: n,
			BookSequence: x.BeforeHead.BookSequence, BookSHA256: x.BeforeHead.BookSHA256, DispatchSequence: di,
			Custody: []RiskNativeCustodyV1{a.Custody, b.Custody}, Positions: []RiskNativeLotV1{a, b}, OldOriginals: []json.RawMessage{},
			PairedPhysicalComponents: []json.RawMessage{}, Physical: []riskDeferredPhysicalFactV7{},
			Clearing: []riskDeferredClearingHeadV7{{s.Symbol, "separate-clearing", "timing-custody", rnTestHash(cl), v}},
			Reserves: []json.RawMessage{}, Sinks: []json.RawMessage{}}
	}
	pre, post := source(false), source(true)
	// Another lot owned by the debtor retains its lineage but projects the
	// same changed account-wide custody. The old paid history also persists.
	old := riskDeferredPhysicalFactV7{"EARLIER-LIQUIDATION-1", s.IncidentID, r.Kind, "PAID_FEE_CREDIT", "DEBTOR:TREASURY", rnTestHash("older actual credit")}
	pre.Physical = append(pre.Physical, old)
	post.Physical = append(post.Physical, old)
	same := d.Before
	same.ID, same.LotSHA256 = "same-owner-other-lot", rnTestHash("unchanged other lot")
	pre.Positions = append(pre.Positions, same)
	same.Custody = d.After.Custody
	post.Positions = append(post.Positions, same)

	e.PreSource = rnTestJSON(t, pre)
	x.BeforeHead.SourceSHA256 = ownerModeDigestV3(e.PreSource)
	f.start.Head = x.BeforeHead
	f.startRaw = rnTestJSON(t, f.start)
	pin := func(ref string, b, k, sg []byte) RiskDeferredOriginalApprovalPinV7 {
		return RiskDeferredOriginalApprovalPinV7{ref, ownerModeDigestV3(b), hex.EncodeToString(k), ownerModeDigestV3(sg), rnTestHash("independently retained original proof " + ref)}
	}
	e.ApprovalSignerRef = "effect-approval-signer"
	e.ApprovalOriginal = rnTestJSON(t, map[string]any{"fixture": "separate protected effect admission"})
	e.ApprovalKeyDigest, e.ApprovalSignature = riskFixtureKeyAndSigV7(70, e.ApprovalOriginal)
	q.Approval = pin(e.ApprovalSignerRef, e.ApprovalOriginal, e.ApprovalKeyDigest, e.ApprovalSignature)
	x.IndependentSettlementApprovalSHA256 = q.Approval.OriginalSHA256
	pair := RiskPairedPlanV2{Version: 2, Scope: s, Head: x.BeforeHead, Kind: r.Kind, EffectID: r.EffectID, ApprovalSHA256: q.Approval.OriginalSHA256,
		PriceMode: x.ExecutionPriceMode, PricePolicyRef: "independent-price-policy", PricePolicySHA256: x.ExecutionPricePolicySHA256, PriceProofSHA256: x.ExecutionPriceProofSHA256,
		PriceBoundsSHA256: x.ExecutionPriceBoundsSHA256, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, PriceTickRaw: x.ExecutionPriceTickRaw, PriceMinRaw: x.ExecutionPriceMinRaw,
		PriceMaxRaw: x.ExecutionPriceMaxRaw, ObservedMS: x.BeforeHead.ObservedMS, ExpiresMS: x.BeforeHead.ExpiresMS, Debtor: d.Before, Opposite: w.Before,
		DebtorFeePolicySHA256: f.start.LiquidationFeePolicySHA256, OppositeFeePolicySHA256: rnTestHash("separate true zero fee"), OppositeFeeClass: "EXPLICIT_ZERO", DebtorEntryRateRaw8: x.EffectiveBankruptcyRateRaw8}
	op := RiskIncidentOperationReadV7{PlanOriginal: rnTestJSON(t, pair), PlanProofDigest: riskFixtureHexV7(t, rnTestHash("independent paired plan verification")), SignerRef: "paired-signer"}
	op.KeyDigest, op.Signature = riskFixtureKeyAndSigV7(71, op.PlanOriginal)
	e.Operation = &op
	pp := pin(op.SignerRef, op.PlanOriginal, op.KeyDigest, op.Signature)
	q.Operation = &pp
	q.PairedPrice = &RiskPairedPinV2{OriginalPlanSHA256: pp.OriginalSHA256, IndependentPlanProofSHA256: hex.EncodeToString(op.PlanProofDigest), ApprovalSHA256: pair.ApprovalSHA256, PricePolicySHA256: pair.PricePolicySHA256,
		PriceProofSHA256: pair.PriceProofSHA256, PriceBoundsSHA256: pair.PriceBoundsSHA256, DebtorFeePolicySHA256: pair.DebtorFeePolicySHA256, OppositeFeePolicySHA256: pair.OppositeFeePolicySHA256,
		Scope: s, DecisionMS: r.DecisionMS, MaxQtyRaw: r.QuantityRaw, ExpiresMS: pair.ExpiresMS}

	willing := riskFundedWillingConsentV7{Version: 1, EffectID: r.EffectID, OperationPlanSHA256: pp.OriginalSHA256, Scope: s, Head: x.BeforeHead, OwnerID: w.Before.OwnerID, LotID: w.Before.ID,
		Before: w.Before, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, FeeClass: pair.OppositeFeeClass, FeePolicySHA256: pair.OppositeFeePolicySHA256, ExpiresMS: pair.ExpiresMS}
	wc := rnTestJSON(t, willing)
	wk, ws := riskFixtureKeyAndSigV7(72, wc)
	fp := riskFundedPlanReadV7{Version: 1, EffectID: r.EffectID, Kind: r.Kind, OperationPlanSHA256: pp.OriginalSHA256, ClearingRef: "timing-custody", ClearingApprovalRef: "timing-approval",
		ClearingApprovalSHA256: rnTestHash("independent ordinary funding approval"), ClearingBeforeSHA256: rnTestHash("clearing-before"), ClearingFundingSHA256: rnTestHash("separately ordinary funded"),
		ClearingVersion: 1, CoverageAmountRaw: "0", WillingOwner: w.Before.OwnerID, WillingLot: w.Before.ID, WillingConsentSHA256: ownerModeDigestV3(wc), WillingConsentKeySHA256: hex.EncodeToString(wk),
		WillingConsentSignatureSHA256: ownerModeDigestV3(ws), ExpiresMS: pair.ExpiresMS}
	fr := rnTestJSON(t, fp)
	fk, fs := riskFixtureKeyAndSigV7(73, fr)
	timing := riskFundedTimingReadV7{Version: 1, EffectID: r.EffectID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol,
		CustodyRef: fp.ClearingRef, FundingRef: "not-fee-clearing-funding", FundingSHA256: fp.ClearingFundingSHA256, ApprovalSHA256: fp.ClearingApprovalSHA256, BeforeVersion: 1, AfterVersion: 2,
		BeforeSHA256: fp.ClearingBeforeSHA256, AfterSHA256: rnTestHash("clearing-after"), ActualLossRaw: "350", ActualPaidRaw: "350", ActualOppositeCreditRaw: "350", OrdinaryTimingGapRaw: "0",
		PrincipalBeforeRaw: "500", PrincipalAfterRaw: "500", SurplusBeforeRaw: "0", SurplusAfterRaw: "0", NativeTxID: x.NativeTxID}
	tr := rnTestJSON(t, timing)
	component := riskFundedPairReadV7{Debtor: &d, Willing: &w, ActualTradingLossRaw: r.ActualTradingLossRaw, DebtorTradingPaidRaw: r.DebtorTradingPaidRaw, TradingDeficitAddedRaw: r.TradingDeficitAddedRaw,
		TradingCoveredRaw: r.TradingCoveredRaw, UnpaidFeeAddedRaw: r.UnpaidFeeAddedRaw, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, ActualPlanDigest: fp.OperationPlanSHA256, Timing: timing}
	fc := rnTestJSON(t, component)
	e.Funded = &RiskNativeFundedReadV7{OriginalBytes: fc, FundedPlanBytes: fr, FundedPlanSigner: "funded-signer", FundedPlanKey: fk, FundedPlanSignature: fs, WillingConsentBytes: wc, WillingConsentKey: wk,
		WillingConsentSignature: ws, TimingPostingBytes: tr}
	q.Funded = &RiskNativeFundedReadPinV7{OriginalSHA256: ownerModeDigestV3(fc), FundedPlanSHA256: ownerModeDigestV3(fr), FundedPlanSigner: e.Funded.FundedPlanSigner, FundedPlanKeySHA256: hex.EncodeToString(fk),
		FundedPlanSignatureSHA256: ownerModeDigestV3(fs), WillingConsentSHA256: fp.WillingConsentSHA256, WillingConsentKeySHA256: fp.WillingConsentKeySHA256, WillingConsentSignatureSHA256: fp.WillingConsentSignatureSHA256,
		TimingPostingSHA256: ownerModeDigestV3(tr), IndependentReadProofSHA256: rnTestHash("independent exact pair funding component"), ClearingFundingSHA256: fp.ClearingFundingSHA256,
		ClearingFundingRef: timing.FundingRef, ClearingFundedRaw: "500", OppositeFeePolicySHA256: willing.FeePolicySHA256}
	for _, row := range []struct{ kind, leg, sha string }{{"CASH", "DEBTOR", d.NativeCashPostingSHA256}, {"CASH", "WILLING", w.NativeCashPostingSHA256},
		{"LOT", "DEBTOR", d.NativeLotSliceSHA256}, {"LOT", "WILLING", w.NativeLotSliceSHA256}, {"FUNDED_COMPONENT", "FUNDED", q.Funded.OriginalSHA256}, {"ORDINARY_TIMING", "CLEARING", q.Funded.TimingPostingSHA256}} {
		post.Physical = append(post.Physical, riskDeferredPhysicalFactV7{r.EffectID, s.IncidentID, r.Kind, row.kind, row.leg, row.sha})
	}

	const namespace = "independent-protected-namespace"
	ns := rnTestHash(namespace)
	cpRoster := make([]riskDeferredCheckpointRosterV7, 0, 9)
	for _, sym := range paidStockSymbolsV7() {
		cpRoster = append(cpRoster, riskDeferredCheckpointRosterV7{sym, x.BeforeHead.CheckpointRef, rnTestHash(sym + " independently reviewed original manifest")})
	}
	e.Composition.CheckpointRosterOriginal = rnTestJSON(t, cpRoster)
	e.Composition.CheckpointRosterProofDigest = riskFixtureHexV7(t, rnTestHash("independent checkpoint roster proof"))
	q.CheckpointRosterSHA256, q.CheckpointRosterProofSHA256 = ownerModeDigestV3(e.Composition.CheckpointRosterOriginal), hex.EncodeToString(e.Composition.CheckpointRosterProofDigest)
	e.Composition.ApprovalOriginal = rnTestJSON(t, riskIncidentFundedCompositionApprovalV8{Version: 8, EffectID: r.EffectID, OperationPlanSHA256: pp.OriginalSHA256, FundedPlanSHA256: q.Funded.FundedPlanSHA256,
		CheckpointRosterSHA256: q.CheckpointRosterSHA256, CheckpointRosterProofSHA256: q.CheckpointRosterProofSHA256, PublicationRef: "original-not-active-publication-grant",
		PublicationSHA256: rnTestHash("actual grant bytes"), NamespaceRef: namespace, NamespaceSHA256: ns, ExpiresMS: x.BeforeHead.ExpiresMS})
	e.Composition.SignerRef = "composition-signer"
	e.Composition.KeyDigest, e.Composition.Signature = riskFixtureKeyAndSigV7(74, e.Composition.ApprovalOriginal)
	q.Composition = pin(e.Composition.SignerRef, e.Composition.ApprovalOriginal, e.Composition.KeyDigest, e.Composition.Signature)

	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{75}, 32))
	signer := OwnerFeeSignerPinV1{Ref: "paid-fee-original-signer", Key: key.Public().(ed25519.PublicKey)}
	p := RiskNativePaidFundedReviewPinV7{IndependentPaidReadProofSHA256: rnTestHash("independent SQL paid read"), IndependentTermProofSHA256: rnTestHash("independent original rate and referral facts"),
		IndependentSignerRosterProofSHA256: rnTestHash("independent complete role roster"), NamespaceRef: namespace, NamespaceSHA256: ns, FeeSigner: signer,
		Resolution: resolution, ReferralEvidenceRef: "actual-original-eligibility", ReferralEvidenceSHA256: rnTestHash("actual original enrollment eligibility")}
	p.ClearingOwnerID, p.IndependentClearingProofSHA256 = "separate-clearing", rnTestHash("independent original dedicated pool owner & funding")
	p.OriginalNamespaceExpiresMS, p.OriginalFeeAuthorityExpiresMS, p.OriginalEffectExpiresMS, p.OriginalMarkExpiresMS = pair.ExpiresMS, pair.ExpiresMS, pair.ExpiresMS, pair.ExpiresMS
	p.OriginalMarkObservedMS = pair.ObservedMS
	p.OtherAuthoritySigners = []RiskNativePaidFeeSignerPinV7{
		{"NAMESPACE", "namespace-role", rnTestHash("namespace independently admitted original key")},
		{"CHECKPOINT", "checkpoint-role", rnTestHash("checkpoint independently admitted original key")},
		{"MARK", "mark-role", rnTestHash("mark independently admitted original key")},
		{"CLEARING", "clearing-role", rnTestHash("clearing independently admitted original key")},
		{"EFFECT", q.Approval.SignerRef, q.Approval.KeySHA256},
		{"PAIRED", q.Operation.SignerRef, q.Operation.KeySHA256},
		{"FUNDED", q.Funded.FundedPlanSigner, q.Funded.FundedPlanKeySHA256},
		{"WILLING", "independent-willing-consent-ref", q.Funded.WillingConsentKeySHA256},
		{"COMPOSITION", q.Composition.SignerRef, q.Composition.KeySHA256},
	}

	rec := func(id string) OwnerFeeRecipientV1 {
		return OwnerFeeRecipientV1{RecipientID: id, CustodyRef: id + "-deposited-custody", CustodyVersion: 3,
			CustodySHA256: rnTestHash(id + " original before"), ApprovalRef: id + "-enrollment", ApprovalSHA256: rnTestHash(id + " original independently verified approval")}
	}
	terms := riskNativePaidFeeTermsV7{Version: 1, Scope: RiskNativePaidFeeScopeV7{Release: s, EffectID: r.EffectID, Kind: r.Kind, Leg: "DEBTOR", PayerID: d.Before.OwnerID, PayerLotID: d.Before.ID,
		CheckpointRef: x.BeforeHead.CheckpointRef, PlanSHA256: pp.OriginalSHA256, EffectApprovalSHA256: q.Approval.OriginalSHA256, FeePolicySHA256: x.BankruptcyFeePolicySHA256, SourceSHA256: x.BeforeHead.SourceSHA256,
		PayerLotVersion: d.Before.Version, SourceSequence: x.BeforeHead.SourceSequence}, SignerRef: signer.Ref, Resolution: p.Resolution, ReferralEvidenceRef: p.ReferralEvidenceRef, ReferralEvidenceSHA256: p.ReferralEvidenceSHA256,
		Treasury: rec("separate-treasury"), ObservedMS: x.BeforeHead.ObservedMS, ExpiresMS: x.BeforeHead.ExpiresMS}
	if resolution != "NONE_VERIFIED" {
		b := rec("separate-fee-beneficiary")
		terms.Beneficiary = &b
		terms.ShareRaw4, p.ShareRaw4 = 5000, 5000
	}
	read := riskNativePaidFeeReadbackV7{Version: 1, EffectID: r.EffectID, NativeTxID: x.NativeTxID, SignerRef: signer.Ref, KeySHA256: ownerModeDigestV3(signer.Key)}
	fix := paidFixtureV7{f, e, q, p, pre, post, read, terms, key, "5", "2"}
	fix.setTerms(t)
	credit := func(kind string, a OwnerFeeRecipientV1, n int) {
		b := a
		b.CustodyVersion++
		b.CustodySHA256 = rnTestHash(a.RecipientID + " original after")
		after := strconv.Itoa(40 + n)
		posting := riskNativePaidFeePostingV7{1, r.EffectID, "DEBTOR", kind, terms.Scope, fix.read.TermsSHA256, d.NativeCashPostingSHA256, a, b, "40", after, strconv.Itoa(n), x.NativeTxID}
		raw := rnTestJSON(t, posting)
		fix.read.Postings = append(fix.read.Postings, riskNativePaidFeeReadPostingV7{kind, raw, ownerModeDigestV3(raw)})
		fix.p.Recipients = append(fix.p.Recipients, RiskNativePaidFeeRecipientPinV7{kind, a, b, "40", after, rnTestHash("independent retained original recipient " + kind), terms.ExpiresMS})
	}
	if terms.Beneficiary != nil {
		credit(resolution, *terms.Beneficiary, 2)
		credit("TREASURY", terms.Treasury, 3)
	} else {
		credit("TREASURY", terms.Treasury, 5)
	}
	return fix
}

func paidStockSymbolsV7() []string {
	return []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
}
func (f *paidFixtureV7) setTerms(t *testing.T) {
	t.Helper()
	f.read.TermsOriginal = rnTestJSON(t, f.terms)
	f.read.TermsSHA256 = ownerModeDigestV3(f.read.TermsOriginal)
	f.read.Signature = ed25519.Sign(f.key, append([]byte(RiskNativePaidFeeTermsDomainV7), f.read.TermsOriginal...))
	f.p.TermsSHA256, f.p.SignatureSHA256 = f.read.TermsSHA256, ownerModeDigestV3(f.read.Signature)
}
func (f paidFixtureV7) review(t *testing.T, change func(*riskDeferredSourceV7, *riskDeferredSourceV7)) (RiskNativeVerifiedPaidFundedOriginalV7, error) {
	t.Helper()
	x, r := &f.f.facts[0], f.f.receipts[0]
	s := r.Scope
	f.post.Physical = append(f.post.Physical, riskDeferredPhysicalFactV7{r.EffectID, s.IncidentID, r.Kind, "PAID_FEE_TERMS", "DEBTOR", f.read.TermsSHA256})
	for _, row := range f.read.Postings {
		f.post.Physical = append(f.post.Physical, riskDeferredPhysicalFactV7{r.EffectID, s.IncidentID, r.Kind, "PAID_FEE_CREDIT", "DEBTOR:" + row.Kind, row.OriginalSHA256})
	}
	sort.Slice(f.post.Physical, func(i, j int) bool {
		a, b := f.post.Physical[i], f.post.Physical[j]
		if a.EffectID != b.EffectID {
			return a.EffectID < b.EffectID
		}
		if a.FactKind != b.FactKind {
			return a.FactKind < b.FactKind
		}
		return a.Leg < b.Leg
	})
	if change != nil {
		change(&f.pre, &f.post)
	}
	f.e.PreSource, f.e.PostSource = rnTestJSON(t, f.pre), rnTestJSON(t, f.post)
	x.AfterHead.SourceSHA256 = ownerModeDigestV3(f.e.PostSource)
	witness := riskDeferredWitnessV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, NativeTxID: x.NativeTxID}
	for _, sym := range paidStockSymbolsV7() {
		a, b := x.BeforeHead, x.AfterHead
		dispatch := int64(1)
		if sym != s.Symbol {
			a.SourceSHA256, b.SourceSHA256 = rnTestHash(sym+" original pre"), rnTestHash(sym+" original post")
			a.BookSHA256 = rnTestHash(sym + " original book")
			b.BookSHA256 = a.BookSHA256
			dispatch = 0
		}
		witness.Heads = append(witness.Heads, riskDeferredWitnessHeadV7{sym, a.WriterID, a.Generation, a.LeaseSHA256, a.CheckpointRef, a.SourceSequence, a.SourceSHA256, a.BookSequence, a.BookSHA256,
			b.SourceSequence, b.SourceSHA256, b.BookSequence, b.BookSHA256, 0, dispatch})
	}
	f.e.SourceWitness = rnTestJSON(t, witness)
	x.NativeSourceWitnessSHA256 = ownerModeDigestV3(f.e.SourceWitness)
	entries, ledger := f.f.inputs(t, 1)
	ent := &entries[0]
	f.e.OriginalReceipt, f.e.NativeFacts = ent.OriginalReceipt, ent.NativeFacts
	f.e.SameXIDWitness = rnTestJSON(t, riskIncidentSameXIDWitnessV7{r.EffectID, ent.Pin.OriginalReceiptSHA256, ent.Pin.NativeFactsSHA256, x.NativeSourceWitnessSHA256, x.NativeTxID})
	ent.Pin.SameXIDWitnessSHA256 = ownerModeDigestV3(f.e.SameXIDWitness)
	ledger.LedgerReceiptRosterSHA256 = ownerModeDigestV3(rnTestJSON(t, []riskNativeRosterEntryV1{{r.Sequence, r.EffectID, ent.Pin.OriginalReceiptSHA256, ent.Pin.NativeFactsSHA256, ent.Pin.SameXIDWitnessSHA256}}))
	f.q.Receipt = ent.Pin
	f.e.Outbox = rnTestJSON(t, riskDeferredOriginalEventV7{Version: 7, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol,
		Kind: r.Kind, DispatchNo: 1, GrantRef: "original-not-active-publication-grant", GrantGeneration: 1, OriginalReceiptSHA256: ent.Pin.OriginalReceiptSHA256, ActualSourceWitnessSHA256: x.NativeSourceWitnessSHA256,
		ActualPostSourceSHA256: x.AfterHead.SourceSHA256, ActualPostBookSHA256: x.AfterHead.BookSHA256, OriginalPlanSHA256: f.q.Operation.OriginalSHA256, OriginalCompositionSHA256: f.q.Composition.OriginalSHA256, NativeTxID: x.NativeTxID})
	f.p.OutboxOriginalSHA256 = ownerModeDigestV3(f.e.Outbox)
	funded, fp := *f.e.Funded, *f.q.Funded
	fp.OriginalReceiptSHA256, fp.SourceWitnessSHA256 = ent.Pin.OriginalReceiptSHA256, x.NativeSourceWitnessSHA256
	funded.OriginalReceiptDigest, funded.SourceWitnessDigest = riskFixtureHexV7(t, fp.OriginalReceiptSHA256), riskFixtureHexV7(t, fp.SourceWitnessSHA256)
	f.e.Funded, f.q.Funded = &funded, &fp
	f.read.OriginalReceiptSHA256, f.read.SourceWitnessSHA256 = fp.OriginalReceiptSHA256, fp.SourceWitnessSHA256
	paid := rnTestJSON(t, f.read)
	f.p.PaidReadSHA256 = ownerModeDigestV3(paid)
	if _, err := VerifyRiskNativeFundedOriginalV7(f.f.startRaw, entries, ledger, 0, funded, fp); err == nil {
		t.Fatal("legacy zero-only funded entry accepted paid original")
	}
	return VerifyRiskNativePaidFundedOriginalV7(f.f.startRaw, entries, ledger, 0, f.e, f.q, paid, f.p)
}
func TestRiskNativePaidFundedOriginalV7RetainedSplit(t *testing.T) {
	for _, resolution := range []string{"REFERRAL", "AFFILIATE", "NONE_VERIFIED"} {
		t.Run(resolution, func(t *testing.T) {
			f := newPaidFixtureV7(t, resolution)
			got, err := f.review(t, nil)
			paid, unpaid, b, treasury, ok := got.OriginalFeeCredits()
			wantB, wantT := "2", "3"
			if resolution == "NONE_VERIFIED" {
				wantB, wantT = "0", "5"
			}
			if err != nil || !ok || paid != f.paid || unpaid != f.unpaid || b != wantB || treasury != wantT {
				t.Fatalf("original funding split got %q %q %q %q: %v", paid, unpaid, b, treasury, err)
			}
		})
	}
}
func TestRiskNativePaidFundedOriginalV7Refusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*paidFixtureV7)
		source func(*riskDeferredSourceV7, *riskDeferredSourceV7)
	}{
		{"missing original recipient", func(f *paidFixtureV7) { f.p.Recipients[0].IndependentOriginalRecipientProofSHA256 = "" }, nil},
		{"same original referrer role key", func(f *paidFixtureV7) { f.p.OtherAuthoritySigners[0].KeySHA256 = f.read.KeySHA256 }, nil},
		{"same original settlement role ref", func(f *paidFixtureV7) {
			f.q.Approval.SignerRef = f.p.FeeSigner.Ref
			f.e.ApprovalSignerRef = f.p.FeeSigner.Ref
		}, nil},
		{"one atom posting diverted", func(f *paidFixtureV7) { f.p.Recipients[0].CreditedAfterRaw = "43" }, nil},
		{"previous fee recipient custody version", func(f *paidFixtureV7) { f.p.Recipients[0].Before.CustodyVersion-- }, nil},
		{"tampered native same-XID", func(f *paidFixtureV7) { f.read.NativeTxID = "902" }, nil},
		{"wrong pinned clearing owner", func(f *paidFixtureV7) { f.p.ClearingOwnerID = "wrong-owner" }, nil},
		{"omitted signer role", func(f *paidFixtureV7) { f.p.OtherAuthoritySigners = f.p.OtherAuthoritySigners[:8] }, nil},
		{"duplicate signer role", func(f *paidFixtureV7) { f.p.OtherAuthoritySigners[0].Role = "CHECKPOINT" }, nil},
		{"wrong original paired roster key", func(f *paidFixtureV7) { f.p.OtherAuthoritySigners[5].KeySHA256 = rnTestHash("valid but unrelated") }, nil},
		{"original recipient enrollment does not cover signed horizon", func(f *paidFixtureV7) { f.p.Recipients[0].OriginalEnrollmentExpiresMS-- }, nil},
		{"original terms predate independently observed mark", func(f *paidFixtureV7) { f.p.OriginalMarkObservedMS++ }, nil},
		{"original mark approval expires before signed terms", func(f *paidFixtureV7) { f.p.OriginalMarkExpiresMS = f.terms.ExpiresMS - 1 }, nil},
		{"wrong clearing original post digest", nil, func(_, post *riskDeferredSourceV7) {
			post.Clearing[0].CustodySHA256 = rnTestHash("another actual hash")
		}},
		{"other lot cash cannot change", nil, func(_, post *riskDeferredSourceV7) { post.Positions[2].EntryNotionalRaw = "2001" }},
		{"another earlier paid original cannot change", nil, func(_, post *riskDeferredSourceV7) {
			post.Physical[0].SHA256 = rnTestHash("same-transaction earlier fee mutation")
		}},
		{"unproven treasury-only remedy", func(f *paidFixtureV7) { f.p.ReferralEvidenceSHA256 = "" }, nil},
		{"missing exact fee credit", nil, func(_, p *riskDeferredSourceV7) {
			for i, row := range p.Physical {
				if row.EffectID != "EARLIER-LIQUIDATION-1" && row.FactKind == "PAID_FEE_CREDIT" {
					p.Physical = append(p.Physical[:i], p.Physical[i+1:]...)
					break
				}
			}
		}},
		{"misordered canonical current fee facts", nil, func(_, p *riskDeferredSourceV7) {
			at := []int{}
			for i, row := range p.Physical {
				if row.EffectID != "EARLIER-LIQUIDATION-1" && (row.FactKind == "PAID_FEE_CREDIT" || row.FactKind == "PAID_FEE_TERMS") {
					at = append(at, i)
				}
			}
			i, j := at[0], at[len(at)-1]
			p.Physical[i], p.Physical[j] = p.Physical[j], p.Physical[i]
		}},
		{"duplicate exact fee credit", nil, func(_, p *riskDeferredSourceV7) { p.Physical = append(p.Physical, p.Physical[len(p.Physical)-1]) }},
		{"forbidden payable physical", nil, func(_, p *riskDeferredSourceV7) {
			x := p.Physical[0]
			x.FactKind, x.Leg = "DEFERRED_PAYABLE", "beneficiary"
			p.Physical = append(p.Physical, x)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPaidFixtureV7(t, "REFERRAL")
			if tc.change != nil {
				tc.change(&f)
			}
			v, err := f.review(t, tc.source)
			if err == nil || v.valid {
				t.Fatal("invalid original paid evidence accepted")
			}
		})
	}
}
func TestRiskNativePaidFundedLegacyRosterAllowsUnrelated(t *testing.T) {
	src := riskDeferredSourceV7{Physical: []riskDeferredPhysicalFactV7{{EffectID: "older-effect", FactKind: "PAID_FEE_CREDIT"}}}
	if !riskNativeNoPaidEffectFactV7(src, "reviewed-effect") {
		t.Fatal("unrelated paid original masked")
	}
	for _, kind := range []string{"PAID_FEE_TERMS", "PAID_FEE_CREDIT"} {
		one := src
		one.Physical = append(one.Physical, riskDeferredPhysicalFactV7{EffectID: "reviewed-effect", FactKind: kind})
		if riskNativeNoPaidEffectFactV7(one, "reviewed-effect") {
			t.Fatal("zero path accepts unexpected same effect " + kind)
		}
	}
}
