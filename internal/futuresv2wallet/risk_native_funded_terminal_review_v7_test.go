package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func riskFixtureKeyAndSigV7(n byte, raw []byte) ([]byte, []byte) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
	d := sha256.Sum256(k.Public().(ed25519.PublicKey))
	// Synthetic only, not a proposed native signing domain.
	return d[:], ed25519.Sign(k, append([]byte("synthetic independently authenticated test input\n"), raw...))
}
func riskFixtureHexV7(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestRiskNativeFundedTerminalReviewV7(t *testing.T) {
	f := rnTrial(t)
	// Accepted zero-NEW-deficit funded path: actual loss350, actual
	// loss-bearing debtor debit350, independent willing credit350. No
	// fee recipient and no temporary insolvency subsidy.
	f.start.EffectiveBankruptcyRateRaw8 = 0
	f.startRaw = rnTestJSON(t, f.start)
	debtor := rnTestReduce(f.start.Debtor, 7, 350, 14, "1400", "600", "650", "156", "350", "0", "0", "0", "0")
	willingLot := rnTestLot(f.start.Scope, "willing-lot", "willing", "SHORT", 8, 400, 16, "1600", "1000", "416")
	willing := rnTestReduce(willingLot, 7, 350, 14, "1400", "200", "1350", "52", "0", "350", "0", "0", "0")
	f.facts[0].Debtor = &debtor
	f.facts[0].EffectiveBankruptcyRateRaw8 = 0
	r := &f.receipts[0]
	r.ExecutionPriceRaw = 1500000000000
	r.ActualTradingLossRaw = "350"
	r.DebtorTradingPaidRaw = "350"
	r.TradingDeficitAddedRaw = "0"
	r.DeficitAfterRaw = "0"
	r.UnpaidFeeAddedRaw = "0"
	r.UnpaidFeeAfterRaw = "0"
	entries, ledger := f.inputs(t, 1)
	priorActual, e := VerifyRiskNativeMatcherActualV7(f.startRaw, entries, ledger)
	if e != nil {
		t.Fatal("actual original fully funded fixture", e)
	}
	d, u, ok := priorActual.ActualDeficit()
	if !ok || d != "0" || u != "0" {
		t.Fatal("invented deficit or fee")
	}
	consentDoc := riskFundedWillingConsentV7{Version: 1, EffectID: r.EffectID, OperationPlanSHA256: rnTestHash("actual paired operation"), Scope: r.Scope, Head: f.facts[0].BeforeHead, OwnerID: willing.Before.OwnerID, LotID: willing.Before.ID, Before: willing.Before, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, FeeClass: "EXPLICIT_ZERO", FeePolicySHA256: rnTestHash("actual exact opposite zero fee policy"), ExpiresMS: 101000}
	consent := rnTestJSON(t, consentDoc)
	wk, ws := riskFixtureKeyAndSigV7(1, consent)
	plan := riskFundedPlanReadV7{Version: 1, EffectID: r.EffectID, Kind: r.Kind, OperationPlanSHA256: rnTestHash("actual paired operation"), ClearingRef: "timing-custody", ClearingApprovalRef: "timing-approval", ClearingApprovalSHA256: rnTestHash("actual independent timing approval"), ClearingBeforeSHA256: rnTestHash("before clearing"), ClearingFundingSHA256: rnTestHash("separately funded clearing"), ClearingVersion: 1, CoverageAmountRaw: "0", WillingOwner: willing.Before.OwnerID, WillingLot: willing.Before.ID, WillingConsentSHA256: ownerModeDigestV3(consent), WillingConsentKeySHA256: hex.EncodeToString(wk), WillingConsentSignatureSHA256: ownerModeDigestV3(ws), ExpiresMS: 101000}
	pr := rnTestJSON(t, plan)
	key, sig := riskFixtureKeyAndSigV7(2, pr)
	timing := riskFundedTimingReadV7{Version: 1, EffectID: r.EffectID, Lane: r.Scope.Lane, ReleaseRef: r.Scope.ReleaseRef, ReleaseEpoch: r.Scope.ReleaseEpoch, Symbol: r.Scope.Symbol, CustodyRef: plan.ClearingRef, FundingRef: "actual-timing-funding", FundingSHA256: plan.ClearingFundingSHA256, ApprovalSHA256: plan.ClearingApprovalSHA256, BeforeVersion: 1, AfterVersion: 2, BeforeSHA256: plan.ClearingBeforeSHA256, AfterSHA256: rnTestHash("after clearing"), ActualLossRaw: "350", ActualPaidRaw: "350", ActualOppositeCreditRaw: "350", OrdinaryTimingGapRaw: "0", PrincipalBeforeRaw: "500", PrincipalAfterRaw: "500", SurplusBeforeRaw: "0", SurplusAfterRaw: "0", NativeTxID: f.facts[0].NativeTxID}
	tb := rnTestJSON(t, timing)
	c := riskFundedPairReadV7{Debtor: &debtor, Willing: &willing, ActualTradingLossRaw: r.ActualTradingLossRaw, DebtorTradingPaidRaw: r.DebtorTradingPaidRaw, TradingDeficitAddedRaw: r.TradingDeficitAddedRaw, TradingCoveredRaw: r.TradingCoveredRaw, UnpaidFeeAddedRaw: r.UnpaidFeeAddedRaw, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, ActualPlanDigest: plan.OperationPlanSHA256, Timing: timing}
	cb := rnTestJSON(t, c)
	read := RiskNativeFundedReadV7{OriginalBytes: cb, FundedPlanBytes: pr, FundedPlanSigner: "fixture-funded-signer", FundedPlanKey: key, FundedPlanSignature: sig, WillingConsentBytes: consent, WillingConsentKey: wk, WillingConsentSignature: ws, TimingPostingBytes: tb, OriginalReceiptDigest: riskFixtureHexV7(t, entries[0].Pin.OriginalReceiptSHA256), SourceWitnessDigest: riskFixtureHexV7(t, f.facts[0].NativeSourceWitnessSHA256)}
	fp := RiskNativeFundedReadPinV7{OriginalSHA256: ownerModeDigestV3(cb), FundedPlanSHA256: ownerModeDigestV3(pr), FundedPlanSigner: read.FundedPlanSigner, FundedPlanKeySHA256: hex.EncodeToString(key), FundedPlanSignatureSHA256: ownerModeDigestV3(sig), WillingConsentSHA256: plan.WillingConsentSHA256, WillingConsentKeySHA256: plan.WillingConsentKeySHA256, WillingConsentSignatureSHA256: plan.WillingConsentSignatureSHA256, TimingPostingSHA256: ownerModeDigestV3(tb), OriginalReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: f.facts[0].NativeSourceWitnessSHA256, IndependentReadProofSHA256: rnTestHash("actual independently authenticated funded read"), ClearingFundingSHA256: plan.ClearingFundingSHA256, ClearingFundingRef: timing.FundingRef, ClearingFundedRaw: "500", OppositeFeePolicySHA256: consentDoc.FeePolicySHA256}
	funded, e := VerifyRiskNativeFundedOriginalV7(f.startRaw, entries, ledger, 0, read, fp)
	if e != nil || !funded.valid {
		t.Fatal("actual funded component", e)
	}
	// Signed input digest alone cannot make a mismatch in actual timing
	// cash or ordinary loss into a valid original.
	bad := read
	badC := c
	badC.Timing.PrincipalAfterRaw = "499"
	bad.OriginalBytes = rnTestJSON(t, badC)
	bp := fp
	bp.OriginalSHA256 = ownerModeDigestV3(bad.OriginalBytes)
	if _, e = VerifyRiskNativeFundedOriginalV7(f.startRaw, entries, ledger, 0, bad, bp); e == nil {
		t.Fatal("one atom timing mismatch")
	}
	// Independently re-pin altered actual originals, not only corrupt a hash.
	checkWilling := func(label string, leg RiskNativeReductionV1, original any) {
		t.Helper()
		alt := read
		altPin := fp
		altConsent := rnTestJSON(t, original)
		altKey, altSig := riskFixtureKeyAndSigV7(1, altConsent)
		altPlan := plan
		altPlan.WillingOwner, altPlan.WillingLot = leg.Before.OwnerID, leg.Before.ID
		altPlan.WillingConsentSHA256, altPlan.WillingConsentKeySHA256, altPlan.WillingConsentSignatureSHA256 = ownerModeDigestV3(altConsent), hex.EncodeToString(altKey), ownerModeDigestV3(altSig)
		alt.FundedPlanBytes = rnTestJSON(t, altPlan)
		alt.FundedPlanKey, alt.FundedPlanSignature = riskFixtureKeyAndSigV7(2, alt.FundedPlanBytes)
		alt.WillingConsentBytes, alt.WillingConsentKey, alt.WillingConsentSignature = altConsent, altKey, altSig
		altComponent := c
		altComponent.Willing = &leg
		alt.OriginalBytes = rnTestJSON(t, altComponent)
		altPin.OriginalSHA256, altPin.FundedPlanSHA256, altPin.FundedPlanKeySHA256, altPin.FundedPlanSignatureSHA256 = ownerModeDigestV3(alt.OriginalBytes), ownerModeDigestV3(alt.FundedPlanBytes), hex.EncodeToString(alt.FundedPlanKey), ownerModeDigestV3(alt.FundedPlanSignature)
		altPin.WillingConsentSHA256, altPin.WillingConsentKeySHA256, altPin.WillingConsentSignatureSHA256 = altPlan.WillingConsentSHA256, altPlan.WillingConsentKeySHA256, altPlan.WillingConsentSignatureSHA256
		if _, e := VerifyRiskNativeFundedOriginalV7(f.startRaw, entries, ledger, 0, alt, altPin); e == nil {
			t.Fatal(label)
		}
	}
	member := rnTestReduce(f.start.Starts[0].Lot, 7, 350, 14, "1400", "200", "1350", "52", "0", "350", "0", "0", "0")
	memberConsent := consentDoc
	memberConsent.OwnerID, memberConsent.LotID, memberConsent.Before = member.Before.OwnerID, member.Before.ID, member.Before
	checkWilling("immutable start member cannot volunteer", member, memberConsent)
	checkWilling("unknown consent schema", willing, map[string]any{"testOnly": true})
	wrongPrice := consentDoc
	wrongPrice.ExecutionPriceRaw++
	checkWilling("wrong actual consent price", willing, wrongPrice)
	wrongHead := consentDoc
	wrongHead.Head = rnTestHead(r.Scope, 3)
	checkWilling("wrong actual consent current head", willing, wrongHead)
	roster := rnTestJSON(t, []RiskLiquidationPriorOriginalV1{{Sequence: r.Sequence, EffectID: r.EffectID, OriginalReceiptSHA256: entries[0].Pin.OriginalReceiptSHA256, NativeFactsSHA256: entries[0].Pin.NativeFactsSHA256, SameXIDWitnessSHA256: entries[0].Pin.SameXIDWitnessSHA256, FundedOriginalSHA256: funded.originalSHA, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, RemainingBeforeRaw: r.RemainingBeforeRaw, RemainingAfterRaw: r.RemainingAfterRaw}})
	matching := rnTestJSON(t, map[string]any{"testOnly": "actual terminal matching original"})
	attempts := rnTestJSON(t, []string{"actual attempt"})
	mp := RiskLiquidationCompletePlanV1{Version: 1, Scope: f.start.Scope, Head: rnTestHead(f.start.Scope, 2), EffectID: "actual-terminal", IndependentEffectApprovalSHA256: rnTestHash("actual marker approval"), StartSHA256: ledger.Start.OriginalStartSHA256, PriorRosterSHA256: ownerModeDigestV3(roster), IndependentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, CurrentDebtor: debtor.After, RemainingQtyRaw: 3, PriorSequence: 1, PriorDeficitRaw: "0", PriorUnpaidFeeRaw: "0", TerminalReason: "APPROVED_MATCHING_TERMINAL_WITH_REMAINDER", MatchingRunRef: "actual-run", MatchingOriginalSHA256: ownerModeDigestV3(matching), AttemptRosterSHA256: ownerModeDigestV3(attempts), ObservedMS: 100009, ExpiresMS: 101000}
	proof := riskNativeTerminalProofV7{Version: 1, Scope: mp.Scope, Head: mp.Head, EffectID: mp.EffectID, MatchingRunRef: mp.MatchingRunRef, TerminalReason: mp.TerminalReason, RemainingQtyRaw: mp.RemainingQtyRaw, PriorSequence: mp.PriorSequence, PriorRosterSHA256: mp.PriorRosterSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, ExpiresMS: mp.ExpiresMS}
	proofRaw := rnTestJSON(t, proof)
	mp.TerminalMatchingProofSHA256 = ownerModeDigestV3(proofRaw)
	markerPlan := rnTestJSON(t, mp)
	mpp := RiskLiquidationCompletePinV1{OriginalPlanSHA256: ownerModeDigestV3(markerPlan), IndependentMarkerProofSHA256: rnTestHash("actual independent marker plan"), IndependentEffectApprovalSHA256: mp.IndependentEffectApprovalSHA256, TerminalMatchingProofSHA256: mp.TerminalMatchingProofSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, CurrentCheckpointProofSHA256: rnTestHash("current independent checkpoint"), CurrentDebtorProofSHA256: rnTestHash("current native debtor"), CurrentIndependentLedgerProofSHA256: ledger.CurrentIndependentLedgerProofSHA256, PriorRosterSHA256: mp.PriorRosterSHA256, ActualFundedOriginalSHA256: []string{funded.originalSHA}, DecisionMS: 100010, ExpiresMS: 101000}
	review, e := ReviewRiskNativeMatcherTerminalV7(markerPlan, roster, f.startRaw, entries, ledger, []RiskNativeVerifiedFundedOriginalV7{funded}, mpp, 100010)
	if e != nil || review.actual.incident.LiquidationCompletionSHA256 != "" {
		t.Fatal("prospective terminal or premature completion", e)
	}
	if _, e = ReviewRiskNativeMatcherTerminalV7(markerPlan, roster, f.startRaw, entries, ledger, []RiskNativeVerifiedFundedOriginalV7{{}}, mpp, 100010); e == nil {
		t.Fatal("missing prior physical funded original")
	}
	// Exact separate original terminal marker and actual committed native
	// zero-effect receipt. The prospective marker did not update ledger.
	mr := &f.receipts[1]
	mr.EffectID = mp.EffectID
	mr.DecisionMS = 100011
	mr.DeficitBeforeRaw = "0"
	mr.DeficitAfterRaw = "0"
	mr.UnpaidFeeBeforeRaw = "0"
	mr.UnpaidFeeAfterRaw = "0"
	mf := &f.facts[1]
	mf.EffectID = mp.EffectID
	mf.BeforeHead = mp.Head
	mf.IndependentSettlementApprovalSHA256 = mp.IndependentEffectApprovalSHA256
	mf.LiquidationCompletionProofSHA256 = mp.TerminalMatchingProofSHA256
	all, next := f.inputs(t, 2)
	next.ActualLedgerSHA256 = rnTestHash("new actual original ledger")
	next.CurrentIndependentLedgerProofSHA256 = rnTestHash("new current independent ledger proof")
	dbsha := ownerModeDigestV3(rnTestJSON(t, mp.CurrentDebtor))
	marker := riskNativeTerminalMarkerV7{Version: 1, EffectID: mp.EffectID, IncidentID: mp.Scope.IncidentID, MarkerPlanSHA256: mpp.OriginalPlanSHA256, TerminalMatchingProofSHA256: mp.TerminalMatchingProofSHA256, MatchingOriginalSHA256: mp.MatchingOriginalSHA256, AttemptRosterSHA256: mp.AttemptRosterSHA256, PriorRosterSHA256: mp.PriorRosterSHA256, PriorSequence: 1, RemainingQtyRaw: 3, PriorDeficitRaw: "0", PriorUnpaidFeeRaw: "0", PriorCoverageRaw: "0", CurrentDebtorSHA256: dbsha, TerminalReason: mp.TerminalReason, NativeTxID: mf.NativeTxID}
	markerRaw := rnTestJSON(t, marker)
	mk, ms := riskFixtureKeyAndSigV7(3, markerPlan)
	tk, ts := riskFixtureKeyAndSigV7(4, proofRaw)
	tr := RiskNativeTerminalOriginalReadV7{MarkerOriginal: markerRaw, MarkerPlan: markerPlan, MarkerKey: mk, MarkerSignature: ms, TerminalProof: proofRaw, TerminalSignerRef: "fixture-terminal-signer", TerminalKey: tk, TerminalSignature: ts, MatchingOriginal: matching, AttemptRoster: attempts, PriorRoster: roster, ReceiptDigest: riskFixtureHexV7(t, all[1].Pin.OriginalReceiptSHA256), SourceWitnessDigest: riskFixtureHexV7(t, mf.NativeSourceWitnessSHA256)}
	tp := RiskNativeTerminalOriginalPinV7{MarkerOriginalSHA256: ownerModeDigestV3(markerRaw), MarkerKeySHA256: hex.EncodeToString(mk), MarkerSignatureSHA256: ownerModeDigestV3(ms), TerminalSignerRef: tr.TerminalSignerRef, TerminalKeySHA256: hex.EncodeToString(tk), TerminalSignatureSHA256: ownerModeDigestV3(ts), ReceiptSHA256: all[1].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: mf.NativeSourceWitnessSHA256, CurrentDebtorSHA256: dbsha, IndependentReadProofSHA256: rnTestHash("actual independently authenticated marker original")}
	actual, e := VerifyRiskNativeMatcherTerminalOriginalV7(review, f.startRaw, all, next, tr, tp)
	if e != nil || actual.incident.LiquidationCompletionSHA256 != all[1].Pin.OriginalReceiptSHA256 || actual.incident.RemainingQtyRaw != 3 {
		t.Fatal("verified terminal actual receipt", e)
	}
	marker.RemainingQtyRaw++
	tr.MarkerOriginal = rnTestJSON(t, marker)
	tp.MarkerOriginalSHA256 = ownerModeDigestV3(tr.MarkerOriginal)
	if _, e = VerifyRiskNativeMatcherTerminalOriginalV7(review, f.startRaw, all, next, tr, tp); e == nil {
		t.Fatal("one atom wrong terminal residual")
	}
}
