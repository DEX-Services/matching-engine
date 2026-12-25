package futuresv2wallet

import "testing"

func cxCloseTrialV1(t *testing.T) (CrossPairedClosePlanV1, CrossPairedClosePinV1, CrossCustodyWitnessV1, CrossCustodyWitnessV1) {
	t.Helper()
	l := cxWitness(t, "STOCK_NINE", true)
	r := cxWitness(t, "STOCK_NINE", true)
	l.Scope.OwnerID = "long-owner"
	l.Scope.CustodyRef = "long-custody"
	l.Scope.FundingEvidenceRef = "long-funding"
	l.Scope.FundingEvidenceSHA256 = cxHash("long funding")
	l.Scope.CustodySourceSHA256 = cxHash("long source")
	l.CustodySHA256 = cxHash("long current custody")
	l.CompleteRosterSHA256 = cxHash("long actual roster")
	r.Scope.OwnerID = "short-owner"
	r.Scope.CustodyRef = "short-custody"
	r.Scope.FundingEvidenceRef = "short-funding"
	r.Scope.FundingEvidenceSHA256 = cxHash("short funding")
	r.Scope.CustodySourceSHA256 = cxHash("short source")
	r.CustodySHA256 = cxHash("short current custody")
	r.CompleteRosterSHA256 = cxHash("short actual roster")
	r.Lots[0].LotID = "short-cross-lot"
	r.Lots[0].OriginOrderID = "other-cross-order"
	r.Lots[0].Side = "SHORT"
	r.Lots[0].EntryNotionalRaw = "120000000"
	r.Lots[0].LotSHA256 = cxHash("short actual lot")
	r.Orders[0].OrderID = "short-isolated-order"
	r.Lots[1].LotID = "short-isolated-lot"
	p := CrossPairedClosePlanV1{Version: 1, Lane: "STOCK_NINE", ReleaseRef: l.Scope.ReleaseRef, ReleaseEpoch: l.Scope.ReleaseEpoch, Asset: "BI2XUSD", Symbol: "BTC-BI2XUSD", ActionRef: "close", EffectID: cxTradeEffectV1("close"), Kind: "PARTIAL_PAIRED_CLOSE", MakerSide: "LONG", MatchProofSHA256: cxHash("actual same-contract match"), PriceProofSHA256: cxHash("actual approved execution"), PriceBoundsSHA256: cxHash("actual bounded tick"),
		QuantityRaw: 50000000, ExecutionPriceRaw: 8000000000, PriceTickRaw: 1, PriceMinRaw: 1, PriceMaxRaw: 20000000000, ObservedMS: 99600, ExpiresMS: 100900,
		Long:     CrossPairedCloseLotV1{LotID: l.Lots[0].LotID, OwnerID: l.Scope.OwnerID, OwnerProofSHA256: cxHash("long owner consent"), OriginalLotSHA256: l.Lots[0].LotSHA256, FeePolicySHA256: cxHash("actual long zero fee"), FeeKind: "EXACT_ZERO", LotVersion: l.Lots[0].Version, CustodyVersion: l.Revision, LimitPriceRaw: 8000000000},
		Short:    CrossPairedCloseLotV1{LotID: r.Lots[0].LotID, OwnerID: r.Scope.OwnerID, OwnerProofSHA256: cxHash("short owner consent"), OriginalLotSHA256: r.Lots[0].LotSHA256, FeePolicySHA256: cxHash("actual short zero fee"), FeeKind: "EXACT_ZERO", LotVersion: r.Lots[0].Version, CustodyVersion: r.Revision, LimitPriceRaw: 9000000000},
		Clearing: CrossPairedClearingV1{Ref: "clearing", OwnerID: "pool-owner", CustodySHA256: cxHash("actual clearing"), FundingEvidenceRef: "pool-funding", FundingEvidenceSHA256: cxHash("pool actual funding"), ApprovalRef: "pool-approval", ApprovalSHA256: cxHash("actual clearing approval"), Version: 3, FundedRaw: "50000000", PrincipalRaw: "50000000", SurplusRaw: "5000000"}}
	pin := CrossPairedClosePinV1{IndependentPlanProofSHA256: cxHash("actual approved close plan proof"), MatchProofSHA256: p.MatchProofSHA256, PriceProofSHA256: p.PriceProofSHA256, PriceBoundsSHA256: p.PriceBoundsSHA256, LongOwnerProofSHA256: p.Long.OwnerProofSHA256, ShortOwnerProofSHA256: p.Short.OwnerProofSHA256, LongFeePolicySHA256: p.Long.FeePolicySHA256, ShortFeePolicySHA256: p.Short.FeePolicySHA256, ClearingProofSHA256: cxHash("actual current clearing proof"), Clearing: p.Clearing, DecisionMS: crossNowTestV1, ExpiresMS: 101000}
	return p, pin, l, r
}
func cxCloseCalcV1(t *testing.T, p CrossPairedClosePlanV1, pin CrossPairedClosePinV1, l, r CrossCustodyWitnessV1) (CrossPairedCloseAtomsV1, error) {
	t.Helper()
	raw := cxJSON(t, p)
	a, b := cxJSON(t, l), cxJSON(t, r)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	return CalculateCrossPairedCloseV1(raw, a, b, cxPin(l, a), cxPin(r, b), pin)
}
func TestCrossPairedCloseActualFreeCashAndClearing(t *testing.T) {
	p, pin, l, r := cxCloseTrialV1(t)
	got, err := cxCloseCalcV1(t, p, pin, l, r)
	if err != nil || got.Long.RealizedPnLRaw != "-10000000" || got.Short.RealizedPnLRaw != "20000000" || got.Long.RiskReleasedRaw != 5000000 || got.Long.PositionFeeReleasedRaw != 1000000 || got.Long.AfterTotalRaw != "40000000" || got.Long.AfterHeldRaw != "23000000" || got.Short.AfterTotalRaw != "70000000" || got.Short.AfterHeldRaw != "23000000" || got.OrdinaryTimingNetRaw != "10000000" || got.ClearingPrincipalAfterRaw != "45000000" || got.ClearingSurplusAfterRaw != "0" {
		t.Fatal(got, err)
	}
	// Actual prefree 4,999,999 plus released risk5m =9,999,999, one
	// atom insufficient despite the fee release making total>=held after.
	l.TotalRaw = "33999999"
	if _, e := cxCloseCalcV1(t, p, pin, l, r); e == nil {
		t.Fatal("borrowed released fee or unrelated held cash")
	}
}
func TestCrossPairedCloseExactClearingOneAtomAndFeeScope(t *testing.T) {
	p, pin, l, r := cxCloseTrialV1(t)
	p.Clearing.PrincipalRaw = "9999999"
	p.Clearing.SurplusRaw = "0"
	pin.Clearing = p.Clearing
	if _, e := cxCloseCalcV1(t, p, pin, l, r); e == nil {
		t.Fatal("one atom clearing shortage")
	}
	p, pin, l, r = cxCloseTrialV1(t)
	p.Long.TakerRateRaw8 = 1
	if _, e := cxCloseCalcV1(t, p, pin, l, r); e == nil {
		t.Fatal("fee-bearing close silently used zero fee")
	}
	p, pin, l, r = cxCloseTrialV1(t)
	r.Scope.FundingEvidenceRef = l.Scope.FundingEvidenceRef
	if _, e := cxCloseCalcV1(t, p, pin, l, r); e == nil {
		t.Fatal("shared funding custody")
	}
}
func TestCrossPairedCloseFinalResidueAndTimingSurplus(t *testing.T) {
	p, pin, l, r := cxCloseTrialV1(t)
	p.Kind = "WHOLE_PAIRED_CLOSE"
	p.QuantityRaw = l.Lots[0].QtyRaw
	r.Lots[0].EntryNotionalRaw = "95000000"
	got, err := cxCloseCalcV1(t, p, pin, l, r)
	if err != nil || got.Long.AfterQtyRaw != 0 || got.Long.AfterEntryRaw != "0" || got.Long.RiskReleasedRaw != 10000000 || got.Long.PositionFeeReleasedRaw != 2000000 || got.Long.RealizedPnLRaw != "-20000000" || got.Short.RealizedPnLRaw != "15000000" || got.OrdinaryTimingNetRaw != "-5000000" || got.ClearingPrincipalAfterRaw != "50000000" || got.ClearingSurplusAfterRaw != "10000000" {
		t.Fatal(got, err)
	}
}
