package futuresv2wallet

import "testing"

func rnTerminalFixtureV1(t *testing.T, n int) ([]byte, []byte, []byte, []RiskNativeEffectInputV1, RiskNativeLedgerPinV1, RiskLiquidationCompletePlanV1, RiskLiquidationCompletePinV1) {
	f := rnTrial(t)
	entries, lp := f.inputs(t, n)
	var v rnVerifiedStateV1
	out, e := verifyRiskNativeIncidentLedgerStateV1(f.startRaw, entries, lp, &v)
	if e != nil {
		t.Fatal(e)
	}
	roster := []RiskLiquidationPriorOriginalV1{}
	funded := []string{}
	for j, x := range entries {
		r := f.receipts[j]
		h := rnTestHash(r.EffectID + " actual funded original")
		funded = append(funded, h)
		roster = append(roster, RiskLiquidationPriorOriginalV1{r.Sequence, r.EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256, h, r.QuantityRaw, r.ExecutionPriceRaw, r.RemainingBeforeRaw, r.RemainingAfterRaw})
	}
	rr := rnTestJSON(t, roster)
	pin := RiskLiquidationCompletePinV1{IndependentMarkerProofSHA256: rnTestHash("independent actual terminal marker"), IndependentEffectApprovalSHA256: rnTestHash("approved exact non-economic marker"), TerminalMatchingProofSHA256: rnTestHash("actual matching terminal proof"), MatchingOriginalSHA256: rnTestHash("actual original matching result"), AttemptRosterSHA256: rnTestHash("actual bounded matching attempt roster"), CurrentCheckpointProofSHA256: rnTestHash("actual current checkpoint"), CurrentDebtorProofSHA256: rnTestHash("actual current debtor"), CurrentIndependentLedgerProofSHA256: lp.CurrentIndependentLedgerProofSHA256, PriorRosterSHA256: ownerModeDigestV3(rr), ActualFundedOriginalSHA256: funded, DecisionMS: 100010, ExpiresMS: 101000}
	p := RiskLiquidationCompletePlanV1{Version: 1, Scope: f.start.Scope, Head: rnTestHead(f.start.Scope, int64(n+1)), EffectID: "independent-liquidation-terminal", IndependentEffectApprovalSHA256: pin.IndependentEffectApprovalSHA256, StartSHA256: lp.Start.OriginalStartSHA256, PriorRosterSHA256: pin.PriorRosterSHA256, IndependentLedgerProofSHA256: lp.CurrentIndependentLedgerProofSHA256, CurrentDebtor: v.state.debtor, RemainingQtyRaw: v.state.remaining, PriorSequence: int64(n), PriorDeficitRaw: out.TradingDeficitRaw, PriorUnpaidFeeRaw: out.UnpaidFeeRaw, TerminalReason: "APPROVED_MATCHING_TERMINAL_WITH_REMAINDER", MatchingRunRef: "actual-terminal-matching-run", TerminalMatchingProofSHA256: pin.TerminalMatchingProofSHA256, MatchingOriginalSHA256: pin.MatchingOriginalSHA256, AttemptRosterSHA256: pin.AttemptRosterSHA256, ObservedMS: 100009, ExpiresMS: 101000}
	raw := rnTestJSON(t, p)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	return raw, rr, f.startRaw, entries, lp, p, pin
}
func TestRiskLiquidationCompleteRequiresActualIndependentTerminalProof(t *testing.T) {
	raw, rr, start, entries, lp, p, pin := rnTerminalFixtureV1(t, 0)
	z, e := VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, pin)
	if e != nil || z.RemainingQtyRaw != p.CurrentDebtor.QtyRaw || z.PriorSequence != 0 {
		t.Fatal(z, e)
	}
	bad := pin
	bad.TerminalMatchingProofSHA256 = ""
	if _, e = VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, bad); e == nil {
		t.Fatal("empty history inferred no liquidity")
	}
	p.TerminalReason = "FULL_QUANTITY_COMMITTED"
	raw = rnTestJSON(t, p)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	if _, e = VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, pin); e == nil {
		t.Fatal("nonzero remainder marked fully committed")
	}
}
func TestRiskLiquidationCompleteExactActualPriorOriginalAndNoReplay(t *testing.T) {
	raw, rr, start, entries, lp, p, pin := rnTerminalFixtureV1(t, 1)
	out, e := VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, pin)
	if e != nil || out.PriorSequence != 1 || out.RemainingQtyRaw != p.RemainingQtyRaw {
		t.Fatal(out, e)
	}
	bad := pin
	bad.ActualFundedOriginalSHA256 = []string{rnTestHash("different original")}
	if _, e = VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, bad); e == nil {
		t.Fatal("contradictory actual funded original")
	}
	p.Head.BookSHA256 = rnTestHash("same sequence fork")
	raw = rnTestJSON(t, p)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	if _, e = VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, pin); e == nil {
		t.Fatal("same Book sequence fork")
	}
	raw, rr, start, entries, lp, _, pin = rnTerminalFixtureV1(t, 2)
	if _, e = VerifyRiskLiquidationCompletePlanV1(raw, rr, start, entries, lp, pin); e == nil {
		t.Fatal("second completion/replayed marker")
	}
}
