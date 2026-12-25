package futuresv2wallet

// Prospective independently verified actual liquidation terminal marker.
// This never declares no liquidity from Book contents, places an order,
// consumes ADL quantity, grants permission or creates a native receipt.
import (
	"bytes"
	"errors"
)

var ErrRiskLiquidationCompleteV1 = errors.New("actual independently verified terminal liquidation matching evidence unavailable")

type RiskLiquidationPriorOriginalV1 struct {
	Sequence                                                                                       int64
	EffectID, OriginalReceiptSHA256, NativeFactsSHA256, SameXIDWitnessSHA256, FundedOriginalSHA256 string
	QuantityRaw, ExecutionPriceRaw, RemainingBeforeRaw, RemainingAfterRaw                          int64
}
type RiskLiquidationCompletePlanV1 struct {
	Version                                                                                                  int
	Scope                                                                                                    RiskNativeScopeV1
	Head                                                                                                     RiskNativeHeadV1
	EffectID, IndependentEffectApprovalSHA256, StartSHA256, PriorRosterSHA256, IndependentLedgerProofSHA256  string
	CurrentDebtor                                                                                            RiskNativeLotV1
	RemainingQtyRaw, PriorSequence                                                                           int64
	PriorDeficitRaw, PriorUnpaidFeeRaw                                                                       string
	TerminalReason, MatchingRunRef, TerminalMatchingProofSHA256, MatchingOriginalSHA256, AttemptRosterSHA256 string
	ObservedMS, ExpiresMS                                                                                    int64
}
type RiskLiquidationCompletePinV1 struct {
	// Authenticated independently verified exact original marker, actual
	// terminal matching result/proof, complete actual prior native receipts
	// and separately verified current Book/source/mark/debtor.
	OriginalPlanSHA256, IndependentMarkerProofSHA256, IndependentEffectApprovalSHA256, TerminalMatchingProofSHA256, MatchingOriginalSHA256, AttemptRosterSHA256 string
	CurrentCheckpointProofSHA256, CurrentDebtorProofSHA256, CurrentIndependentLedgerProofSHA256, PriorRosterSHA256                                              string
	// Each pin refers to actual independently verified funded physical
	// original and receipt/source/outbox. It is not a calculated score.
	ActualFundedOriginalSHA256 []string
	DecisionMS, ExpiresMS      int64
}

func VerifyRiskLiquidationCompletePlanV1(raw, priorRosterRaw, startRaw []byte, entries []RiskNativeEffectInputV1, ledgerPin RiskNativeLedgerPinV1, pin RiskLiquidationCompletePinV1) (RiskLiquidationCompletePlanV1, error) {
	var z RiskLiquidationCompletePlanV1
	fail := ErrRiskLiquidationCompleteV1
	if len(raw) == 0 || len(raw) > 32768 || len(priorRosterRaw) == 0 || len(priorRosterRaw) > riskNativeDocV1 || len(startRaw) == 0 || len(startRaw) > riskNativeDocV1 || len(entries) > riskNativeEffectsV1 || len(pin.ActualFundedOriginalSHA256) != len(entries) {
		return z, fail
	}
	budget := int64(len(raw) + len(priorRosterRaw) + len(startRaw))
	for _, v := range entries {
		if len(v.OriginalReceipt) == 0 || len(v.OriginalReceipt) > 32768 || len(v.NativeFacts) == 0 || len(v.NativeFacts) > 65536 || len(v.CurrentRank) > riskNativeDocV1 {
			return z, fail
		}
		budget += int64(len(v.OriginalReceipt) + len(v.NativeFacts) + len(v.CurrentRank))
		if budget > 64<<20 {
			return z, fail
		}
	}
	raw = bytes.Clone(raw)
	priorRosterRaw = bytes.Clone(priorRosterRaw)
	startRaw = bytes.Clone(startRaw)
	owned := make([]RiskNativeEffectInputV1, len(entries))
	for j, v := range entries {
		owned[j] = RiskNativeEffectInputV1{bytes.Clone(v.OriginalReceipt), bytes.Clone(v.NativeFacts), bytes.Clone(v.CurrentRank), v.Pin}
	}
	funded := append([]string(nil), pin.ActualFundedOriginalSHA256...)
	var p RiskLiquidationCompletePlanV1
	var roster []RiskLiquidationPriorOriginalV1
	if !rnDecodeV1(raw, &p, 32768) || !rnDecodeV1(priorRosterRaw, &roster, riskNativeDocV1) || roster == nil || len(roster) != len(owned) || p.Version != 1 ||
		!ownerModeIDsV3(p.EffectID, p.MatchingRunRef) || !ownerModeDigestsV3(pin.OriginalPlanSHA256, pin.IndependentMarkerProofSHA256, pin.IndependentEffectApprovalSHA256, pin.TerminalMatchingProofSHA256, pin.MatchingOriginalSHA256, pin.AttemptRosterSHA256, pin.CurrentCheckpointProofSHA256, pin.CurrentDebtorProofSHA256, pin.CurrentIndependentLedgerProofSHA256, pin.PriorRosterSHA256) ||
		ownerModeDigestV3(raw) != pin.OriginalPlanSHA256 || ownerModeDigestV3(priorRosterRaw) != pin.PriorRosterSHA256 || p.PriorRosterSHA256 != pin.PriorRosterSHA256 ||
		p.IndependentEffectApprovalSHA256 != pin.IndependentEffectApprovalSHA256 || p.TerminalMatchingProofSHA256 != pin.TerminalMatchingProofSHA256 || p.MatchingOriginalSHA256 != pin.MatchingOriginalSHA256 || p.AttemptRosterSHA256 != pin.AttemptRosterSHA256 ||
		p.IndependentLedgerProofSHA256 != pin.CurrentIndependentLedgerProofSHA256 || p.IndependentLedgerProofSHA256 != ledgerPin.CurrentIndependentLedgerProofSHA256 || p.StartSHA256 != ledgerPin.Start.OriginalStartSHA256 ||
		p.PriorSequence != int64(len(owned)) || p.ObservedMS < p.Head.ObservedMS || p.ObservedMS > pin.DecisionMS || p.ExpiresMS <= pin.DecisionMS || p.ExpiresMS > pin.ExpiresMS || p.ExpiresMS > p.Head.ExpiresMS || !rnHead(p.Scope, p.Head, pin.DecisionMS) {
		return z, fail
	}
	var v rnVerifiedStateV1
	out, err := verifyRiskNativeIncidentLedgerStateV1(startRaw, owned, ledgerPin, &v)
	if err != nil {
		return z, fail
	}
	st := v.state
	if st == nil || st.completed || v.start.Scope != p.Scope || p.CurrentDebtor != st.debtor || p.RemainingQtyRaw != st.remaining || p.PriorDeficitRaw != out.TradingDeficitRaw || p.PriorUnpaidFeeRaw != out.UnpaidFeeRaw || st.effects[p.EffectID] ||
		pin.DecisionMS < v.lastDecision || !rnHeadLineageV1(v.priorHead.SourceSequence, v.priorHead.SourceSHA256, p.Head.SourceSequence, p.Head.SourceSHA256) || !rnHeadLineageV1(v.priorHead.BookSequence, v.priorHead.BookSHA256, p.Head.BookSequence, p.Head.BookSHA256) {
		return z, fail
	}
	// Both forms still require actual independent terminal matching proof.
	// A source verifier must establish actual run termination and exact
	// matching result over the current approved Book and protected quote.
	if p.RemainingQtyRaw == 0 && p.TerminalReason != "FULL_QUANTITY_COMMITTED" || p.RemainingQtyRaw > 0 && p.TerminalReason != "APPROVED_MATCHING_TERMINAL_WITH_REMAINDER" {
		return z, fail
	}
	seen := map[string]bool{}
	for j, x := range owned {
		var r RiskNativeReceiptV1
		if !rnDecodeV1(x.OriginalReceipt, &r, 32768) || r.Kind != "LIQUIDATION" || !ownerModeDigestsV3(funded[j]) || seen[funded[j]] {
			return z, fail
		}
		seen[funded[j]] = true
		expected := RiskLiquidationPriorOriginalV1{r.Sequence, r.EffectID, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256, funded[j], r.QuantityRaw, r.ExecutionPriceRaw, r.RemainingBeforeRaw, r.RemainingAfterRaw}
		if roster[j] != expected {
			return z, fail
		}
	}
	return p, nil
}
