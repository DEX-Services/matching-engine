package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
)

// This exact component read is the already reviewed native funded reader
// ABI, not a new endpoint. The reader is hard-stopped in native source.
// Every pin must come from independent actual source/signature verification;
// a calculated digest is not evidence of a committed physical effect.
type RiskNativeFundedReadPinV7 struct {
	OriginalSHA256, FundedPlanSHA256, FundedPlanSigner, FundedPlanKeySHA256, FundedPlanSignatureSHA256, WillingConsentSHA256, WillingConsentKeySHA256, WillingConsentSignatureSHA256, TimingPostingSHA256, OriginalReceiptSHA256, SourceWitnessSHA256, IndependentReadProofSHA256, ClearingFundingSHA256, ClearingFundingRef, ClearingFundedRaw, OppositeFeePolicySHA256 string
}
type RiskNativeVerifiedFundedOriginalV7 struct {
	scope                                                 RiskNativeScopeV1
	effect, originalSHA, receiptSHA, factsSHA, witnessSHA string
	valid                                                 bool
}
type riskFundedPlanReadV7 struct {
	Version                                                                                                                                       int
	EffectID, Kind, OperationPlanSHA256, ClearingRef, ClearingApprovalRef, ClearingApprovalSHA256, ClearingBeforeSHA256, ClearingFundingSHA256    string
	ClearingVersion                                                                                                                               int64
	CoverageAmountRaw, CoveragePlanSHA256, WillingOwner, WillingLot, WillingConsentSHA256, WillingConsentKeySHA256, WillingConsentSignatureSHA256 string
	ExpiresMS                                                                                                                                     int64
}
type riskFundedTimingReadV7 struct {
	Version                                                                                                                                                                                      int
	EffectID, Lane, ReleaseRef, Symbol, CustodyRef, FundingRef, FundingSHA256, ApprovalSHA256                                                                                                    string
	ReleaseEpoch, BeforeVersion, AfterVersion                                                                                                                                                    int64
	BeforeSHA256, AfterSHA256, ActualLossRaw, ActualPaidRaw, ActualOppositeCreditRaw, OrdinaryTimingGapRaw, PrincipalBeforeRaw, PrincipalAfterRaw, SurplusBeforeRaw, SurplusAfterRaw, NativeTxID string
}
type riskFundedWillingConsentV7 struct {
	Version                        int
	EffectID, OperationPlanSHA256  string
	Scope                          RiskNativeScopeV1
	Head                           RiskNativeHeadV1
	OwnerID, LotID                 string
	Before                         RiskNativeLotV1
	QuantityRaw, ExecutionPriceRaw int64
	FeeClass, FeePolicySHA256      string
	ExpiresMS                      int64
}
type riskFundedPairReadV7 struct {
	Debtor, Eligible, Willing                                                                                *RiskNativeReductionV1
	Coverage                                                                                                 *RiskNativeCoverageV1
	ActualTradingLossRaw, DebtorTradingPaidRaw, TradingDeficitAddedRaw, TradingCoveredRaw, UnpaidFeeAddedRaw string
	QuantityRaw, ExecutionPriceRaw                                                                           int64
	ActualPlanDigest                                                                                         string
	Timing                                                                                                   riskFundedTimingReadV7
}

// Exact native object keys, with explicitly nullable component legs.
// rnDecodeV1 rejects duplicate keys/trailing bytes and wrong types.
func riskNativeExactReadV7(raw []byte, out any, max int, keys ...string) bool {
	var x map[string]json.RawMessage
	if !rnDecodeV1(raw, &x, max) || len(x) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := x[k]; !ok {
			return false
		}
	}
	return rnDecodeV1(raw, out, max)
}
func riskFundedOriginalBoundsV7(raw RiskNativeFundedReadV7) bool {
	return len(raw.OriginalBytes) > 0 && len(raw.OriginalBytes) <= 65536 && len(raw.FundedPlanBytes) > 0 && len(raw.FundedPlanBytes) <= 32768 && len(raw.FundedPlanKey) == 32 && len(raw.FundedPlanSignature) == 64 && len(raw.WillingConsentBytes) <= 16384 && (len(raw.WillingConsentKey) == 0 || len(raw.WillingConsentKey) == 32) && (len(raw.WillingConsentSignature) == 0 || len(raw.WillingConsentSignature) == 64) && len(raw.TimingPostingBytes) > 0 && len(raw.TimingPostingBytes) <= 16384 && len(raw.OriginalReceiptDigest) == 32 && len(raw.SourceWitnessDigest) == 32
}

func ownRiskNativeReviewLedgerV7(start []byte, entries []RiskNativeEffectInputV1) ([]byte, []RiskNativeEffectInputV1, bool) {
	if len(start) == 0 || len(start) > riskNativeDocV1 || len(entries) > riskNativeEffectsV1 {
		return nil, nil, false
	}
	total := int64(len(start))
	for _, x := range entries {
		if len(x.OriginalReceipt) == 0 || len(x.OriginalReceipt) > 32768 || len(x.NativeFacts) == 0 || len(x.NativeFacts) > 65536 || len(x.CurrentRank) > riskNativeDocV1 {
			return nil, nil, false
		}
		total += int64(len(x.OriginalReceipt) + len(x.NativeFacts) + len(x.CurrentRank))
		if total > 64<<20 {
			return nil, nil, false
		}
	}
	start = bytes.Clone(start)
	owned := make([]RiskNativeEffectInputV1, len(entries))
	for j, x := range entries {
		owned[j] = RiskNativeEffectInputV1{bytes.Clone(x.OriginalReceipt), bytes.Clone(x.NativeFacts), bytes.Clone(x.CurrentRank), x.Pin}
	}
	return start, owned, true
}

// Correlate a funded pair original to an actual independently verified
// complete native receipt chain. This bounded source supports only the
// already accepted funded LIQUIDATION/ADL pair (zero NEW insolvency
// deficit, zero paid fee). It does not infer a funding bridge or payable.
func VerifyRiskNativeFundedOriginalV7(start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, index int, raw RiskNativeFundedReadV7, pin RiskNativeFundedReadPinV7) (RiskNativeVerifiedFundedOriginalV7, error) {
	var z RiskNativeVerifiedFundedOriginalV7
	fail := ErrRiskFundedSettlementV1
	if index < 0 || index >= len(entries) || !riskFundedOriginalBoundsV7(raw) || !ownerModeDigestsV3(pin.OriginalSHA256, pin.FundedPlanSHA256, pin.FundedPlanKeySHA256, pin.FundedPlanSignatureSHA256, pin.TimingPostingSHA256, pin.OriginalReceiptSHA256, pin.SourceWitnessSHA256, pin.IndependentReadProofSHA256, pin.ClearingFundingSHA256) || !ownerModeIDsV3(pin.FundedPlanSigner, pin.ClearingFundingRef) {
		return z, fail
	}
	start, entries, owned := ownRiskNativeReviewLedgerV7(start, entries)
	if !owned {
		return z, fail
	}
	if _, e := VerifyRiskNativeIncidentLedgerV1(start, entries, ledger); e != nil {
		return z, e
	}
	return verifyRiskNativeFundedOwnedV7(start, entries, index, raw, pin)
}

// Caller has already owned and independently verified the full original
// ledger once. The composite reader avoids repeating that entire replay
// for every funded original; all original per-leg/source checks remain.
func verifyRiskNativeFundedOwnedV7(start []byte, entries []RiskNativeEffectInputV1, index int, raw RiskNativeFundedReadV7, pin RiskNativeFundedReadPinV7) (RiskNativeVerifiedFundedOriginalV7, error) {
	return verifyRiskNativeFundedOwnedCoreV7(start, entries, index, raw, pin, nil)
}

// Only the separately scoped paid-original checker can pass a nonnil gate.
func verifyRiskNativeFundedOwnedCoreV7(start []byte, entries []RiskNativeEffectInputV1, index int, raw RiskNativeFundedReadV7, pin RiskNativeFundedReadPinV7, paidGate *riskNativeFundedPaidGateV7) (RiskNativeVerifiedFundedOriginalV7, error) {
	var z RiskNativeVerifiedFundedOriginalV7
	fail := ErrRiskFundedSettlementV1
	if index < 0 || index >= len(entries) || !riskFundedOriginalBoundsV7(raw) || !ownerModeDigestsV3(pin.OriginalSHA256, pin.FundedPlanSHA256, pin.FundedPlanKeySHA256, pin.FundedPlanSignatureSHA256, pin.TimingPostingSHA256, pin.OriginalReceiptSHA256, pin.SourceWitnessSHA256, pin.IndependentReadProofSHA256, pin.ClearingFundingSHA256) || !ownerModeIDsV3(pin.FundedPlanSigner, pin.ClearingFundingRef) {
		return z, fail
	}
	x := entries[index]
	raw.OriginalBytes, raw.FundedPlanBytes, raw.FundedPlanKey, raw.FundedPlanSignature = bytes.Clone(raw.OriginalBytes), bytes.Clone(raw.FundedPlanBytes), bytes.Clone(raw.FundedPlanKey), bytes.Clone(raw.FundedPlanSignature)
	raw.WillingConsentBytes, raw.WillingConsentKey, raw.WillingConsentSignature, raw.TimingPostingBytes, raw.OriginalReceiptDigest, raw.SourceWitnessDigest = bytes.Clone(raw.WillingConsentBytes), bytes.Clone(raw.WillingConsentKey), bytes.Clone(raw.WillingConsentSignature), bytes.Clone(raw.TimingPostingBytes), bytes.Clone(raw.OriginalReceiptDigest), bytes.Clone(raw.SourceWitnessDigest)
	if ownerModeDigestV3(raw.OriginalBytes) != pin.OriginalSHA256 || ownerModeDigestV3(raw.FundedPlanBytes) != pin.FundedPlanSHA256 || raw.FundedPlanSigner != pin.FundedPlanSigner || hex.EncodeToString(raw.FundedPlanKey) != pin.FundedPlanKeySHA256 || ownerModeDigestV3(raw.FundedPlanSignature) != pin.FundedPlanSignatureSHA256 || ownerModeDigestV3(raw.TimingPostingBytes) != pin.TimingPostingSHA256 || hex.EncodeToString(raw.OriginalReceiptDigest) != pin.OriginalReceiptSHA256 || pin.OriginalReceiptSHA256 != x.Pin.OriginalReceiptSHA256 || hex.EncodeToString(raw.SourceWitnessDigest) != pin.SourceWitnessSHA256 {
		return z, fail
	}
	var r RiskNativeReceiptV1
	var f RiskNativeFactsV1
	var p riskFundedPlanReadV7
	var c riskFundedPairReadV7
	var t riskFundedTimingReadV7
	if !rnDecodeV1(x.OriginalReceipt, &r, 32768) || !rnDecodeV1(x.NativeFacts, &f, 65536) || f.NativeSourceWitnessSHA256 != pin.SourceWitnessSHA256 || r.Kind != "ADL" && r.Kind != "LIQUIDATION" || r.TradingDeficitAddedRaw != "0" ||
		!riskNativeExactReadV7(raw.FundedPlanBytes, &p, 32768, "Version", "EffectID", "Kind", "OperationPlanSHA256", "ClearingRef", "ClearingApprovalRef", "ClearingApprovalSHA256", "ClearingBeforeSHA256", "ClearingFundingSHA256", "ClearingVersion", "CoverageAmountRaw", "CoveragePlanSHA256", "WillingOwner", "WillingLot", "WillingConsentSHA256", "WillingConsentKeySHA256", "WillingConsentSignatureSHA256", "ExpiresMS") ||
		!riskNativeExactReadV7(raw.OriginalBytes, &c, 65536, "Debtor", "Eligible", "Willing", "Coverage", "ActualTradingLossRaw", "DebtorTradingPaidRaw", "TradingDeficitAddedRaw", "TradingCoveredRaw", "UnpaidFeeAddedRaw", "QuantityRaw", "ExecutionPriceRaw", "ActualPlanDigest", "Timing") ||
		!riskNativeExactReadV7(raw.TimingPostingBytes, &t, 16384, "Version", "EffectID", "Lane", "ReleaseRef", "ReleaseEpoch", "Symbol", "CustodyRef", "FundingRef", "FundingSHA256", "ApprovalSHA256", "BeforeVersion", "AfterVersion", "BeforeSHA256", "AfterSHA256", "ActualLossRaw", "ActualPaidRaw", "ActualOppositeCreditRaw", "OrdinaryTimingGapRaw", "PrincipalBeforeRaw", "PrincipalAfterRaw", "SurplusBeforeRaw", "SurplusAfterRaw", "NativeTxID") {
		return z, fail
	}
	if p.Version != 1 || p.EffectID != r.EffectID || p.Kind != r.Kind || !ownerModeIDsV3(p.ClearingRef, p.ClearingApprovalRef) || !ownerModeDigestsV3(p.OperationPlanSHA256, p.ClearingApprovalSHA256, p.ClearingBeforeSHA256, p.ClearingFundingSHA256) || p.CoverageAmountRaw != r.TradingCoveredRaw || p.ExpiresMS <= r.DecisionMS || c.ActualPlanDigest != p.OperationPlanSHA256 || c.ActualTradingLossRaw != r.ActualTradingLossRaw || c.DebtorTradingPaidRaw != r.DebtorTradingPaidRaw || c.TradingDeficitAddedRaw != r.TradingDeficitAddedRaw || c.TradingCoveredRaw != r.TradingCoveredRaw || c.UnpaidFeeAddedRaw != r.UnpaidFeeAddedRaw || c.QuantityRaw != r.QuantityRaw || c.ExecutionPriceRaw != r.ExecutionPriceRaw || !reflect.DeepEqual(c.Debtor, f.Debtor) || !reflect.DeepEqual(c.Eligible, f.Eligible) || !reflect.DeepEqual(c.Coverage, f.Coverage) || c.Debtor == nil || c.Timing != t {
		return z, fail
	}
	if r.TradingCoveredRaw == "0" {
		if p.CoveragePlanSHA256 != "" || c.Coverage != nil {
			return z, fail
		}
	} else if !ownerModeDigestsV3(p.CoveragePlanSHA256) || c.Coverage == nil {
		return z, fail
	}
	other := c.Eligible
	if r.Kind == "LIQUIDATION" {
		other = c.Willing
		if c.Eligible != nil || other == nil || other.Before.OwnerID != p.WillingOwner || other.Before.ID != p.WillingLot || !ownerModeDigestsV3(pin.WillingConsentSHA256, pin.WillingConsentKeySHA256, pin.WillingConsentSignatureSHA256) || p.WillingConsentSHA256 != pin.WillingConsentSHA256 || p.WillingConsentKeySHA256 != pin.WillingConsentKeySHA256 || p.WillingConsentSignatureSHA256 != pin.WillingConsentSignatureSHA256 || len(raw.WillingConsentBytes) == 0 || len(raw.WillingConsentKey) != 32 || len(raw.WillingConsentSignature) != 64 || ownerModeDigestV3(raw.WillingConsentBytes) != pin.WillingConsentSHA256 || hex.EncodeToString(raw.WillingConsentKey) != pin.WillingConsentKeySHA256 || ownerModeDigestV3(raw.WillingConsentSignature) != pin.WillingConsentSignatureSHA256 {
			return z, fail
		}
		var initial RiskNativeStartV1
		var consent riskFundedWillingConsentV7
		if !rnDecodeV1(start, &initial, riskNativeDocV1) || !ownerModeDigestsV3(pin.OppositeFeePolicySHA256) ||
			!riskNativeExactReadV7(raw.WillingConsentBytes, &consent, 16384, "Version", "EffectID", "OperationPlanSHA256", "Scope", "Head", "OwnerID", "LotID", "Before", "QuantityRaw", "ExecutionPriceRaw", "FeeClass", "FeePolicySHA256", "ExpiresMS") ||
			consent != (riskFundedWillingConsentV7{Version: 1, EffectID: r.EffectID, OperationPlanSHA256: p.OperationPlanSHA256, Scope: r.Scope, Head: f.BeforeHead, OwnerID: other.Before.OwnerID, LotID: other.Before.ID, Before: other.Before, QuantityRaw: r.QuantityRaw, ExecutionPriceRaw: r.ExecutionPriceRaw, FeeClass: "EXPLICIT_ZERO", FeePolicySHA256: pin.OppositeFeePolicySHA256, ExpiresMS: p.ExpiresMS}) ||
			other.Before.ID == initial.Debtor.ID || other.FeeUnpaidRaw != "0" || other.CoverageDebitRaw != "0" || p.WillingConsentKeySHA256 == pin.FundedPlanKeySHA256 {
			return z, fail
		}
		for _, row := range initial.Starts {
			if row.Lot.ID == other.Before.ID {
				return z, fail
			}
		}
	} else if c.Willing != nil || p.WillingOwner != "" || p.WillingLot != "" || p.WillingConsentSHA256 != "" || p.WillingConsentKeySHA256 != "" || p.WillingConsentSignatureSHA256 != "" || pin.OppositeFeePolicySHA256 != "" || pin.WillingConsentSHA256 != "" || pin.WillingConsentKeySHA256 != "" || pin.WillingConsentSignatureSHA256 != "" || raw.WillingConsentBytes != nil || raw.WillingConsentKey != nil || raw.WillingConsentSignature != nil {
		return z, fail
	}
	if other == nil || !rnReduction(r.Scope, *other) || other.Before.OwnerID == c.Debtor.Before.OwnerID || other.Before.Custody.CustodyRef == c.Debtor.Before.Custody.CustodyRef || other.Before.Custody.FundingEvidenceRef == c.Debtor.Before.Custody.FundingEvidenceRef || other.Before.Custody.FundingSHA256 == c.Debtor.Before.Custody.FundingSHA256 || other.Before.Side == c.Debtor.Before.Side || other.QuantityRaw != r.QuantityRaw || other.TradingDebitRaw != "0" || other.CoverageDebitRaw != r.TradingCoveredRaw || (paidGate == nil && c.Debtor.FeePaidRaw != "0" || paidGate != nil && !paidGate.matches(r, f, x.Pin.OriginalReceiptSHA256)) || other.FeePaidRaw != "0" || t.Version != 1 || t.EffectID != r.EffectID || t.Lane != r.Scope.Lane || t.ReleaseRef != r.Scope.ReleaseRef || t.ReleaseEpoch != r.Scope.ReleaseEpoch || t.Symbol != r.Scope.Symbol || t.CustodyRef != p.ClearingRef || t.FundingSHA256 != p.ClearingFundingSHA256 || t.FundingSHA256 != pin.ClearingFundingSHA256 || t.FundingRef != pin.ClearingFundingRef || t.ApprovalSHA256 != p.ClearingApprovalSHA256 || t.BeforeVersion != p.ClearingVersion || t.BeforeVersion < 1 || t.AfterVersion <= t.BeforeVersion || t.AfterVersion != t.BeforeVersion+1 || t.BeforeSHA256 != p.ClearingBeforeSHA256 || !ownerModeDigestsV3(t.AfterSHA256) || t.BeforeSHA256 == t.AfterSHA256 || t.NativeTxID != f.NativeTxID || t.ActualLossRaw != r.ActualTradingLossRaw || t.ActualPaidRaw != r.DebtorTradingPaidRaw || t.ActualOppositeCreditRaw != other.TradingCreditRaw {
		return z, fail
	}
	entryBasis, ok := rnAmount(other.EntryReleasedRaw)
	credit, good := rnAmount(other.TradingCreditRaw)
	debtorUnpaid, dOK := rnAmount(c.Debtor.FeeUnpaidRaw)
	otherUnpaid, oOK := rnAmount(other.FeeUnpaidRaw)
	if !ok || !good || !dOK || !oOK {
		return z, fail
	}
	actualNotional := rnFloor(rnI(other.QuantityRaw), rnI(r.ExecutionPriceRaw), riskNativeDenV1)
	pnl := rnSub(actualNotional, entryBasis)
	if other.Before.Side == "SHORT" {
		pnl.Neg(pnl)
	}
	if pnl.Sign() < 0 || pnl.Cmp(credit) != 0 || rnAdd(debtorUnpaid, otherUnpaid).String() != r.UnpaidFeeAddedRaw {
		return z, fail
	}
	total, ok := rnAmount(other.After.Custody.TotalRaw)
	coverage, good := rnAmount(r.TradingCoveredRaw)
	if !ok || !good {
		return z, fail
	}
	// Ordinary timing sees trading flows only. A paid original arrives here
	// only after the separate same-XID debit/credit proof; no fee can cover
	// a trading deficit or draw from the ordinary clearing balance.
	cash, e := CalculateRiskFundedCashV1(RiskFundedCashInputV1{Kind: r.Kind, ActualLossRaw: r.ActualTradingLossRaw, ActualDebtorPaidRaw: r.DebtorTradingPaidRaw, ActualOppositeCreditRaw: other.TradingCreditRaw, ActualFeePaidRaw: "0", ActualUnpaidFeeRaw: r.UnpaidFeeAddedRaw, ApprovedCoverageRaw: r.TradingCoveredRaw, ActualPriorTradingDeficitRaw: r.DeficitBeforeRaw, ActualEligibleTotalAfterTradeRaw: rnAdd(total, coverage).String(), ActualEligibleHeldAfterTradeRaw: other.After.Custody.HeldRaw, ClearingFundedRaw: pin.ClearingFundedRaw, ClearingPrincipalRaw: t.PrincipalBeforeRaw, ClearingSurplusRaw: t.SurplusBeforeRaw})
	if e != nil || cash.OrdinaryTimingGapRaw != t.OrdinaryTimingGapRaw || cash.NewTradingDeficitRaw != "0" || cash.ClearingPrincipalAfterRaw != t.PrincipalAfterRaw || cash.ClearingSurplusAfterRaw != t.SurplusAfterRaw || cash.ActualCoverageDebitRaw != r.TradingCoveredRaw || cash.EligibleTotalAfterCoverageRaw != other.After.Custody.TotalRaw || cash.PriorDeficitAfterCoverageRaw != r.DeficitAfterRaw {
		return z, fail
	}
	return RiskNativeVerifiedFundedOriginalV7{r.Scope, r.EffectID, pin.OriginalSHA256, x.Pin.OriginalReceiptSHA256, x.Pin.NativeFactsSHA256, x.Pin.SameXIDWitnessSHA256, true}, nil
}

// Terminal matching is a separate prospective marker. Only actual prior
// verified funded originals can populate its prior roster; no proposal is
// counted as a committed completion or ADL permission.
type RiskNativeMatcherTerminalReviewV7 struct {
	actual RiskNativeMatcherActualV7
	plan   RiskLiquidationCompletePlanV1
	raw    []byte
	prior  []RiskNativeEffectPinV1
	start  RiskNativeStartPinV1
}

func (v RiskNativeMatcherTerminalReviewV7) Proposal(nowMS int64) ([]byte, bool) {
	if len(v.raw) == 0 || nowMS < v.plan.ObservedMS || nowMS >= v.plan.ExpiresMS || !rnHead(v.plan.Scope, v.plan.Head, nowMS) {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func (v RiskNativeMatcherTerminalReviewV7) PriorActual() RiskNativeMatcherActualV7 { return v.actual }
func ReviewRiskNativeMatcherTerminalV7(raw, priorRoster, start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, funded []RiskNativeVerifiedFundedOriginalV7, pin RiskLiquidationCompletePinV1, nowMS int64) (RiskNativeMatcherTerminalReviewV7, error) {
	var z RiskNativeMatcherTerminalReviewV7
	if len(raw) == 0 || len(raw) > 32768 || len(priorRoster) == 0 || len(priorRoster) > riskNativeDocV1 || len(start) == 0 || len(start) > riskNativeDocV1 || len(entries) > riskNativeEffectsV1 || len(funded) != len(entries) || len(pin.ActualFundedOriginalSHA256) != len(entries) || pin.DecisionMS > nowMS || pin.ExpiresMS <= nowMS {
		return z, ErrRiskLiquidationCompleteV1
	}
	total := int64(len(raw) + len(priorRoster) + len(start))
	for _, x := range entries {
		if len(x.OriginalReceipt) == 0 || len(x.OriginalReceipt) > 32768 || len(x.NativeFacts) == 0 || len(x.NativeFacts) > 65536 || len(x.CurrentRank) > riskNativeDocV1 {
			return z, ErrRiskLiquidationCompleteV1
		}
		total += int64(len(x.OriginalReceipt) + len(x.NativeFacts) + len(x.CurrentRank))
		if total > 64<<20 {
			return z, ErrRiskLiquidationCompleteV1
		}
	}
	raw, priorRoster, start = bytes.Clone(raw), bytes.Clone(priorRoster), bytes.Clone(start)
	owned := make([]RiskNativeEffectInputV1, len(entries))
	pin.ActualFundedOriginalSHA256 = append([]string{}, pin.ActualFundedOriginalSHA256...)
	for j, x := range entries {
		owned[j] = RiskNativeEffectInputV1{bytes.Clone(x.OriginalReceipt), bytes.Clone(x.NativeFacts), bytes.Clone(x.CurrentRank), x.Pin}
		f := funded[j]
		var r RiskNativeReceiptV1
		if !f.valid || !rnDecodeV1(owned[j].OriginalReceipt, &r, 32768) || r.Kind != "LIQUIDATION" || f.effect != r.EffectID || f.scope != r.Scope || f.receiptSHA != x.Pin.OriginalReceiptSHA256 || f.factsSHA != x.Pin.NativeFactsSHA256 || f.witnessSHA != x.Pin.SameXIDWitnessSHA256 || f.originalSHA != pin.ActualFundedOriginalSHA256[j] {
			return z, ErrRiskLiquidationCompleteV1
		}
	}
	p, e := VerifyRiskLiquidationCompletePlanV1(raw, priorRoster, start, owned, ledger, pin)
	if e != nil || p.ExpiresMS <= nowMS || !rnHead(p.Scope, p.Head, nowMS) {
		return z, ErrRiskLiquidationCompleteV1
	}
	actual, e := VerifyRiskNativeMatcherActualV7(start, owned, ledger)
	if e != nil || actual.scope != p.Scope || actual.incident.RemainingQtyRaw != p.RemainingQtyRaw || actual.deficitRaw != p.PriorDeficitRaw || actual.unpaidFeeRaw != p.PriorUnpaidFeeRaw || actual.incident.LiquidationCompletionSHA256 != "" {
		return z, ErrRiskLiquidationCompleteV1
	}
	prior := make([]RiskNativeEffectPinV1, len(owned))
	for j, x := range owned {
		prior[j] = x.Pin
	}
	return RiskNativeMatcherTerminalReviewV7{actual: actual, plan: p, raw: raw, prior: prior, start: ledger.Start}, nil
}

// Exact actual terminal original reader ABI. No endpoint or signer is
// supplied here. Independent configured marker/terminal keys and actual
// signature/source proofs must already have been verified by the reader's
// protected trust boundary (the SQL stores key hashes, not new keys).
type RiskNativeTerminalOriginalPinV7 struct {
	MarkerOriginalSHA256, MarkerKeySHA256, MarkerSignatureSHA256, TerminalSignerRef, TerminalKeySHA256, TerminalSignatureSHA256, ReceiptSHA256, SourceWitnessSHA256, CurrentDebtorSHA256, IndependentReadProofSHA256 string
}
type riskNativeTerminalMarkerV7 struct {
	Version                                                                                                                             int
	EffectID, IncidentID, MarkerPlanSHA256, TerminalMatchingProofSHA256, MatchingOriginalSHA256, AttemptRosterSHA256, PriorRosterSHA256 string
	PriorSequence, RemainingQtyRaw                                                                                                      int64
	PriorDeficitRaw, PriorUnpaidFeeRaw, PriorCoverageRaw, CurrentDebtorSHA256, TerminalReason, NativeTxID                               string
}
type riskNativeTerminalProofV7 struct {
	Version                                                        int
	Scope                                                          RiskNativeScopeV1
	Head                                                           RiskNativeHeadV1
	EffectID, MatchingRunRef, TerminalReason                       string
	RemainingQtyRaw, PriorSequence                                 int64
	PriorRosterSHA256, MatchingOriginalSHA256, AttemptRosterSHA256 string
	ExpiresMS                                                      int64
}

// Only an exact actual completed marker original, matching prior receipt
// prefix and newly committed native non-economic receipt may advance the
// projection to terminal. No inferred no-liquidity or proposed marker.
func VerifyRiskNativeMatcherTerminalOriginalV7(proposed RiskNativeMatcherTerminalReviewV7, start []byte, entries []RiskNativeEffectInputV1, ledger RiskNativeLedgerPinV1, raw RiskNativeTerminalOriginalReadV7, pin RiskNativeTerminalOriginalPinV7) (RiskNativeMatcherActualV7, error) {
	var z RiskNativeMatcherActualV7
	fail := ErrRiskLiquidationCompleteV1
	if len(proposed.raw) == 0 || len(entries) != len(proposed.prior)+1 || ledger.Start != proposed.start || len(raw.MarkerOriginal) == 0 || len(raw.MarkerOriginal) > 32768 || len(raw.MarkerPlan) == 0 || len(raw.MarkerPlan) > 32768 || len(raw.MarkerKey) != 32 || len(raw.MarkerSignature) != 64 || len(raw.TerminalProof) == 0 || len(raw.TerminalProof) > 32768 || len(raw.TerminalKey) != 32 || len(raw.TerminalSignature) != 64 || len(raw.MatchingOriginal) == 0 || len(raw.MatchingOriginal) > riskNativeDocV1 || len(raw.AttemptRoster) < 2 || len(raw.AttemptRoster) > riskNativeDocV1 || len(raw.PriorRoster) < 2 || len(raw.PriorRoster) > riskNativeDocV1 || len(raw.ReceiptDigest) != 32 || len(raw.SourceWitnessDigest) != 32 || !ownerModeIDsV3(pin.TerminalSignerRef) || !ownerModeDigestsV3(pin.MarkerOriginalSHA256, pin.MarkerKeySHA256, pin.MarkerSignatureSHA256, pin.TerminalKeySHA256, pin.TerminalSignatureSHA256, pin.ReceiptSHA256, pin.SourceWitnessSHA256, pin.CurrentDebtorSHA256, pin.IndependentReadProofSHA256) || pin.MarkerKeySHA256 == pin.TerminalKeySHA256 {
		return z, fail
	}
	start, entries, owned := ownRiskNativeReviewLedgerV7(start, entries)
	if !owned {
		return z, fail
	}
	for j, x := range proposed.prior {
		if entries[j].Pin != x {
			return z, fail
		}
	}
	raw.MarkerOriginal, raw.MarkerPlan, raw.MarkerKey, raw.MarkerSignature, raw.TerminalProof = bytes.Clone(raw.MarkerOriginal), bytes.Clone(raw.MarkerPlan), bytes.Clone(raw.MarkerKey), bytes.Clone(raw.MarkerSignature), bytes.Clone(raw.TerminalProof)
	raw.TerminalKey, raw.TerminalSignature, raw.MatchingOriginal, raw.AttemptRoster, raw.PriorRoster, raw.ReceiptDigest, raw.SourceWitnessDigest = bytes.Clone(raw.TerminalKey), bytes.Clone(raw.TerminalSignature), bytes.Clone(raw.MatchingOriginal), bytes.Clone(raw.AttemptRoster), bytes.Clone(raw.PriorRoster), bytes.Clone(raw.ReceiptDigest), bytes.Clone(raw.SourceWitnessDigest)
	p := proposed.plan
	entry := entries[len(entries)-1]
	if ownerModeDigestV3(raw.MarkerOriginal) != pin.MarkerOriginalSHA256 || !bytes.Equal(raw.MarkerPlan, proposed.raw) || hex.EncodeToString(raw.MarkerKey) != pin.MarkerKeySHA256 || ownerModeDigestV3(raw.MarkerSignature) != pin.MarkerSignatureSHA256 || ownerModeDigestV3(raw.TerminalProof) != p.TerminalMatchingProofSHA256 || raw.TerminalSignerRef != pin.TerminalSignerRef || hex.EncodeToString(raw.TerminalKey) != pin.TerminalKeySHA256 || ownerModeDigestV3(raw.TerminalSignature) != pin.TerminalSignatureSHA256 || ownerModeDigestV3(raw.MatchingOriginal) != p.MatchingOriginalSHA256 || ownerModeDigestV3(raw.AttemptRoster) != p.AttemptRosterSHA256 || ownerModeDigestV3(raw.PriorRoster) != p.PriorRosterSHA256 || hex.EncodeToString(raw.ReceiptDigest) != pin.ReceiptSHA256 || pin.ReceiptSHA256 != entry.Pin.OriginalReceiptSHA256 || hex.EncodeToString(raw.SourceWitnessDigest) != pin.SourceWitnessSHA256 {
		return z, fail
	}
	var marker riskNativeTerminalMarkerV7
	var proof riskNativeTerminalProofV7
	var r RiskNativeReceiptV1
	var f RiskNativeFactsV1
	if !riskNativeExactReadV7(raw.MarkerOriginal, &marker, 32768, "Version", "EffectID", "IncidentID", "MarkerPlanSHA256", "TerminalMatchingProofSHA256", "MatchingOriginalSHA256", "AttemptRosterSHA256", "PriorRosterSHA256", "PriorSequence", "RemainingQtyRaw", "PriorDeficitRaw", "PriorUnpaidFeeRaw", "PriorCoverageRaw", "CurrentDebtorSHA256", "TerminalReason", "NativeTxID") ||
		!riskNativeExactReadV7(raw.TerminalProof, &proof, 32768, "Version", "Scope", "Head", "EffectID", "MatchingRunRef", "TerminalReason", "RemainingQtyRaw", "PriorSequence", "PriorRosterSHA256", "MatchingOriginalSHA256", "AttemptRosterSHA256", "ExpiresMS") ||
		!rnDecodeV1(entry.OriginalReceipt, &r, 32768) || !rnDecodeV1(entry.NativeFacts, &f, 65536) {
		return z, fail
	}
	if marker.Version != 1 || marker.EffectID != p.EffectID || marker.IncidentID != p.Scope.IncidentID || marker.MarkerPlanSHA256 != ownerModeDigestV3(proposed.raw) || marker.TerminalMatchingProofSHA256 != p.TerminalMatchingProofSHA256 || marker.MatchingOriginalSHA256 != p.MatchingOriginalSHA256 || marker.AttemptRosterSHA256 != p.AttemptRosterSHA256 || marker.PriorRosterSHA256 != p.PriorRosterSHA256 || marker.PriorSequence != p.PriorSequence || marker.RemainingQtyRaw != p.RemainingQtyRaw || marker.PriorDeficitRaw != p.PriorDeficitRaw || marker.PriorUnpaidFeeRaw != p.PriorUnpaidFeeRaw || marker.PriorCoverageRaw != "0" || marker.CurrentDebtorSHA256 != pin.CurrentDebtorSHA256 || marker.TerminalReason != p.TerminalReason || marker.NativeTxID != f.NativeTxID || proof != (riskNativeTerminalProofV7{Version: 1, Scope: p.Scope, Head: p.Head, EffectID: p.EffectID, MatchingRunRef: p.MatchingRunRef, TerminalReason: p.TerminalReason, RemainingQtyRaw: p.RemainingQtyRaw, PriorSequence: p.PriorSequence, PriorRosterSHA256: p.PriorRosterSHA256, MatchingOriginalSHA256: p.MatchingOriginalSHA256, AttemptRosterSHA256: p.AttemptRosterSHA256, ExpiresMS: p.ExpiresMS}) || r.Kind != "LIQUIDATION_COMPLETE" || r.Scope != p.Scope || r.EffectID != p.EffectID || r.Sequence != p.PriorSequence+1 || r.RemainingBeforeRaw != p.RemainingQtyRaw || r.RemainingAfterRaw != p.RemainingQtyRaw || r.DeficitBeforeRaw != p.PriorDeficitRaw || r.DeficitAfterRaw != p.PriorDeficitRaw || r.UnpaidFeeBeforeRaw != p.PriorUnpaidFeeRaw || r.UnpaidFeeAfterRaw != p.PriorUnpaidFeeRaw || r.DecisionMS < p.ObservedMS || r.DecisionMS >= p.ExpiresMS || f.BeforeHead != p.Head || f.LiquidationCompletionProofSHA256 != p.TerminalMatchingProofSHA256 || f.NativeSourceWitnessSHA256 != pin.SourceWitnessSHA256 {
		return z, fail
	}
	actual, e := VerifyRiskNativeMatcherActualV7(start, entries, ledger)
	if e != nil || actual.scope != p.Scope || actual.incident.LiquidationCompletionSHA256 != pin.ReceiptSHA256 || actual.incident.RemainingQtyRaw != p.RemainingQtyRaw || actual.deficitRaw != p.PriorDeficitRaw || actual.unpaidFeeRaw != p.PriorUnpaidFeeRaw {
		return z, fail
	}
	return actual, nil
}
