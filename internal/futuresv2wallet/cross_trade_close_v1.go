package futuresv2wallet

// Fresh dedicated V6 Cross actual paired close arithmetic/receipt support.
// No matchable admission, price source, role, custody funding, order or
// settlement authority. Actual protected source/owner/match proofs are
// independently verified before these pins can be used.
import (
	"bytes"
	"errors"
	"math"
	"math/big"
)

var ErrCrossPairedCloseV1 = errors.New("exact current Cross paired close proof or funded conservation unavailable")

type CrossPairedCloseLotV1 struct {
	LotID, OwnerID, OwnerProofSHA256, OriginalLotSHA256, FeePolicySHA256, FeeKind string
	LotVersion, CustodyVersion, LimitPriceRaw, MakerRateRaw8, TakerRateRaw8       int64
}
type CrossPairedClearingV1 struct {
	Ref, OwnerID, CustodySHA256, FundingEvidenceRef, FundingEvidenceSHA256, ApprovalRef, ApprovalSHA256 string
	Version                                                                                             int64
	FundedRaw, PrincipalRaw, SurplusRaw                                                                 string
}
type CrossPairedClosePlanV1 struct {
	Version                                                                                                                      int
	Lane, ReleaseRef, Asset, Symbol, ActionRef, EffectID, Kind, MakerSide, MatchProofSHA256, PriceProofSHA256, PriceBoundsSHA256 string
	ReleaseEpoch, QuantityRaw, ExecutionPriceRaw, PriceTickRaw, PriceMinRaw, PriceMaxRaw, ObservedMS, ExpiresMS                  int64
	Long, Short                                                                                                                  CrossPairedCloseLotV1
	Clearing                                                                                                                     CrossPairedClearingV1
}
type CrossPairedClosePinV1 struct {
	OriginalPlanSHA256, IndependentPlanProofSHA256, MatchProofSHA256, PriceProofSHA256, PriceBoundsSHA256, LongOwnerProofSHA256, ShortOwnerProofSHA256, LongFeePolicySHA256, ShortFeePolicySHA256, ClearingProofSHA256 string
	Clearing                                                                                                                                                                                                           CrossPairedClearingV1
	DecisionMS, ExpiresMS                                                                                                                                                                                              int64
}
type CrossPairedCloseLegV1 struct {
	LotID, OwnerID, EntryReleasedRaw, RealizedPnLRaw, FreeBeforeRaw, AfterTotalRaw, AfterHeldRaw, AfterEntryRaw                                                                        string
	BeforeLotVersion, AfterLotVersion, BeforeCustodyVersion, AfterCustodyVersion, QuantityRaw, RiskReleasedRaw, PositionFeeReleasedRaw, AfterQtyRaw, AfterRiskRaw, AfterPositionFeeRaw int64
}
type CrossPairedCloseAtomsV1 struct {
	Long, Short                                                              CrossPairedCloseLegV1
	OrdinaryTimingNetRaw, ClearingPrincipalAfterRaw, ClearingSurplusAfterRaw string
	ClearingAfterVersion                                                     int64
}

func crossCloseLegV1(w CrossCustodyWitnessV1, l CrossLotHoldV1, q, px int64) (CrossPairedCloseLegV1, bool) {
	var z CrossPairedCloseLegV1
	if l.Mode != "CROSS" || l.QtyRaw <= 0 || q <= 0 || q > l.QtyRaw || l.RiskRaw <= 0 || l.PositionFeeRaw < 0 || l.Version == math.MaxInt64 || w.Revision == math.MaxInt64 {
		return z, false
	}
	e, ok := crossAmtV1(l.EntryNotionalRaw)
	t, tok := crossAmtV1(w.TotalRaw)
	h, hok := crossAmtV1(w.HeldRaw)
	if !ok || !tok || !hok {
		return z, false
	}
	er, rr, fr := e, crossI(l.RiskRaw), crossI(l.PositionFeeRaw)
	if q < l.QtyRaw {
		er = crossFloor(e, crossI(q), l.QtyRaw)
		rr = crossFloor(rr, crossI(q), l.QtyRaw)
		fr = crossFloor(fr, crossI(q), l.QtyRaw)
	}
	n := crossFloor(crossI(q), crossI(px), crossDenV1)
	if n.Sign() <= 0 || er.Sign() <= 0 || rr.Sign() <= 0 || !rr.IsInt64() || !fr.IsInt64() {
		return z, false
	}
	pnl := crossPnlV1(l.Side, n, er)
	free := crossSub(t, h)
	// Only actual unencumbered free cash plus this lot's released risk
	// bears loss. Its fee reserve, all unrelated holds and unrealized
	// profitable exposure never finance realized close cash.
	if pnl.Sign() < 0 && new(big.Int).Neg(pnl).Cmp(crossAdd(free, rr)) > 0 {
		return z, false
	}
	afterH := crossSub(h, crossAdd(rr, fr))
	afterT := crossAdd(t, pnl)
	if afterH.Sign() < 0 || afterT.Cmp(afterH) < 0 || len(afterT.String()) > 38 {
		return z, false
	}
	return CrossPairedCloseLegV1{LotID: l.LotID, OwnerID: w.Scope.OwnerID, EntryReleasedRaw: er.String(), RealizedPnLRaw: pnl.String(), FreeBeforeRaw: free.String(), AfterTotalRaw: afterT.String(), AfterHeldRaw: afterH.String(), AfterEntryRaw: crossSub(e, er).String(), BeforeLotVersion: l.Version, AfterLotVersion: l.Version + 1, BeforeCustodyVersion: w.Revision, AfterCustodyVersion: w.Revision + 1, QuantityRaw: q, RiskReleasedRaw: rr.Int64(), PositionFeeReleasedRaw: fr.Int64(), AfterQtyRaw: l.QtyRaw - q, AfterRiskRaw: l.RiskRaw - rr.Int64(), AfterPositionFeeRaw: l.PositionFeeRaw - fr.Int64()}, true
}

// Actual independent pre-close complete account witnesses. The same
// release/quote/contract and all-nine source/mark heads (except each
// actual account-specific custody revision) must be identical. This
// initial source is STOCK_NINE exact zero execution fee only; fee-aware
// and BI2X Cross have separate supported native boundaries.
func CalculateCrossPairedCloseV1(raw, longBefore, shortBefore []byte, longPin, shortPin CrossWitnessPinV1, p CrossPairedClosePinV1) (CrossPairedCloseAtomsV1, error) {
	var z CrossPairedCloseAtomsV1
	fail := ErrCrossPairedCloseV1
	if len(raw) == 0 || len(raw) > 32768 || len(longBefore) == 0 || len(longBefore) > crossBytesV1 || len(shortBefore) == 0 || len(shortBefore) > crossBytesV1 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	longBefore = bytes.Clone(longBefore)
	shortBefore = bytes.Clone(shortBefore)
	var a CrossPairedClosePlanV1
	if !rnDecodeV1(raw, &a, 32768) || ownerModeDigestV3(raw) != p.OriginalPlanSHA256 || a.Version != 1 || a.Lane != "STOCK_NINE" || a.Asset != "BI2XUSD" || !ownerModeStockV3(a.Symbol) ||
		!ownerModeIDsV3(a.ReleaseRef, a.ActionRef, a.EffectID, a.Long.LotID, a.Short.LotID) || a.EffectID != cxTradeEffectV1(a.ActionRef) || a.ReleaseEpoch <= 0 ||
		!ownerModeDigestsV3(p.IndependentPlanProofSHA256, p.ClearingProofSHA256, a.MatchProofSHA256, a.PriceProofSHA256, a.PriceBoundsSHA256, a.Long.OwnerProofSHA256, a.Short.OwnerProofSHA256, a.Long.OriginalLotSHA256, a.Short.OriginalLotSHA256, a.Long.FeePolicySHA256, a.Short.FeePolicySHA256) ||
		a.MatchProofSHA256 != p.MatchProofSHA256 || a.PriceProofSHA256 != p.PriceProofSHA256 || a.PriceBoundsSHA256 != p.PriceBoundsSHA256 || a.Long.OwnerProofSHA256 != p.LongOwnerProofSHA256 || a.Short.OwnerProofSHA256 != p.ShortOwnerProofSHA256 ||
		a.Long.FeePolicySHA256 != p.LongFeePolicySHA256 || a.Short.FeePolicySHA256 != p.ShortFeePolicySHA256 || a.Long.FeeKind != "EXACT_ZERO" || a.Short.FeeKind != "EXACT_ZERO" || a.Long.MakerRateRaw8 != 0 || a.Long.TakerRateRaw8 != 0 || a.Short.MakerRateRaw8 != 0 || a.Short.TakerRateRaw8 != 0 || a.Clearing != p.Clearing ||
		a.Kind != "WHOLE_PAIRED_CLOSE" && a.Kind != "PARTIAL_PAIRED_CLOSE" || a.QuantityRaw <= 0 || a.ExecutionPriceRaw <= 0 || a.PriceTickRaw <= 0 || a.PriceMinRaw <= 0 || a.PriceMaxRaw < a.PriceMinRaw || a.ExecutionPriceRaw < a.PriceMinRaw || a.ExecutionPriceRaw > a.PriceMaxRaw || a.ExecutionPriceRaw%a.PriceTickRaw != 0 ||
		a.Long.LimitPriceRaw <= 0 || a.Short.LimitPriceRaw <= 0 || a.ExecutionPriceRaw < a.Long.LimitPriceRaw || a.ExecutionPriceRaw > a.Short.LimitPriceRaw ||
		a.MakerSide != "LONG" && a.MakerSide != "SHORT" || a.MakerSide == "LONG" && a.ExecutionPriceRaw != a.Long.LimitPriceRaw || a.MakerSide == "SHORT" && a.ExecutionPriceRaw != a.Short.LimitPriceRaw ||
		a.ObservedMS <= 0 || a.ObservedMS > p.DecisionMS || a.ExpiresMS <= p.DecisionMS || a.ExpiresMS > p.ExpiresMS || a.ExpiresMS-a.ObservedMS > crossAgeV1 {
		return z, fail
	}
	lw, _, err := VerifyCrossCustodyWitnessV1(longBefore, longPin, p.DecisionMS)
	if err != nil {
		return z, fail
	}
	sw, _, err := VerifyCrossCustodyWitnessV1(shortBefore, shortPin, p.DecisionMS)
	if err != nil {
		return z, fail
	}
	if lw.Scope.ReleaseRef != a.ReleaseRef || sw.Scope.ReleaseRef != a.ReleaseRef || lw.Scope.ReleaseEpoch != a.ReleaseEpoch || sw.Scope.ReleaseEpoch != a.ReleaseEpoch || lw.Scope.Lane != a.Lane || sw.Scope.Lane != a.Lane ||
		lw.Scope.OwnerID != a.Long.OwnerID || sw.Scope.OwnerID != a.Short.OwnerID || lw.Scope.OwnerID == sw.Scope.OwnerID || lw.Scope.CustodyRef == sw.Scope.CustodyRef || lw.Scope.FundingEvidenceRef == sw.Scope.FundingEvidenceRef || lw.Scope.FundingEvidenceSHA256 == sw.Scope.FundingEvidenceSHA256 || lw.Scope.CustodySourceSHA256 == sw.Scope.CustodySourceSHA256 ||
		lw.Revision != a.Long.CustodyVersion || sw.Revision != a.Short.CustodyVersion || a.ObservedMS < lw.ObservedMS || a.ObservedMS < sw.ObservedMS || a.ExpiresMS > lw.ExpiresMS || a.ExpiresMS > sw.ExpiresMS {
		return z, fail
	}
	for k, l := range lw.Sources {
		r := sw.Sources[k]
		l.CustodyRevision = 0
		r.CustodyRevision = 0
		if l != r {
			return z, fail
		}
	}
	var ll, sl *CrossLotHoldV1
	for k := range lw.Lots {
		if lw.Lots[k].LotID == a.Long.LotID {
			ll = &lw.Lots[k]
		}
	}
	for k := range sw.Lots {
		if sw.Lots[k].LotID == a.Short.LotID {
			sl = &sw.Lots[k]
		}
	}
	if ll == nil || sl == nil || ll.LotID == sl.LotID || ll.Symbol != a.Symbol || sl.Symbol != a.Symbol || ll.Side != "LONG" || sl.Side != "SHORT" || ll.Version != a.Long.LotVersion || sl.Version != a.Short.LotVersion || ll.LotSHA256 != a.Long.OriginalLotSHA256 || sl.LotSHA256 != a.Short.OriginalLotSHA256 ||
		ll.QtyRaw != sl.QtyRaw || a.Kind == "WHOLE_PAIRED_CLOSE" && a.QuantityRaw != ll.QtyRaw || a.Kind == "PARTIAL_PAIRED_CLOSE" && a.QuantityRaw >= ll.QtyRaw {
		return z, fail
	}
	l, ok := crossCloseLegV1(lw, *ll, a.QuantityRaw, a.ExecutionPriceRaw)
	r, rok := crossCloseLegV1(sw, *sl, a.QuantityRaw, a.ExecutionPriceRaw)
	if !ok || !rok {
		return z, fail
	}
	c := a.Clearing
	if !ownerModeIDsV3(c.Ref, c.OwnerID, c.FundingEvidenceRef, c.ApprovalRef) || !ownerModeDigestsV3(c.CustodySHA256, c.FundingEvidenceSHA256, c.ApprovalSHA256) || c.Version <= 0 || c.Version == math.MaxInt64 || c.OwnerID == lw.Scope.OwnerID || c.OwnerID == sw.Scope.OwnerID || c.Ref == lw.Scope.CustodyRef || c.Ref == sw.Scope.CustodyRef || c.FundingEvidenceRef == lw.Scope.FundingEvidenceRef || c.FundingEvidenceRef == sw.Scope.FundingEvidenceRef || c.FundingEvidenceSHA256 == lw.Scope.FundingEvidenceSHA256 || c.FundingEvidenceSHA256 == sw.Scope.FundingEvidenceSHA256 {
		return z, fail
	}
	principal, pok := crossAmtV1(c.PrincipalRaw)
	surplus, sok := crossAmtV1(c.SurplusRaw)
	funded, fok := crossAmtV1(c.FundedRaw)
	lp, lok := rnSigned(l.RealizedPnLRaw)
	sp, spok := rnSigned(r.RealizedPnLRaw)
	if !pok || !sok || !fok || !lok || !spok || funded.Sign() <= 0 || !funded.IsInt64() || !principal.IsInt64() || !surplus.IsInt64() || principal.Cmp(funded) > 0 || !crossAdd(principal, surplus).IsInt64() {
		return z, fail
	}
	net := crossAdd(lp, sp)
	afterP, afterS := new(big.Int).Set(principal), new(big.Int).Set(surplus)
	if net.Sign() >= 0 {
		useS := rnMinV1(net, surplus)
		afterS.Sub(afterS, useS)
		afterP.Sub(afterP, crossSub(net, useS))
	} else {
		gain := new(big.Int).Neg(net)
		fill := rnMinV1(gain, crossSub(funded, principal))
		afterP.Add(afterP, fill)
		afterS.Add(afterS, crossSub(gain, fill))
	}
	if afterP.Sign() < 0 || afterS.Sign() < 0 || !afterP.IsInt64() || !afterS.IsInt64() || !crossAdd(afterP, afterS).IsInt64() || crossAdd(afterP, afterS).Cmp(crossSub(crossAdd(principal, surplus), net)) != 0 {
		return z, fail
	}
	return CrossPairedCloseAtomsV1{Long: l, Short: r, OrdinaryTimingNetRaw: net.String(), ClearingPrincipalAfterRaw: afterP.String(), ClearingSurplusAfterRaw: afterS.String(), ClearingAfterVersion: c.Version + 1}, nil
}
