package futuresv2wallet

// Source-only economic calculation for a separately approved V7 paired
// forced reduction. This does not choose a price, grant authority, authorize
// a debit, settle a proposed ADL quantity, or create native original facts.
import (
	"bytes"
	"errors"
	"math"
	"math/big"
)

var ErrRiskPairedAtomsV1 = errors.New("exact independently approved paired risk price, policy or funded atom arithmetic unavailable")

type RiskPairedPlanV2 struct {
	Version                                                                                                           int
	Scope                                                                                                             RiskNativeScopeV1
	Head                                                                                                              RiskNativeHeadV1
	Kind, EffectID, ApprovalSHA256, PriceMode, PricePolicyRef, PricePolicySHA256, PriceProofSHA256, PriceBoundsSHA256 string
	QuantityRaw, ExecutionPriceRaw, PriceTickRaw, PriceMinRaw, PriceMaxRaw, ObservedMS, ExpiresMS                     int64
	Debtor, Opposite                                                                                                  RiskNativeLotV1
	DebtorFeePolicySHA256, OppositeFeePolicySHA256, OppositeFeeClass                                                  string
	DebtorEntryRateRaw8, OppositeEntryRateRaw8                                                                        int64
}
type RiskPairedPinV2 struct {
	// Produced by the independent exact original plan/mark/price/fee/match
	// verifier, not by the economic calculator or supplied by an order.
	OriginalPlanSHA256, IndependentPlanProofSHA256, ApprovalSHA256, PricePolicySHA256, PriceProofSHA256, PriceBoundsSHA256, DebtorFeePolicySHA256, OppositeFeePolicySHA256 string
	Scope                                                                                                                                                                  RiskNativeScopeV1
	DecisionMS, MaxQtyRaw, ExpiresMS                                                                                                                                       int64
}
type RiskPairedLegAtomsV1 struct {
	EntryReleasedRaw                                                                      string
	RiskReleasedRaw, FeeReleasedRaw                                                       int64
	TradingPnLRaw, TradingDebitRaw, TradingCreditRaw, FeeDueRaw, FeePaidRaw, FeeUnpaidRaw string
	NextTotalRaw, NextHeldRaw, NextEntryRaw                                               string
	NextQtyRaw, NextRiskRaw, NextFeeRaw                                                   int64
}
type RiskPairedAtomsV1 struct {
	Debtor, Opposite RiskPairedLegAtomsV1
	// Net ordinary PnL timing gap C-L, independent of actual loss paid.
	// A positive value would require actual same-contract clearing cash.
	OrdinaryTimingGapRaw, TradingDeficitRaw, ActualPairCashGapRaw, UnpaidFeeRaw string
	// True only for a deliberately limited native two-custody balanced
	// component: no extra debtor deficit, no external timing movement,
	// no paid fees lacking an actual recipient, and no ADL coverage claim.
	BalancedADLComponentPossible bool
}

func riskPairedLegV1(l RiskNativeLotV1, q, price, rate int64, lossOnly bool) (RiskPairedLegAtomsV1, bool) {
	var z RiskPairedLegAtomsV1
	if q <= 0 || q > l.QtyRaw || price <= 0 || rate < 0 || rate > riskNativeRateV1 || l.Version == math.MaxInt64 || l.Custody.Version == math.MaxInt64 {
		return z, false
	}
	entry, ok := rnAmount(l.EntryNotionalRaw)
	total, tok := rnAmount(l.Custody.TotalRaw)
	held, hok := rnAmount(l.Custody.HeldRaw)
	if !ok || !tok || !hok {
		return z, false
	}
	er, rr, fr := entry, rnI(l.RiskRaw), rnI(l.FeeRaw)
	if q < l.QtyRaw {
		er = rnFloor(entry, rnI(q), l.QtyRaw)
		rr = rnFloor(rr, rnI(q), l.QtyRaw)
		fr = rnFloor(fr, rnI(q), l.QtyRaw)
	}
	n := rnFloor(rnI(q), rnI(price), riskNativeDenV1)
	if n.Sign() <= 0 || er.Sign() <= 0 || rr.Sign() <= 0 || !rr.IsInt64() || !fr.IsInt64() {
		return z, false
	}
	pnl := rnSub(n, er)
	if l.Side == "SHORT" {
		pnl.Neg(pnl)
	}
	if lossOnly && pnl.Sign() > 0 || !lossOnly && pnl.Sign() < 0 {
		return z, false
	}
	debit, credit := rnI(0), rnI(0)
	if pnl.Sign() < 0 {
		debit = rnMinV1(new(big.Int).Neg(pnl), rr)
	} else {
		credit = new(big.Int).Set(pnl)
	}
	feeDue := rnFloor(er, rnI(rate), riskNativeRateV1)
	feePaid := rnMinV1(feeDue, fr)
	feeUnpaid := rnSub(feeDue, feePaid)
	nextHeld := rnSub(held, rnAdd(rr, fr))
	nextTotal := rnSub(rnAdd(total, credit), rnAdd(debit, feePaid))
	nextEntry := rnSub(entry, er)
	if nextHeld.Sign() < 0 || nextTotal.Cmp(nextHeld) < 0 || len(nextTotal.String()) > 38 {
		return z, false
	}
	z = RiskPairedLegAtomsV1{EntryReleasedRaw: er.String(), RiskReleasedRaw: rr.Int64(), FeeReleasedRaw: fr.Int64(),
		TradingPnLRaw: pnl.String(), TradingDebitRaw: debit.String(), TradingCreditRaw: credit.String(), FeeDueRaw: feeDue.String(), FeePaidRaw: feePaid.String(), FeeUnpaidRaw: feeUnpaid.String(),
		NextTotalRaw: nextTotal.String(), NextHeldRaw: nextHeld.String(), NextEntryRaw: nextEntry.String(), NextQtyRaw: l.QtyRaw - q, NextRiskRaw: l.RiskRaw - rr.Int64(), NextFeeRaw: l.FeeRaw - fr.Int64()}
	return z, true
}

// exact approved isolated bankruptcy fee case only. Ordinary automatic
// liquidation fee or matched counterpart taker/maker fees need the real
// separate fee class/recipient and receipt, not a substituted zero rate.
func CalculateRiskPairedAtomsV2(raw []byte, pin RiskPairedPinV2) (RiskPairedAtomsV1, error) {
	var z RiskPairedAtomsV1
	fail := ErrRiskPairedAtomsV1
	if len(raw) == 0 || len(raw) > 32768 {
		return z, fail
	}
	raw = bytes.Clone(raw)
	var p RiskPairedPlanV2
	if ownerModeDigestV3(raw) != pin.OriginalPlanSHA256 || !rnDecodeV1(raw, &p, 32768) || p.Version != 2 || !rnScope(p.Scope) || p.Scope != pin.Scope || p.Scope.Mode != "ISOLATED" ||
		!rnHead(p.Scope, p.Head, pin.DecisionMS) || !ownerModeIDsV3(p.EffectID, p.PricePolicyRef) ||
		!ownerModeDigestsV3(pin.OriginalPlanSHA256, pin.IndependentPlanProofSHA256, p.ApprovalSHA256, p.PricePolicySHA256, p.PriceProofSHA256, p.PriceBoundsSHA256, p.DebtorFeePolicySHA256, p.OppositeFeePolicySHA256) ||
		p.ApprovalSHA256 != pin.ApprovalSHA256 || p.PricePolicySHA256 != pin.PricePolicySHA256 || p.PriceProofSHA256 != pin.PriceProofSHA256 || p.PriceBoundsSHA256 != pin.PriceBoundsSHA256 || p.DebtorFeePolicySHA256 != pin.DebtorFeePolicySHA256 || p.OppositeFeePolicySHA256 != pin.OppositeFeePolicySHA256 ||
		p.Kind != "ADL" && p.Kind != "LIQUIDATION" || p.Kind == "ADL" && p.PriceMode != "ALLOCATED_BANKRUPTCY" || p.Kind == "LIQUIDATION" && p.PriceMode != "APPROVED_MATCHED_LIQUIDATION" ||
		p.QuantityRaw <= 0 || pin.MaxQtyRaw <= 0 || p.QuantityRaw > pin.MaxQtyRaw || p.ExecutionPriceRaw <= 0 || p.PriceTickRaw <= 0 || p.PriceMinRaw <= 0 || p.PriceMaxRaw < p.PriceMinRaw || p.ExecutionPriceRaw < p.PriceMinRaw || p.ExecutionPriceRaw > p.PriceMaxRaw || p.ExecutionPriceRaw%p.PriceTickRaw != 0 ||
		p.ObservedMS < p.Head.ObservedMS || p.ObservedMS > pin.DecisionMS || p.ExpiresMS <= pin.DecisionMS || p.ExpiresMS > pin.ExpiresMS || p.ExpiresMS > p.Head.ExpiresMS ||
		!rnLot(p.Scope, p.Debtor, false) || !rnLot(p.Scope, p.Opposite, false) || p.Debtor.Mode != "ISOLATED" || p.Opposite.Mode != "ISOLATED" ||
		p.Debtor.ID != p.Scope.DebtorLotID || p.Debtor.OwnerID != p.Scope.DebtorOwner || p.Debtor.Side != p.Scope.DebtorSide ||
		p.Opposite.ID == p.Debtor.ID || p.Opposite.OwnerID == p.Debtor.OwnerID || p.Opposite.Side == p.Debtor.Side ||
		p.Opposite.Custody.CustodyRef == p.Debtor.Custody.CustodyRef || p.Opposite.Custody.FundingEvidenceRef == p.Debtor.Custody.FundingEvidenceRef || p.Opposite.Custody.FundingSHA256 == p.Debtor.Custody.FundingSHA256 ||
		p.OppositeFeeClass != "ENTRY_BANKRUPTCY" && p.OppositeFeeClass != "EXPLICIT_ZERO" || p.OppositeFeeClass == "EXPLICIT_ZERO" && p.OppositeEntryRateRaw8 != 0 ||
		p.Kind == "LIQUIDATION" && p.OppositeFeeClass != "EXPLICIT_ZERO" {
		return z, fail
	}
	d, ok := riskPairedLegV1(p.Debtor, p.QuantityRaw, p.ExecutionPriceRaw, p.DebtorEntryRateRaw8, true)
	o, ook := riskPairedLegV1(p.Opposite, p.QuantityRaw, p.ExecutionPriceRaw, p.OppositeEntryRateRaw8, false)
	if !ok || !ook {
		return z, fail
	}
	if p.Kind == "ADL" {
		de, dok := rnAmount(d.EntryReleasedRaw)
		quote, qok := rnBankruptcyQuoteV1(de, d.RiskReleasedRaw, p.QuantityRaw, p.Debtor.Side)
		op, pok := rnSigned(o.TradingPnLRaw)
		due, fok := rnAmount(o.FeeDueRaw)
		if !dok || !qok || quote != p.ExecutionPriceRaw || !pok || !fok || rnSub(op, due).Sign() <= 0 {
			return z, fail
		}
	}
	dp, _ := rnSigned(d.TradingPnLRaw)
	op, _ := rnSigned(o.TradingPnLRaw)
	paid, _ := rnAmount(d.TradingDebitRaw)
	loss := new(big.Int).Neg(dp)
	deficit := rnSub(loss, paid)
	timing := rnAdd(dp, op)
	actual := rnSub(op, paid)
	a, _ := rnAmount(d.FeeUnpaidRaw)
	b, _ := rnAmount(o.FeeUnpaidRaw)
	z = RiskPairedAtomsV1{Debtor: d, Opposite: o, OrdinaryTimingGapRaw: timing.String(), TradingDeficitRaw: deficit.String(), ActualPairCashGapRaw: actual.String(), UnpaidFeeRaw: rnAdd(a, b).String()}
	z.BalancedADLComponentPossible = p.Kind == "ADL" && deficit.Sign() == 0 && timing.Sign() == 0 && actual.Sign() == 0 && d.FeePaidRaw == "0" && o.FeePaidRaw == "0"
	return z, nil
}
