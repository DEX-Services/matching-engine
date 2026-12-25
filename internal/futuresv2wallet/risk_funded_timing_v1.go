package futuresv2wallet

// Reviewed arithmetic only. No signed source, roles, cash, receipt or
// native mutation is produced by this function.
import (
	"errors"
	"math/big"
)

var ErrRiskFundedSettlementV1 = errors.New("actual separately authorized funded risk settlement unavailable")

type RiskFundedCashInputV1 struct {
	Kind                                                                                                                 string
	ActualLossRaw, ActualDebtorPaidRaw, ActualOppositeCreditRaw, ActualFeePaidRaw, ActualUnpaidFeeRaw                    string
	ApprovedCoverageRaw, ActualPriorTradingDeficitRaw, ActualEligibleTotalAfterTradeRaw, ActualEligibleHeldAfterTradeRaw string
	ClearingFundedRaw, ClearingPrincipalRaw, ClearingSurplusRaw                                                          string
}
type RiskFundedCashV1 struct {
	OrdinaryTimingGapRaw, NewTradingDeficitRaw, ActualPairCashGapRaw                                          string
	ClearingPrincipalAfterRaw, ClearingSurplusAfterRaw, ActualCoverageDebitRaw, EligibleTotalAfterCoverageRaw string
	PriorDeficitAfterCoverageRaw                                                                              string
}

// No positive fee without actual independently approved recipient, and
// no initial liquidation insolvency bridge inferred from clearing.
func CalculateRiskFundedCashV1(in RiskFundedCashInputV1) (RiskFundedCashV1, error) {
	var z RiskFundedCashV1
	if in.Kind != "ADL" && in.Kind != "LIQUIDATION" {
		return z, ErrRiskFundedSettlementV1
	}
	vals := []string{in.ActualLossRaw, in.ActualDebtorPaidRaw, in.ActualOppositeCreditRaw, in.ActualFeePaidRaw, in.ActualUnpaidFeeRaw, in.ApprovedCoverageRaw, in.ActualPriorTradingDeficitRaw, in.ActualEligibleTotalAfterTradeRaw, in.ActualEligibleHeldAfterTradeRaw, in.ClearingFundedRaw, in.ClearingPrincipalRaw, in.ClearingSurplusRaw}
	a := make([]*big.Int, len(vals))
	for i, v := range vals {
		y, ok := rnAmount(v)
		if !ok {
			return z, ErrRiskFundedSettlementV1
		}
		a[i] = y
	}
	l, d, c, fee, coverage, prior, t, h, f, p, s := a[0], a[1], a[2], a[3], a[5], a[6], a[7], a[8], a[9], a[10], a[11]
	if d.Cmp(l) > 0 || fee.Sign() != 0 || f.Sign() <= 0 || !f.IsInt64() || !p.IsInt64() || !s.IsInt64() || !rnAdd(p, s).IsInt64() || p.Cmp(f) > 0 || s.Sign() > 0 && p.Cmp(f) != 0 || t.Cmp(h) < 0 || coverage.Cmp(prior) > 0 || coverage.Cmp(c) > 0 || coverage.Cmp(rnSub(t, h)) > 0 || in.Kind == "LIQUIDATION" && coverage.Sign() != 0 {
		return z, ErrRiskFundedSettlementV1
	}
	newDef := rnSub(l, d)
	timing := rnSub(c, l)
	actual := rnSub(c, d)
	// L-D is NOT C-L. Without actual allocated separate settlement
	// source, refuse uncovered liquidation credit before any mutation.
	if newDef.Sign() != 0 {
		return z, ErrRiskFundedSettlementV1
	}
	np, ns := new(big.Int).Set(p), new(big.Int).Set(s)
	if timing.Sign() > 0 {
		fromS := rnMinV1(s, timing)
		ns.Sub(ns, fromS)
		rem := rnSub(timing, fromS)
		if rem.Cmp(p) > 0 {
			return z, ErrRiskFundedSettlementV1
		}
		np.Sub(np, rem)
	} else if timing.Sign() < 0 {
		gain := new(big.Int).Neg(timing)
		repay := rnMinV1(gain, rnSub(f, p))
		np.Add(np, repay)
		ns.Add(ns, rnSub(gain, repay))
	}
	nt := rnSub(t, coverage)
	pd := rnSub(prior, coverage)
	for _, x := range []*big.Int{np, ns, nt, pd} {
		if x.Sign() < 0 || len(x.String()) > 38 {
			return z, ErrRiskFundedSettlementV1
		}
	}
	if !np.IsInt64() || !ns.IsInt64() || !rnAdd(np, ns).IsInt64() || np.Cmp(f) > 0 || ns.Sign() > 0 && np.Cmp(f) != 0 || rnSub(rnAdd(p, s), rnAdd(np, ns)).Cmp(timing) != 0 {
		return z, ErrRiskFundedSettlementV1
	}
	return RiskFundedCashV1{timing.String(), newDef.String(), actual.String(), np.String(), ns.String(), coverage.String(), nt.String(), pd.String()}, nil
}
