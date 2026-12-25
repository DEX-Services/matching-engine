package futuresv2wallet

import (
	"bytes"
	"errors"
	"math"
	"math/big"
)

var ErrRiskDeferredPayableV1 = errors.New("exact independently approved deferred trading shortfall payable or funded allocation unavailable")

type RiskDeferredShortfallV1 struct {
	ActualLossRaw, ActualDebtorPaidRaw, GrossBeneficiaryProfitRaw                         string
	PaidFeeRaw, UnpaidFeeRaw, ClearingFundedRaw, ClearingPrincipalRaw, ClearingSurplusRaw string
}
type RiskDeferredShortfallAtomsV1 struct {
	OrdinaryTimingGapRaw, ActualPairCashGapRaw, ActualImmediateCreditRaw, DeferredPayableRaw, ClearingCashCreditRaw, ClearingReceivableRaw, ActualClearingNetRaw, ClearingPrincipalAfterRaw, ClearingSurplusAfterRaw string
}

// Pure source arithmetic only: C-L timing, L-D real insolvency,
// C>=L: actual timing draw and beneficiary payable. C<L: actual
// debtor cash beneficiary first, residual cash to ordinary clearing,
// distinct nonspendable claims sum L-D. No claim is funded cash.
func CalculateRiskDeferredShortfallV1(in RiskDeferredShortfallV1) (RiskDeferredShortfallAtomsV1, error) {
	var z RiskDeferredShortfallAtomsV1
	vals := []string{in.ActualLossRaw, in.ActualDebtorPaidRaw, in.GrossBeneficiaryProfitRaw, in.PaidFeeRaw, in.UnpaidFeeRaw, in.ClearingFundedRaw, in.ClearingPrincipalRaw, in.ClearingSurplusRaw}
	a := make([]*big.Int, len(vals))
	for k, v := range vals {
		x, ok := rnAmount(v)
		if !ok {
			return z, ErrRiskDeferredPayableV1
		}
		a[k] = x
	}
	l, d, c, fee, f, p, s := a[0], a[1], a[2], a[3], a[5], a[6], a[7]
	if d.Cmp(l) > 0 || fee.Sign() != 0 || f.Sign() <= 0 || !f.IsInt64() || !p.IsInt64() || !s.IsInt64() || !rnAdd(p, s).IsInt64() || p.Cmp(f) > 0 || s.Sign() > 0 && p.Cmp(f) != 0 {
		return z, ErrRiskDeferredPayableV1
	}
	deficit := rnSub(l, d)
	timing := rnSub(c, l)
	cash := rnI(0)
	benefPay := rnI(0)
	clearCash := rnI(0)
	clearRec := rnI(0)
	net := rnI(0)
	if timing.Sign() >= 0 {
		cash = rnAdd(d, timing)
		benefPay = rnSub(c, cash)
		net = new(big.Int).Set(timing)
	} else {
		cash = rnMinV1(c, d)
		benefPay = rnSub(c, cash)
		due := new(big.Int).Neg(timing)
		clearCash = rnMinV1(due, rnSub(d, cash))
		clearRec = rnSub(due, clearCash)
		net.Neg(clearCash)
	}
	actual := rnSub(cash, d)
	if actual.Cmp(net) != 0 || rnAdd(benefPay, clearRec).Cmp(deficit) != 0 {
		return z, ErrRiskDeferredPayableV1
	}
	np, ns := new(big.Int).Set(p), new(big.Int).Set(s)
	if net.Sign() > 0 {
		fromS := rnMinV1(s, net)
		ns.Sub(ns, fromS)
		rem := rnSub(net, fromS)
		if rem.Cmp(p) > 0 {
			return z, ErrRiskDeferredPayableV1
		}
		np.Sub(np, rem)
	} else if net.Sign() < 0 {
		gain := new(big.Int).Neg(net)
		repay := rnMinV1(gain, rnSub(f, p))
		np.Add(np, repay)
		ns.Add(ns, rnSub(gain, repay))
	}
	if np.Sign() < 0 || ns.Sign() < 0 || np.Cmp(f) > 0 || !np.IsInt64() || !ns.IsInt64() || !rnAdd(np, ns).IsInt64() || ns.Sign() > 0 && np.Cmp(f) != 0 || rnSub(rnAdd(p, s), rnAdd(np, ns)).Cmp(net) != 0 {
		return z, ErrRiskDeferredPayableV1
	}
	return RiskDeferredShortfallAtomsV1{timing.String(), actual.String(), cash.String(), benefPay.String(), clearCash.String(), clearRec.String(), net.String(), np.String(), ns.String()}, nil
}

type RiskPayableBalanceV1 struct {
	PayableRef, OriginalSHA256, IncidentID, Lane, Symbol, Asset, OwnerID, CustodyRef, FundingRef, FundingSHA256, RecipientKind string
	TotalRaw, PaidRaw, OutstandingRaw                                                                                          string
}
type RiskPayableAllocationV1 struct {
	PayableRef, OriginalSHA256, OwnerID, CustodyRef, AmountRaw, ExpectedPaidRaw, RecipientKind string
}
type RiskPayableAllocationResultV1 struct{ PayableRef, PaidAfterRaw, OutstandingAfterRaw string }

// Independently approved allocation is explicit; no fabricated priority,
// FIFO selection, inferred cash or unrelated beneficiary. Actual native
// coverage/sink debit and current recipient CAS remain separate evidence.
func CalculateRiskPayableAllocationsV1(rows []RiskPayableBalanceV1, approved []RiskPayableAllocationV1, actualCoverageRaw, actualOutstandingRaw string) ([]RiskPayableAllocationResultV1, error) {
	fail := ErrRiskDeferredPayableV1
	if len(rows) == 0 || len(rows) > 8192 || len(approved) == 0 || len(approved) > 8192 {
		return nil, fail
	}
	rows = append([]RiskPayableBalanceV1(nil), rows...)
	approved = append([]RiskPayableAllocationV1(nil), approved...)
	cover, ok := rnAmount(actualCoverageRaw)
	out, ook := rnAmount(actualOutstandingRaw)
	if !ok || !ook || cover.Sign() <= 0 || cover.Cmp(out) > 0 {
		return nil, fail
	}
	seen := map[string]RiskPayableBalanceV1{}
	originals := map[string]bool{}
	total := rnI(0)
	var scope RiskPayableBalanceV1
	for j, r := range rows {
		if !ownerModeIDsV3(r.PayableRef, r.IncidentID, r.OwnerID, r.CustodyRef, r.FundingRef) || !ownerModeDigestsV3(r.OriginalSHA256, r.FundingSHA256) || r.Asset != "BI2XUSD" || (r.RecipientKind != "BENEFICIARY" && r.RecipientKind != "CLEARING") ||
			!(r.Lane == "STOCK_NINE" && ownerModeStockV3(r.Symbol) || r.Lane == "BI2X_ONLY" && r.Symbol == "BI2X-BI2XUSD") {
			return nil, fail
		}
		if j == 0 {
			scope = r
		} else if r.IncidentID != scope.IncidentID || r.Lane != scope.Lane || r.Symbol != scope.Symbol || r.Asset != scope.Asset {
			return nil, fail
		}
		if _, dup := seen[r.PayableRef]; dup || originals[r.OriginalSHA256] {
			return nil, fail
		}
		seen[r.PayableRef] = r
		originals[r.OriginalSHA256] = true
		x, xok := rnAmount(r.TotalRaw)
		y, yok := rnAmount(r.PaidRaw)
		z, zok := rnAmount(r.OutstandingRaw)
		if !xok || !yok || !zok || x.Sign() <= 0 || rnSub(x, y).Cmp(z) != 0 {
			return nil, fail
		}
		total.Add(total, z)
	}
	if total.Cmp(out) != 0 {
		return nil, fail
	}
	res := []RiskPayableAllocationResultV1{}
	used := map[string]bool{}
	sum := rnI(0)
	for _, a := range approved {
		r, ok := seen[a.PayableRef]
		if !ok || used[a.PayableRef] || a.OriginalSHA256 != r.OriginalSHA256 || a.OwnerID != r.OwnerID || a.CustodyRef != r.CustodyRef || a.RecipientKind != r.RecipientKind || a.ExpectedPaidRaw != r.PaidRaw {
			return nil, fail
		}
		used[a.PayableRef] = true
		q, qok := rnAmount(a.AmountRaw)
		b, _ := rnAmount(r.PaidRaw)
		c, _ := rnAmount(r.OutstandingRaw)
		if !qok || q.Sign() <= 0 || q.Cmp(c) > 0 {
			return nil, fail
		}
		sum.Add(sum, q)
		res = append(res, RiskPayableAllocationResultV1{a.PayableRef, rnAdd(b, q).String(), rnSub(c, q).String()})
	}
	if sum.Cmp(cover) != 0 {
		return nil, fail
	}
	return res, nil
}

type RiskClearingCollectionAtomsV1 struct{ PrincipalAfterRaw, SurplusAfterRaw string }

func CalculateRiskPayableClearingCashV1(fundedRaw, principalRaw, surplusRaw, actualAllocationRaw string) (RiskClearingCollectionAtomsV1, error) {
	var z RiskClearingCollectionAtomsV1
	f, fok := rnAmount(fundedRaw)
	p, pok := rnAmount(principalRaw)
	s, sok := rnAmount(surplusRaw)
	a, aok := rnAmount(actualAllocationRaw)
	if !fok || !pok || !sok || !aok || f.Sign() <= 0 || a.Sign() <= 0 || !f.IsInt64() || !p.IsInt64() || !s.IsInt64() || !rnAdd(p, s).IsInt64() || p.Cmp(f) > 0 || s.Sign() > 0 && p.Cmp(f) != 0 {
		return z, ErrRiskDeferredPayableV1
	}
	repay := rnMinV1(rnSub(f, p), a)
	np := rnAdd(p, repay)
	ns := rnAdd(s, rnSub(a, repay))
	if !rnAdd(np, ns).IsInt64() || rnSub(rnAdd(np, ns), rnAdd(p, s)).Cmp(a) != 0 {
		return z, ErrRiskDeferredPayableV1
	}
	return RiskClearingCollectionAtomsV1{np.String(), ns.String()}, nil
}

// Independently authenticated supplemental native credit original. The
// earlier ADL native receipt stays unchanged; this verifier validates
// only the ordered same-XID wallet credit extension to its current tail.
type RiskPayableWalletCreditOriginalV1 struct {
	Version                                                                                               int
	EffectID, IncidentID, PayableRef, PayableOriginalSHA256, AllocationPlanSHA256, CoverageOriginalSHA256 string
	Ordinal                                                                                               int64
	RecipientKind, AmountRaw, PaidBeforeRaw, PaidAfterRaw                                                 string
	BeforeCustody, AfterCustody                                                                           RiskNativeCustodyV1
	NativeTxID                                                                                            string
}
type RiskPayableWalletCreditPinV1 struct {
	ActualOriginalSHA256, ActualSameXIDProofSHA256, CurrentIndependentSourceProofSHA256 string
}
type RiskPayableWalletCreditInputV1 struct {
	Original []byte
	Pin      RiskPayableWalletCreditPinV1
}

func VerifyRiskPayableWalletCreditTailV1(effectID, incidentID, nativeTxID string, originalADLAfter, actualCurrent RiskNativeCustodyV1, proof []RiskPayableWalletCreditInputV1) (RiskNativeCustodyV1, error) {
	var z RiskNativeCustodyV1
	fail := ErrRiskDeferredPayableV1
	if !ownerModeIDsV3(effectID, incidentID) || !rnCustody(originalADLAfter) || !rnCustody(actualCurrent) || len(proof) == 0 || len(proof) > 8192 {
		return z, fail
	}
	tx, ok := rnAmount(nativeTxID)
	if !ok || tx.Sign() <= 0 {
		return z, fail
	}
	owned := make([]RiskPayableWalletCreditInputV1, len(proof))
	budget := int64(0)
	for j, x := range proof {
		if len(x.Original) == 0 || len(x.Original) > 16384 {
			return z, fail
		}
		budget += int64(len(x.Original))
		if budget > 64<<20 {
			return z, fail
		}
		owned[j] = RiskPayableWalletCreditInputV1{Original: bytes.Clone(x.Original), Pin: x.Pin}
	}
	prior := originalADLAfter
	seen := map[string]bool{}
	originals := map[string]bool{}
	ordinal := int64(0)
	var allocation, coverage string
	for _, x := range owned {
		var p RiskPayableWalletCreditOriginalV1
		if !ownerModeDigestsV3(x.Pin.ActualOriginalSHA256, x.Pin.ActualSameXIDProofSHA256, x.Pin.CurrentIndependentSourceProofSHA256) || originals[x.Pin.ActualOriginalSHA256] || ownerModeDigestV3(x.Original) != x.Pin.ActualOriginalSHA256 || !rnDecodeV1(x.Original, &p, 16384) || p.Version != 1 ||
			p.EffectID != effectID || p.IncidentID != incidentID || p.NativeTxID != nativeTxID || p.RecipientKind != "BENEFICIARY" || p.Ordinal <= ordinal || !ownerModeIDsV3(p.PayableRef) || seen[p.PayableRef] ||
			!ownerModeDigestsV3(p.PayableOriginalSHA256, p.AllocationPlanSHA256, p.CoverageOriginalSHA256) || p.BeforeCustody != prior || !rnCustody(p.AfterCustody) || !rnSameCustody(prior, p.AfterCustody) ||
			prior.Version == math.MaxInt64 || p.AfterCustody.Version != prior.Version+1 || p.AfterCustody.CustodySHA256 == prior.CustodySHA256 || p.AfterCustody.HeldRaw != prior.HeldRaw {
			return z, fail
		}
		if ordinal == 0 {
			allocation = p.AllocationPlanSHA256
			coverage = p.CoverageOriginalSHA256
		} else if allocation != p.AllocationPlanSHA256 || coverage != p.CoverageOriginalSHA256 {
			return z, fail
		}
		a, aok := rnAmount(p.AmountRaw)
		b, bok := rnAmount(p.PaidBeforeRaw)
		c, cok := rnAmount(p.PaidAfterRaw)
		bt, _ := rnAmount(prior.TotalRaw)
		at, _ := rnAmount(p.AfterCustody.TotalRaw)
		if !aok || !bok || !cok || a.Sign() <= 0 || rnAdd(b, a).Cmp(c) != 0 || rnAdd(bt, a).Cmp(at) != 0 {
			return z, fail
		}
		seen[p.PayableRef] = true
		originals[x.Pin.ActualOriginalSHA256] = true
		ordinal = p.Ordinal
		prior = p.AfterCustody
	}
	if prior != actualCurrent {
		return z, fail
	}
	return prior, nil
}

type RiskPayableDischargeStatusV1 struct {
	ActualDebtorRemainingRaw int64
	OutstandingRaw, PaidRaw  string
	PayablesDischarged       bool
}

// Payable portion only, not an authorization to retire or transfer an
// epoch. Original claim IDs survive; zero debtor quantity is NOT payment.
func RiskPayableDischargeStatusForV1(rows []RiskPayableBalanceV1, debtorRemaining int64, actualPaidRaw, actualOutstandingRaw, independentRosterProofSHA256 string) (RiskPayableDischargeStatusV1, error) {
	var z RiskPayableDischargeStatusV1
	fail := ErrRiskDeferredPayableV1
	if debtorRemaining < 0 || len(rows) > 8192 || !ownerModeDigestsV3(independentRosterProofSHA256) {
		return z, fail
	}
	paid, pok := rnAmount(actualPaidRaw)
	out, ook := rnAmount(actualOutstandingRaw)
	if !pok || !ook {
		return z, fail
	}
	owned := append([]RiskPayableBalanceV1(nil), rows...)
	seen := map[string]bool{}
	originals := map[string]bool{}
	p, o := rnI(0), rnI(0)
	var scope RiskPayableBalanceV1
	for j, r := range owned {
		if !ownerModeIDsV3(r.PayableRef, r.IncidentID, r.OwnerID, r.CustodyRef, r.FundingRef) || !ownerModeDigestsV3(r.OriginalSHA256, r.FundingSHA256) || seen[r.PayableRef] || originals[r.OriginalSHA256] || r.Asset != "BI2XUSD" || (r.RecipientKind != "BENEFICIARY" && r.RecipientKind != "CLEARING") || !(r.Lane == "STOCK_NINE" && ownerModeStockV3(r.Symbol) || r.Lane == "BI2X_ONLY" && r.Symbol == "BI2X-BI2XUSD") {
			return z, fail
		}
		if j == 0 {
			scope = r
		} else if r.IncidentID != scope.IncidentID || r.Lane != scope.Lane || r.Asset != scope.Asset || r.Symbol != scope.Symbol {
			return z, fail
		}
		a, aok := rnAmount(r.TotalRaw)
		b, bok := rnAmount(r.PaidRaw)
		c, cok := rnAmount(r.OutstandingRaw)
		if !aok || !bok || !cok || a.Sign() <= 0 || rnAdd(b, c).Cmp(a) != 0 {
			return z, fail
		}
		seen[r.PayableRef] = true
		originals[r.OriginalSHA256] = true
		p.Add(p, b)
		o.Add(o, c)
	}
	if p.Cmp(paid) != 0 || o.Cmp(out) != 0 {
		return z, fail
	}
	return RiskPayableDischargeStatusV1{debtorRemaining, o.String(), p.String(), o.Sign() == 0}, nil
}
