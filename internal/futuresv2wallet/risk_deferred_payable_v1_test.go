package futuresv2wallet

import "testing"

func TestRiskDeferredShortfallActualCashPayableAndTiming(t *testing.T) {
	in := RiskDeferredShortfallV1{"10", "9", "15", "0", "2", "10", "10", "0"}
	x, e := CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.OrdinaryTimingGapRaw != "5" || x.ActualPairCashGapRaw != "5" || x.ActualImmediateCreditRaw != "14" || x.DeferredPayableRaw != "1" || x.ClearingPrincipalAfterRaw != "5" {
		t.Fatal(x, e)
	}
	in.ClearingPrincipalRaw = "4"
	if _, e = CalculateRiskDeferredShortfallV1(in); e == nil {
		t.Fatal("one atom ordinary timing shortage")
	}
	in.ClearingPrincipalRaw = "10"
	in.ActualDebtorPaidRaw = "0"
	in.GrossBeneficiaryProfitRaw = "5"
	x, e = CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.ActualImmediateCreditRaw != "0" || x.DeferredPayableRaw != "5" || x.ClearingCashCreditRaw != "0" || x.ClearingReceivableRaw != "5" || x.ClearingSurplusAfterRaw != "0" {
		t.Fatal(x, e)
	}
	in.ActualDebtorPaidRaw = "2"
	x, e = CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.ActualImmediateCreditRaw != "2" || x.DeferredPayableRaw != "3" || x.ClearingCashCreditRaw != "0" || x.ClearingReceivableRaw != "5" {
		t.Fatal(x, e)
	}
	in.ActualDebtorPaidRaw = "5"
	x, e = CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.ActualImmediateCreditRaw != "5" || x.DeferredPayableRaw != "0" || x.OrdinaryTimingGapRaw != "-5" || x.ClearingReceivableRaw != "5" || x.ClearingSurplusAfterRaw != "0" {
		t.Fatal(x, e)
	}
	in.ActualDebtorPaidRaw = "9"
	x, e = CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.ActualImmediateCreditRaw != "5" || x.DeferredPayableRaw != "0" || x.ClearingCashCreditRaw != "4" || x.ClearingReceivableRaw != "1" || x.ClearingSurplusAfterRaw != "4" {
		t.Fatal(x, e)
	}
	in.ActualDebtorPaidRaw = "10"
	x, e = CalculateRiskDeferredShortfallV1(in)
	if e != nil || x.ActualImmediateCreditRaw != "5" || x.DeferredPayableRaw != "0" || x.ClearingCashCreditRaw != "5" || x.ClearingReceivableRaw != "0" {
		t.Fatal(x, e)
	}
	in.PaidFeeRaw = "1"
	if _, e = CalculateRiskDeferredShortfallV1(in); e == nil {
		t.Fatal("unverified fee recipient")
	}
}
func TestRiskDeferredPayableExactPartialAndReplay(t *testing.T) {
	a := RiskPayableBalanceV1{"pay-1", rnTestHash("original1"), "incident", "STOCK_NINE", "BTC-BI2XUSD", "BI2XUSD", "beneficiary1", "custody1", "fund1", rnTestHash("fund1"), "BENEFICIARY", "3", "0", "3"}
	b := RiskPayableBalanceV1{"pay-2", rnTestHash("original2"), "incident", "STOCK_NINE", "BTC-BI2XUSD", "BI2XUSD", "beneficiary2", "custody2", "fund2", rnTestHash("fund2"), "CLEARING", "2", "0", "2"}
	grant := []RiskPayableAllocationV1{{a.PayableRef, a.OriginalSHA256, a.OwnerID, a.CustodyRef, "2", "0", a.RecipientKind}}
	z, e := CalculateRiskPayableAllocationsV1([]RiskPayableBalanceV1{a, b}, grant, "2", "5")
	if e != nil || len(z) != 1 || z[0].PaidAfterRaw != "2" || z[0].OutstandingAfterRaw != "1" {
		t.Fatal(z, e)
	}
	a.PaidRaw = "2"
	a.OutstandingRaw = "1"
	if _, e = CalculateRiskPayableAllocationsV1([]RiskPayableBalanceV1{a, b}, grant, "2", "3"); e == nil {
		t.Fatal("duplicate or stale original payout")
	}
	grant = []RiskPayableAllocationV1{{a.PayableRef, a.OriginalSHA256, a.OwnerID, a.CustodyRef, "1", "2", a.RecipientKind}, {b.PayableRef, b.OriginalSHA256, b.OwnerID, b.CustodyRef, "2", "0", b.RecipientKind}}
	z, e = CalculateRiskPayableAllocationsV1([]RiskPayableBalanceV1{a, b}, grant, "3", "3")
	if e != nil || len(z) != 2 || z[0].OutstandingAfterRaw != "0" || z[1].OutstandingAfterRaw != "0" {
		t.Fatal(z, e)
	}
	grant[0].AmountRaw = "2"
	if _, e = CalculateRiskPayableAllocationsV1([]RiskPayableBalanceV1{a, b}, grant, "3", "3"); e == nil {
		t.Fatal("one atom overpay")
	}
	grant[0].AmountRaw = "1"
	grant[1].OwnerID = "other"
	if _, e = CalculateRiskPayableAllocationsV1([]RiskPayableBalanceV1{a, b}, grant, "3", "3"); e == nil {
		t.Fatal("other beneficiary")
	}
}

func TestRiskDeferredActualClearingCollectionCashOnly(t *testing.T) {
	x, e := CalculateRiskPayableClearingCashV1("10", "7", "0", "5")
	if e != nil || x.PrincipalAfterRaw != "10" || x.SurplusAfterRaw != "2" {
		t.Fatal(x, e)
	}
	if _, e = CalculateRiskPayableClearingCashV1("9223372036854775807", "9223372036854775807", "0", "1"); e == nil {
		t.Fatal("one atom collection aggregate overflow")
	}
	if _, e = CalculateRiskPayableClearingCashV1("10", "7", "1", "5"); e == nil {
		t.Fatal("invalid pre-funding pool")
	}
}

func TestRiskPayableSameOwnerADLOriginalThenOrderedCashTail(t *testing.T) {
	before := RiskNativeCustodyV1{OwnerID: "eligible-same-owner", CustodyRef: "custody", FundingEvidenceRef: "fund", FundingSHA256: rnTestHash("fund"), CustodySHA256: rnTestHash("actual ADL after debit"), TotalRaw: "20", HeldRaw: "5", Version: 4}
	a := before
	a.TotalRaw = "21"
	a.Version = 5
	a.CustodySHA256 = rnTestHash("actual first original payable credit")
	b := a
	b.TotalRaw = "23"
	b.Version = 6
	b.CustodySHA256 = rnTestHash("actual second original payable credit")
	item := func(ref string, ord int64, x, y RiskNativeCustodyV1, q string) RiskPayableWalletCreditInputV1 {
		d := RiskPayableWalletCreditOriginalV1{Version: 1, EffectID: "adl-actual", IncidentID: "incident", PayableRef: ref, PayableOriginalSHA256: rnTestHash(ref + " immutable original"), AllocationPlanSHA256: rnTestHash("exact independent allocation"), CoverageOriginalSHA256: rnTestHash("actual eligible debit and sink credit"), Ordinal: ord, RecipientKind: "BENEFICIARY", AmountRaw: q, PaidBeforeRaw: "0", PaidAfterRaw: q, BeforeCustody: x, AfterCustody: y, NativeTxID: "1000"}
		raw := rnTestJSON(t, d)
		return RiskPayableWalletCreditInputV1{raw, RiskPayableWalletCreditPinV1{ownerModeDigestV3(raw), rnTestHash("sameXID original posting witness"), rnTestHash("independent current source proof")}}
	}
	proof := []RiskPayableWalletCreditInputV1{item("claim-1", 1, before, a, "1"), item("claim-2", 3, a, b, "2")}
	got, e := VerifyRiskPayableWalletCreditTailV1("adl-actual", "incident", "1000", before, b, proof)
	if e != nil || got != b || before.TotalRaw != "20" {
		t.Fatal(got, e)
	}
	if _, e = VerifyRiskPayableWalletCreditTailV1("adl-actual", "incident", "1000", before, b, []RiskPayableWalletCreditInputV1{proof[1], proof[0]}); e == nil {
		t.Fatal("out-of-order same-owner posting")
	}
	if _, e = VerifyRiskPayableWalletCreditTailV1("adl-actual", "incident", "1000", before, b, []RiskPayableWalletCreditInputV1{proof[0], proof[0]}); e == nil {
		t.Fatal("same immutable receipt replayed")
	}
	if _, e = VerifyRiskPayableWalletCreditTailV1("adl-actual", "incident", "1000", before, a, proof); e == nil {
		t.Fatal("wrong final actual custody")
	}
}
func TestRiskPayableZeroDebtorQtyDoesNotDischargeOriginalClaims(t *testing.T) {
	x, e := CalculateRiskDeferredShortfallV1(RiskDeferredShortfallV1{"10", "2", "5", "0", "0", "10", "10", "0"})
	if e != nil || x.ActualImmediateCreditRaw != "2" || x.DeferredPayableRaw != "3" || x.ClearingReceivableRaw != "5" {
		t.Fatal(x, e)
	}
	claims := []RiskPayableBalanceV1{
		{"beneficiary-claim", rnTestHash("immutable beneficiary original"), "incident", "STOCK_NINE", "BTC-BI2XUSD", "BI2XUSD", "beneficiary", "custody", "fund", rnTestHash("beneficiary fund"), "BENEFICIARY", "3", "0", "3"},
		{"clearing-claim", rnTestHash("immutable clearing original"), "incident", "STOCK_NINE", "BTC-BI2XUSD", "BI2XUSD", "clearing", "clearing-custody", "clearing-fund", rnTestHash("clearing fund"), "CLEARING", "5", "0", "5"},
	}
	pin := rnTestHash("actual complete immutable original roster and current source")
	st, e := RiskPayableDischargeStatusForV1(claims, 0, "0", "8", pin)
	if e != nil || st.PayablesDischarged || st.OutstandingRaw != "8" {
		t.Fatal(st, e)
	}
	// An exact independently approved allocation can select clearing here.
	// It is NOT an inferred FIFO/priority from initial debtor-cash rule.
	c := claims[1]
	p := []RiskPayableAllocationV1{{c.PayableRef, c.OriginalSHA256, c.OwnerID, c.CustodyRef, "2", "0", "CLEARING"}}
	z, e := CalculateRiskPayableAllocationsV1(claims, p, "2", "8")
	if e != nil || len(z) != 1 || z[0].OutstandingAfterRaw != "3" {
		t.Fatal(z, e)
	}
	restored := append([]RiskPayableBalanceV1(nil), claims...)
	restored[1].PaidRaw = z[0].PaidAfterRaw
	restored[1].OutstandingRaw = z[0].OutstandingAfterRaw
	for j := 0; j < 2; j++ {
		st, e = RiskPayableDischargeStatusForV1(restored, 0, "2", "6", pin)
		if e != nil || st.PayablesDischarged || st.OutstandingRaw != "6" || restored[0].PayableRef != claims[0].PayableRef || restored[1].OriginalSHA256 != claims[1].OriginalSHA256 {
			t.Fatal(st, e)
		}
	}
	if _, e = CalculateRiskPayableAllocationsV1(restored, p, "2", "6"); e == nil {
		t.Fatal("old allocation replay")
	}
	restored[0].PaidRaw = "3"
	restored[0].OutstandingRaw = "0"
	restored[1].PaidRaw = "5"
	restored[1].OutstandingRaw = "0"
	st, e = RiskPayableDischargeStatusForV1(restored, 0, "8", "0", pin)
	if e != nil || !st.PayablesDischarged {
		t.Fatal(st, e)
	}
}
