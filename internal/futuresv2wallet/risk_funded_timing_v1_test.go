package futuresv2wallet

import "testing"

func TestRiskFundedTimingAndActualCoverageDistinct(t *testing.T) {
	i := RiskFundedCashInputV1{"ADL", "10", "10", "5", "0", "2", "4", "7", "25", "20", "10", "7", "0"}
	o, e := CalculateRiskFundedCashV1(i)
	if e != nil || o.OrdinaryTimingGapRaw != "-5" || o.NewTradingDeficitRaw != "0" || o.ClearingPrincipalAfterRaw != "10" || o.ClearingSurplusAfterRaw != "2" || o.PriorDeficitAfterCoverageRaw != "3" || o.EligibleTotalAfterCoverageRaw != "21" {
		t.Fatal(o, e)
	}
	i.ActualOppositeCreditRaw = "15"
	i.ClearingPrincipalRaw = "5"
	i.ClearingSurplusRaw = "0"
	i.ApprovedCoverageRaw = "0"
	o, e = CalculateRiskFundedCashV1(i)
	if e != nil || o.OrdinaryTimingGapRaw != "5" || o.ClearingPrincipalAfterRaw != "0" || o.ClearingSurplusAfterRaw != "0" {
		t.Fatal(o, e)
	}
	i.ClearingPrincipalRaw = "4"
	if _, e = CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("one-atom funded clearing shortage accepted")
	}
}
func TestRiskFundedNoInventedInsolvencyOrFeeCoverage(t *testing.T) {
	i := RiskFundedCashInputV1{"LIQUIDATION", "10", "9", "5", "0", "3", "0", "0", "25", "20", "10", "10", "0"}
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("actual insolvency funded by ordinary timing pool")
	}
	i.ActualDebtorPaidRaw = "10"
	i.ActualOppositeCreditRaw = "10"
	o, e := CalculateRiskFundedCashV1(i)
	if e != nil || o.PriorDeficitAfterCoverageRaw != "0" || o.NewTradingDeficitRaw != "0" {
		t.Fatal(o, e)
	}
	i.Kind = "ADL"
	i.ActualPriorTradingDeficitRaw = "4"
	i.ApprovedCoverageRaw = "5"
	if _, e = CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("coverage exceeds trading deficit/unpaid fee")
	}
	i.ActualPriorTradingDeficitRaw = "7"
	i.ActualEligibleHeldAfterTradeRaw = "21"
	if _, e = CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("coverage one atom beyond actual free cash")
	}
	i.ApprovedCoverageRaw = "0"
	i.ActualFeePaidRaw = "1"
	if _, e = CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("paid fee without recipient")
	}
}

func TestRiskFundedNativePoolInvariantAndSignedBound(t *testing.T) {
	i := RiskFundedCashInputV1{"ADL", "10", "10", "5", "0", "0", "0", "0", "20", "10", "10", "7", "1"}
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("surplus while principal underfunded")
	}
	i.ClearingFundedRaw = "0"
	i.ClearingPrincipalRaw = "0"
	i.ClearingSurplusRaw = "0"
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("zero original funded pool")
	}
	i.ClearingFundedRaw = "9223372036854775808"
	i.ClearingPrincipalRaw = "0"
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("funded signed bound")
	}
	i.ClearingFundedRaw = "9223372036854775807"
	i.ClearingPrincipalRaw = i.ClearingFundedRaw
	i.ClearingSurplusRaw = "1"
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("initial aggregate signed bound")
	}
	i.ClearingSurplusRaw = "0"
	if _, e := CalculateRiskFundedCashV1(i); e == nil {
		t.Fatal("post aggregate signed bound")
	}
}
