package futuresv2wallet

import "testing"

func rpPlanV1(t *testing.T) (RiskPairedPlanV2, RiskPairedPinV2) {
	t.Helper()
	s := RiskNativeScopeV1{"incident", "release", "STOCK_NINE", "BI2XUSD", "BTC-BI2XUSD", "debtor", "debtor-lot", "LONG", "ISOLATED", "policy", rnTestHash("policy"), 9}
	p := RiskPairedPlanV2{Version: 2, Scope: s, Head: rnTestHead(s, 1), Kind: "ADL", PriceMode: "ALLOCATED_BANKRUPTCY", EffectID: "actual-synthetic-effect", ApprovalSHA256: rnTestHash("approved effect"), PricePolicyRef: "explicit-synthetic-price-policy", PricePolicySHA256: rnTestHash("explicit synthetic price policy"), PriceProofSHA256: rnTestHash("exact synthetic execution price"), PriceBoundsSHA256: rnTestHash("synthetic exact tick bounds"),
		QuantityRaw: 3, ExecutionPriceRaw: 1000000000000, PriceTickRaw: 1, PriceMinRaw: 1, PriceMaxRaw: 2000000000000, ObservedMS: 100000, ExpiresMS: 101000,
		Debtor: rnTestLot(s, "debtor-lot", "debtor", "LONG", 10, 1000, 0, "2000", "2000", "1000"), Opposite: rnTestLot(s, "eligible-lot", "opposite", "SHORT", 10, 300, 0, "2000", "1000", "300"), DebtorFeePolicySHA256: rnTestHash("synthetic fee zero independently explicit"), OppositeFeePolicySHA256: rnTestHash("synthetic opposite fee zero"), OppositeFeeClass: "EXPLICIT_ZERO"}
	pin := RiskPairedPinV2{IndependentPlanProofSHA256: rnTestHash("synthetic independent proof"), ApprovalSHA256: p.ApprovalSHA256, PricePolicySHA256: p.PricePolicySHA256, PriceProofSHA256: p.PriceProofSHA256, PriceBoundsSHA256: p.PriceBoundsSHA256, DebtorFeePolicySHA256: p.DebtorFeePolicySHA256, OppositeFeePolicySHA256: p.OppositeFeePolicySHA256, Scope: s, DecisionMS: 100001, MaxQtyRaw: 4, ExpiresMS: 101500}
	return p, pin
}
func rpCalculateV1(t *testing.T, p RiskPairedPlanV2, pin RiskPairedPinV2) (RiskPairedAtomsV1, error) {
	t.Helper()
	raw := rnTestJSON(t, p)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	return CalculateRiskPairedAtomsV2(raw, pin)
}
func TestRiskPairedAtomsExactFundedADL(t *testing.T) {
	p, pin := rpPlanV1(t)
	got, err := rpCalculateV1(t, p, pin)
	if err != nil || !got.BalancedADLComponentPossible || got.Debtor.EntryReleasedRaw != "600" || got.Debtor.RiskReleasedRaw != 300 || got.Debtor.TradingDebitRaw != "300" || got.Opposite.TradingCreditRaw != "300" ||
		got.Debtor.NextTotalRaw != "1700" || got.Opposite.NextTotalRaw != "1300" || got.Debtor.NextHeldRaw != "700" || got.Opposite.NextHeldRaw != "210" || got.Debtor.NextQtyRaw != 7 || got.TradingDeficitRaw != "0" || got.OrdinaryTimingGapRaw != "0" || got.ActualPairCashGapRaw != "0" {
		t.Fatalf("exact actual paired component arithmetic: %+v %v", got, err)
	}
}
func TestRiskPairedAtomsDeficitNotTimingOrUnpaidFee(t *testing.T) {
	p, pin := rpPlanV1(t)
	p.Kind = "LIQUIDATION"
	p.PriceMode = "APPROVED_MATCHED_LIQUIDATION"
	p.Debtor.RiskRaw = 500
	p.Debtor.FeeRaw = 20
	p.Debtor.Custody.HeldRaw = "520"
	p.DebtorEntryRateRaw8 = 2000000
	// opposite prior entry different: allocated entry 660, current exit 300;
	// actual opposite profit 360, true timing gap 60, unpaid debtor loss 150.
	p.Opposite.EntryNotionalRaw = "2200"
	got, err := rpCalculateV1(t, p, pin)
	if err != nil || got.BalancedADLComponentPossible || got.Debtor.TradingDebitRaw != "150" || got.Opposite.TradingCreditRaw != "360" || got.OrdinaryTimingGapRaw != "60" ||
		got.TradingDeficitRaw != "150" || got.ActualPairCashGapRaw != "210" || got.Debtor.FeeDueRaw != "12" || got.Debtor.FeePaidRaw != "6" || got.UnpaidFeeRaw != "6" {
		t.Fatalf("distinct actual loss/ordinary timing/fee: %+v %v", got, err)
	}
	// The actual completed liquidation fill remains 100 and its loss is
	// not repriced. A new ADL at 100 would be wrong: allocated bankruptcy
	// long price for E600,R150,q3 is 150.
	p.Kind = "ADL"
	p.PriceMode = "ALLOCATED_BANKRUPTCY"
	if _, e := rpCalculateV1(t, p, pin); e == nil {
		t.Fatal("ADL accepted completed liquidation execution price")
	}
}
func TestRiskPairedAtomsFinalExactRemainingAndPricePin(t *testing.T) {
	p, pin := rpPlanV1(t)
	p.QuantityRaw = 3
	p.Debtor.QtyRaw = 3
	p.Debtor.EntryNotionalRaw = "601"
	p.Debtor.RiskRaw = 301
	p.Debtor.FeeRaw = 7
	p.Debtor.Custody.HeldRaw = "308"
	p.Opposite.QtyRaw = 3
	p.Opposite.EntryNotionalRaw = "601"
	p.Opposite.RiskRaw = 90
	p.Opposite.FeeRaw = 5
	p.Opposite.Custody.HeldRaw = "95"
	got, err := rpCalculateV1(t, p, pin)
	if err != nil || !got.BalancedADLComponentPossible || got.Debtor.EntryReleasedRaw != "601" || got.Debtor.RiskReleasedRaw != 301 || got.Debtor.FeeReleasedRaw != 7 || got.Debtor.NextEntryRaw != "0" || got.Opposite.NextQtyRaw != 0 || got.Debtor.NextHeldRaw != "0" {
		t.Fatal(got, err)
	}
	// A different execution-price proof is not implicitly trusted just
	// because the mark or approved ref still looks the same.
	p.PriceProofSHA256 = rnTestHash("substituted price")
	if _, e := rpCalculateV1(t, p, pin); e == nil {
		t.Fatal("substituted independently pinned price proof accepted")
	}
	p.PriceProofSHA256 = pin.PriceProofSHA256
	p.QuantityRaw = 5
	if _, e := rpCalculateV1(t, p, pin); e == nil {
		t.Fatal("quantity beyond actual cap accepted")
	}
}
func TestRiskPairedAtomsWrongScopeAndFeeDisposition(t *testing.T) {
	p, pin := rpPlanV1(t)
	p.Opposite.Custody.FundingEvidenceRef = p.Debtor.Custody.FundingEvidenceRef
	if _, e := rpCalculateV1(t, p, pin); e == nil {
		t.Fatal("shared funding evidence accepted")
	}
	p, pin = rpPlanV1(t)
	p.OppositeFeeClass = "EXPLICIT_ZERO"
	p.OppositeEntryRateRaw8 = 1
	if _, e := rpCalculateV1(t, p, pin); e == nil {
		t.Fatal("zero class substituted positive rate")
	}
	p, pin = rpPlanV1(t)
	p.DebtorEntryRateRaw8 = 2000000
	p.Debtor.FeeRaw = 20
	p.Debtor.Custody.HeldRaw = "1020"
	g, e := rpCalculateV1(t, p, pin)
	if e != nil || g.BalancedADLComponentPossible || g.Debtor.FeePaidRaw != "6" {
		t.Fatal("unmounted fee recipient cannot count as funded execution", g, e)
	}
}

func TestRiskPairedADLMarkRankExecutionCursorNoRerank(t *testing.T) {
	p, pin := rpPlanV1(t)
	p.QuantityRaw = 1
	p.ExecutionPriceRaw = 900000000000 // actual allocated synthetic bankruptcy quote 90, not a configured live price
	p.Head.PriceRaw = 880000000000
	p.Debtor = rnTestLot(p.Scope, "debtor-lot", "debtor", "LONG", 2, 20, 0, "200", "100", "20")
	top := rnTestLot(p.Scope, "first", "first-owner", "SHORT", 2, 2, 0, "178", "20", "2")
	second := rnTestLot(p.Scope, "second", "second-owner", "SHORT", 2, 20, 0, "190", "40", "20")
	c1 := RiskNativeCandidateV1{Lot: top, NetProfitRaw: "2", CurrentLotProofSHA256: rnTestHash("first actual mark net")}
	c2 := RiskNativeCandidateV1{Lot: second, NetProfitRaw: "14", CurrentLotProofSHA256: rnTestHash("second actual mark net")}
	state := &rnStateV1{debtor: p.Debtor, remaining: 2, starts: map[string]RiskNativeCandidateV1{top.ID: c1, second.ID: c2}, last: map[string]RiskNativeLotV1{top.ID: top, second.ID: second}, consumed: map[string]int64{}}
	rank := RiskNativeRankV1{Version: 1, Scope: p.Scope, Head: p.Head, CompleteCurrentRosterSHA256: rnTestHash("complete both current"), RankSourceProofSHA256: rnTestHash("actual independent rank"), Candidates: []RiskNativeCandidateV1{c2, c1}, ExecutionMaxQtyRaw: 1, ExecutionPricePolicySHA256: p.PricePolicySHA256}
	ranked, ok := rnRank(p.Scope, state, p.Head, rank, 1, 2)
	if !ok || len(ranked) != 2 || ranked[0].c.Lot.ID != top.ID || ranked[0].available != 1 || ranked[1].c.Lot.ID != second.ID || ranked[1].available != 1 {
		t.Fatalf("actual mark rank/cumulative cap order: %+v %v", ranked, ok)
	}
	makeProof := func(c RiskNativeCandidateV1, net string) RiskNativeExecutionCandidateV1 {
		return RiskNativeExecutionCandidateV1{LotID: c.Lot.ID, LotVersion: c.Lot.Version, QuantityRaw: 1, ExecutionPriceRaw: p.ExecutionPriceRaw, ExecutionPriceTickRaw: p.PriceTickRaw, ExecutionPriceMinRaw: p.PriceMinRaw, ExecutionPriceMaxRaw: p.PriceMaxRaw,
			CurrentLotProofSHA256: c.CurrentLotProofSHA256, PricePolicySHA256: p.PricePolicySHA256, PriceProofSHA256: rnTestHash(c.Lot.ID + " exact synthetic bankruptcy quote"), PriceBoundsSHA256: p.PriceBoundsSHA256, FeePolicySHA256: p.OppositeFeePolicySHA256, FeeClass: "EXPLICIT_ZERO", ExecutionNetRaw: net, EligibilityProofSHA256: rnTestHash(c.Lot.ID + " exact independent eligibility")}
	}
	first := makeProof(c1, "-1")
	next := makeProof(c2, "5")
	p.Opposite = top
	if _, err := rpCalculateV1(t, p, pin); err == nil {
		t.Fatal("mark-profit but actual price loss admitted")
	}
	// Actual owner-approved skip: only exact authenticated nonpositive
	// execution proof permits advancing original mark order to second.
	rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{first, next}
	selected, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "ADL", "")
	if !ok || selected == nil || selected.LotID != second.ID || selected.QuantityRaw != 1 || state.consumed[top.ID] != 0 || state.consumed[second.ID] != 0 || state.remaining != 2 {
		t.Fatal("actual ordered skip and next proposal", selected, ok)
	}
	again, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "ADL", "")
	if !ok || again == nil || *again != *selected || state.consumed[top.ID] != 0 || state.remaining != 2 {
		t.Fatal("same immutable replay changed allowance", again, ok)
	}
	rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{next}
	if _, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "ADL", ""); ok {
		t.Fatal("missing first nonpositive proof admitted")
	}
	rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{first}
	if _, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "ADL", ""); ok {
		t.Fatal("missing next actual eligibility proof admitted")
	}
	if _, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "RESERVE", ""); ok {
		t.Fatal("reserve jump before genuine eligible exhaustion")
	}
	rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{first, next}
	if _, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "RESERVE", ""); ok {
		t.Fatal("actual positive next remains eligible, reserve refused")
	}
	bad := first
	bad.ExecutionNetRaw = "0"
	rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{bad, next}
	if _, ok := rnExecutionCursorV1(p.Scope, state, rank, ranked, "ADL", ""); ok {
		t.Fatal("misstated execution net admitted")
	}
	// Rank selection is not a settled native cash effect: this example
	// next +5 vs debtor loss10 requires actual ordinary timing movement
	// and exact independently funded destination, outside balanced subset.
	p.Opposite = second
	got, err := rpCalculateV1(t, p, pin)
	if err != nil || got.Opposite.TradingCreditRaw != "5" || got.BalancedADLComponentPossible || got.OrdinaryTimingGapRaw != "-5" {
		t.Fatal("actual eligible next still needs complete funded native source", got, err)
	}
}
