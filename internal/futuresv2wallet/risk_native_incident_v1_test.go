package futuresv2wallet

import (
	"encoding/json"
	"strconv"
	"testing"
)

func rnTestHash(s string) string { return ownerModeDigestV3([]byte(s)) }
func rnTestJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func rnTestHead(s RiskNativeScopeV1, seq int64) RiskNativeHeadV1 {
	return RiskNativeHeadV1{WriterID: "writer", LeaseSHA256: rnTestHash("current lease"), CheckpointRef: "checkpoint-" + strconv.FormatInt(seq, 10), SourceSHA256: rnTestHash("source-" + strconv.FormatInt(seq, 10)), BookSHA256: rnTestHash("book-" + strconv.FormatInt(seq, 10)),
		MarkProofSHA256: rnTestHash("actual mark proof"), FrameSHA256: rnTestHash("source frame"), PolicyRef: s.PolicyRef, PolicySHA256: s.PolicySHA256, AuthorityRef: "actual-authority", AuthoritySHA256: rnTestHash("authority"),
		Generation: 7, SourceSequence: seq, BookSequence: seq, PriceRaw: 1000000000000, MaintenanceRateRaw8: 10000000, SourceMS: 99000, ObservedMS: 99500, ExpiresMS: 102000}
}
func rnTestLot(s RiskNativeScopeV1, id, owner, side string, q, r, f int64, entry, total, held string) RiskNativeLotV1 {
	return RiskNativeLotV1{ID: id, OwnerID: owner, Symbol: s.Symbol, Side: side, Mode: "ISOLATED", PolicyRef: s.PolicyRef, PolicySHA256: s.PolicySHA256, LotSHA256: rnTestHash(id + " initial"), EntryNotionalRaw: entry,
		Version: 1, QtyRaw: q, RiskRaw: r, FeeRaw: f, Custody: RiskNativeCustodyV1{OwnerID: owner, CustodyRef: owner + "-custody", FundingEvidenceRef: owner + "-funding", FundingSHA256: rnTestHash(owner + " funds"), CustodySHA256: rnTestHash(owner + " custody"), TotalRaw: total, HeldRaw: held, Version: 1}}
}
func rnTestReduce(l RiskNativeLotV1, q, rr, fr int64, entry, afterEntry, total, held, debit, credit, fee, unpaid, coverage string) RiskNativeReductionV1 {
	a := l
	a.Version++
	a.LotSHA256 = rnTestHash(l.ID + "-" + strconv.FormatInt(a.Version, 10))
	a.QtyRaw -= q
	a.RiskRaw -= rr
	a.FeeRaw -= fr
	a.EntryNotionalRaw = afterEntry
	a.Custody.Version++
	a.Custody.CustodySHA256 = rnTestHash(a.OwnerID + "-" + strconv.FormatInt(a.Custody.Version, 10))
	a.Custody.TotalRaw = total
	a.Custody.HeldRaw = held
	if a.QtyRaw == 0 {
		a.TerminalProofSHA256 = rnTestHash(a.ID + " terminal")
	}
	return RiskNativeReductionV1{Before: l, After: a, QuantityRaw: q, EntryReleasedRaw: entry, RiskReleasedRaw: rr, PositionFeeReleasedRaw: fr, TradingDebitRaw: debit, TradingCreditRaw: credit, FeePaidRaw: fee, FeeUnpaidRaw: unpaid, CoverageDebitRaw: coverage, NativeCashPostingSHA256: rnTestHash(a.ID + " cash " + strconv.FormatInt(a.Version, 10)), NativeLotSliceSHA256: rnTestHash(a.ID + " slice " + strconv.FormatInt(a.Version, 10))}
}

type rnTrialV1 struct {
	start    RiskNativeStartV1
	startRaw []byte
	receipts []RiskNativeReceiptV1
	facts    []RiskNativeFactsV1
	ranks    []*RiskNativeRankV1
}

func rnTrial(t *testing.T) rnTrialV1 {
	s := RiskNativeScopeV1{"incident", "release", "STOCK_NINE", "BI2XUSD", "BTC-BI2XUSD", "debtor", "debtor-lot", "LONG", "ISOLATED", "policy", rnTestHash("policy"), 9}
	h := rnTestHead(s, 1)
	debtor := rnTestLot(s, "debtor-lot", "debtor", "LONG", 10, 500, 20, "2000", "1000", "520")
	elig := rnTestLot(s, "eligible-lot", "eligible", "SHORT", 8, 400, 16, "1600", "1000", "416")
	e := RiskNativeCandidateV1{Lot: elig, NetProfitRaw: "600", CurrentLotProofSHA256: rnTestHash("eligible start proof")}
	reserve := RiskNativeReserveApprovalV1{Ref: "separate-risk-reserve", OwnerID: "reserve", FundingEvidenceRef: "reserve-source", FundingSHA256: rnTestHash("reserve funding"), ApprovalSHA256: rnTestHash("reserve signed cap"), ApprovedMaxRaw: "400", Version: 1, CustodySHA256: rnTestHash("reserve before"), AvailableRaw: "500"}
	start := RiskNativeStartV1{Version: 1, Scope: s, Head: h, ObservedMS: 100000, CompleteStartRosterSHA256: rnTestHash("complete start"), TriggerSnapshotSHA256: rnTestHash("verified trigger"), CapApprovalSHA256: rnTestHash("synthetic configured half"), LiquidationFeePolicySHA256: rnTestHash("synthetic two percent fee"),
		TriggerEquityRaw: "-500", TriggerMaintenanceRaw: "100", DeficitLedgerRef: "incident-deficit-ledger", EffectiveBankruptcyRateRaw8: 2000000, CapNumerator: 1, CapDenominator: 2, Debtor: debtor, Starts: []RiskNativeCandidateV1{e}, Reserve: &reserve}
	f := rnTrialV1{start: start, startRaw: rnTestJSON(t, start)}
	add := func(kind string, qty, px, bq, aq int64, loss, paid, added, covered, unpaid, bd, ad, bu, au string, d, e *RiskNativeReductionV1, c *RiskNativeCoverageV1, rank *RiskNativeRankV1) {
		n := int64(len(f.receipts) + 1)
		before, after := rnTestHead(s, n), rnTestHead(s, n+1)
		after.CheckpointRef = before.CheckpointRef
		id := kind + "-" + strconv.FormatInt(n, 10)
		fact := RiskNativeFactsV1{Version: 1, Scope: s, Kind: kind, EffectID: id, NativeTxID: strconv.FormatInt(900+n, 10), BeforeHead: before, AfterHead: after, NativeSourceWitnessSHA256: rnTestHash(id + " native source"), IndependentSettlementApprovalSHA256: rnTestHash(id + " independently approved"), Debtor: d, Eligible: e, Coverage: c}
		if kind == "LIQUIDATION" || kind == "ADL" {
			fact.BankruptcyFeePolicySHA256 = start.LiquidationFeePolicySHA256
			fact.EffectiveBankruptcyRateRaw8 = start.EffectiveBankruptcyRateRaw8
			fact.ExecutionPriceMode = "APPROVED_MATCHED_LIQUIDATION"
			if kind == "ADL" {
				fact.ExecutionPriceMode = "ALLOCATED_BANKRUPTCY"
			}
			fact.ExecutionPricePolicySHA256 = rnTestHash("synthetic price policy " + kind)
			fact.ExecutionPriceProofSHA256 = rnTestHash(id + " actual explicit price")
			fact.ExecutionPriceBoundsSHA256 = rnTestHash(id + " actual current bounds")
			fact.ExecutionPriceTickRaw = 1
			fact.ExecutionPriceMinRaw = 1
			fact.ExecutionPriceMaxRaw = 2000000000000
		}
		if kind == "LIQUIDATION_COMPLETE" {
			fact.LiquidationCompletionProofSHA256 = rnTestHash("actual terminal remaining after native match")
		}
		r := RiskNativeReceiptV1{Version: 1, Scope: s, Kind: kind, EffectID: id, Sequence: n, DecisionMS: 100000 + n, QuantityRaw: qty, ExecutionPriceRaw: px, RemainingBeforeRaw: bq, RemainingAfterRaw: aq, ActualTradingLossRaw: loss, DebtorTradingPaidRaw: paid, TradingDeficitAddedRaw: added, TradingCoveredRaw: covered, UnpaidFeeAddedRaw: unpaid, DeficitBeforeRaw: bd, DeficitAfterRaw: ad, UnpaidFeeBeforeRaw: bu, UnpaidFeeAfterRaw: au}
		if rank != nil {
			rank.Head = before
			if kind == "ADL" {
				rank.ExecutionMaxQtyRaw = qty
				rank.ExecutionPricePolicySHA256 = fact.ExecutionPricePolicySHA256
				rank.ExecutionCursor = []RiskNativeExecutionCandidateV1{{LotID: e.Before.ID, LotVersion: e.Before.Version, QuantityRaw: qty, ExecutionPriceRaw: px, ExecutionPriceTickRaw: fact.ExecutionPriceTickRaw, ExecutionPriceMinRaw: fact.ExecutionPriceMinRaw, ExecutionPriceMaxRaw: fact.ExecutionPriceMaxRaw,
					CurrentLotProofSHA256: rank.Candidates[0].CurrentLotProofSHA256, PricePolicySHA256: fact.ExecutionPricePolicySHA256, PriceProofSHA256: fact.ExecutionPriceProofSHA256, PriceBoundsSHA256: fact.ExecutionPriceBoundsSHA256, FeePolicySHA256: rnTestHash(id + " actual synthetic zero opposite fee policy"), FeeClass: "EXPLICIT_ZERO", EligibilityProofSHA256: rnTestHash(id + " actual execution eligibility proof"), ExecutionNetRaw: e.TradingCreditRaw}}
			}
		}
		f.receipts = append(f.receipts, r)
		f.facts = append(f.facts, fact)
		f.ranks = append(f.ranks, rank)
	}
	// Actual liquidation7: 700 loss, 350 real debtor debit, 350 deficit.
	// Fee entry basis1400*2%=28, actual 14 paid, 14 unpaid not deficit.
	l := rnTestReduce(debtor, 7, 350, 14, "1400", "600", "636", "156", "350", "0", "14", "14", "0")
	add("LIQUIDATION", 7, 1000000000000, 10, 3, "700", "350", "350", "0", "14", "0", "350", "0", "14", &l, nil, nil, nil)
	add("LIQUIDATION_COMPLETE", 0, 0, 3, 3, "0", "0", "0", "0", "0", "350", "350", "14", "14", nil, nil, nil, nil)
	// Exact actual native profitable opposite lot receipt and actual funded
	// posting; net profit is rank only. Coverage 50 distinct from qty 2.
	d2 := rnTestReduce(l.After, 2, 100, 4, "400", "200", "532", "52", "100", "0", "4", "4", "0")
	e2 := rnTestReduce(elig, 2, 100, 4, "400", "1200", "1050", "312", "0", "100", "0", "0", "50")
	cp := RiskNativeCoverageV1{Kind: "ADL_ACTUAL_FUNDED", FundingOwner: elig.OwnerID, FundingRef: elig.Custody.CustodyRef, FundingEvidenceRef: elig.Custody.FundingEvidenceRef, FundingSHA256: elig.Custody.FundingSHA256, PostingSHA256: rnTestHash("actual paid coverage"), DeficitLedgerRef: start.DeficitLedgerRef, CreditBeforeRaw: "0", CreditAfterRaw: "50", AmountRaw: "50"}
	newlot := rnTestLot(s, "new-profitable", "new", "SHORT", 8, 1, 1, "2000", "1000", "2")
	n := RiskNativeCandidateV1{Lot: newlot, NetProfitRaw: "1000", CurrentLotProofSHA256: rnTestHash("new not incident start")}
	rank := RiskNativeRankV1{Version: 1, Scope: s, CompleteCurrentRosterSHA256: rnTestHash("complete current1"), RankSourceProofSHA256: rnTestHash("current rank proof1"), Candidates: []RiskNativeCandidateV1{e, n}}
	add("ADL", 2, 1500000000000, 3, 1, "100", "100", "0", "50", "4", "350", "300", "14", "18", &d2, &e2, &cp, &rank)
	d3 := rnTestReduce(d2.After, 1, 50, 2, "200", "0", "480", "0", "50", "0", "2", "2", "0")
	e3 := rnTestReduce(e2.After, 1, 50, 2, "200", "1000", "1100", "260", "0", "50", "0", "0", "0")
	e.Lot = e2.After
	e.NetProfitRaw = "400"
	e.CurrentLotProofSHA256 = rnTestHash("eligible actual remainder")
	rank2 := RiskNativeRankV1{Version: 1, Scope: s, CompleteCurrentRosterSHA256: rnTestHash("complete current2"), RankSourceProofSHA256: rnTestHash("current rank proof2"), Candidates: []RiskNativeCandidateV1{e, n}}
	add("ADL", 1, 1500000000000, 1, 0, "50", "50", "0", "0", "2", "300", "300", "18", "20", &d3, &e3, nil, &rank2)
	e.Lot = e3.After
	e.NetProfitRaw = "300"
	e.CurrentLotProofSHA256 = rnTestHash("eligible actual final remainder")
	rank3 := RiskNativeRankV1{Version: 1, Scope: s, CompleteCurrentRosterSHA256: rnTestHash("complete last"), RankSourceProofSHA256: rnTestHash("current last rank proof"), Candidates: []RiskNativeCandidateV1{e, n}}
	after := reserve
	after.Version++
	after.CustodySHA256 = rnTestHash("reserve after")
	after.AvailableRaw = "200"
	draw := RiskNativeCoverageV1{Kind: "SEPARATELY_PREFUNDED_RESERVE", FundingOwner: reserve.OwnerID, FundingRef: reserve.Ref, FundingEvidenceRef: reserve.FundingEvidenceRef, FundingSHA256: reserve.FundingSHA256, PostingSHA256: rnTestHash("actual separate reserve debit"), DeficitLedgerRef: start.DeficitLedgerRef, CreditBeforeRaw: "50", CreditAfterRaw: "350", AmountRaw: "300", ReserveBefore: &reserve, ReserveAfter: &after}
	add("RESERVE", 0, 0, 0, 0, "0", "0", "0", "300", "0", "300", "0", "20", "20", nil, nil, &draw, &rank3)
	return f
}
func (f rnTrialV1) inputs(t *testing.T, n int) ([]RiskNativeEffectInputV1, RiskNativeLedgerPinV1) {
	t.Helper()
	ins := []RiskNativeEffectInputV1{}
	roster := []riskNativeRosterEntryV1{}
	for i := 0; i < n; i++ {
		r := f.receipts[i]
		fb := rnTestJSON(t, f.facts[i])
		r.NativeFactsSHA256 = ownerModeDigestV3(fb)
		var rb []byte
		if f.ranks[i] != nil {
			rb = rnTestJSON(t, *f.ranks[i])
			r.RankSHA256 = ownerModeDigestV3(rb)
		}
		orig := rnTestJSON(t, r)
		p := RiskNativeEffectPinV1{OriginalReceiptSHA256: ownerModeDigestV3(orig), NativeFactsSHA256: r.NativeFactsSHA256, SameXIDWitnessSHA256: rnTestHash(r.EffectID + " committed same xid witness"), VerifiedRankSHA256: r.RankSHA256, IndependentCommitProofSHA256: rnTestHash(r.EffectID + " actual independently verified proof"), VerifiedDecisionMS: r.DecisionMS, VerifiedPricePolicySHA256: f.facts[i].ExecutionPricePolicySHA256, VerifiedPriceProofSHA256: f.facts[i].ExecutionPriceProofSHA256, VerifiedPriceBoundsSHA256: f.facts[i].ExecutionPriceBoundsSHA256}
		if f.ranks[i] != nil {
			p.VerifiedExecutionExhaustionSHA256 = f.ranks[i].ExecutionExhaustionProofSHA256
		}
		ins = append(ins, RiskNativeEffectInputV1{orig, fb, rb, p})
		roster = append(roster, riskNativeRosterEntryV1{r.Sequence, r.EffectID, p.OriginalReceiptSHA256, p.NativeFactsSHA256, p.SameXIDWitnessSHA256})
	}
	p := RiskNativeLedgerPinV1{Start: RiskNativeStartPinV1{ownerModeDigestV3(f.startRaw), rnTestHash("independent start proof"), f.start.Scope, f.start.ObservedMS}, ActualLedgerSHA256: rnTestHash("actual native ledger"), LedgerReceiptRosterSHA256: ownerModeDigestV3(rnTestJSON(t, roster)), CurrentIndependentLedgerProofSHA256: rnTestHash("actual independent ledger proof")}
	return ins, p
}
func (f rnTrialV1) check(t *testing.T, n int) (RiskNativeIncidentExportV1, error) {
	t.Helper()
	ins, p := f.inputs(t, n)
	return VerifyRiskNativeIncidentLedgerV1(f.startRaw, ins, p)
}
func TestRiskNativeActualReceiptChainV1(t *testing.T) {
	f := rnTrial(t)
	out, e := f.check(t, 3)
	if e != nil || out.RemainingQtyRaw != 1 || out.TradingDeficitRaw != "300" || out.UnpaidFeeRaw != "18" || len(out.Consumed) != 1 || out.Consumed[0].TradingCoveredRaw != "50" {
		t.Fatal(out, e)
	}
	out, e = f.check(t, 5)
	if e != nil || out.RemainingQtyRaw != 0 || out.TradingDeficitRaw != "0" || out.UnpaidFeeRaw != "20" || len(out.Consumed) != 2 || len(out.Losses) != 2 || len(out.ReserveDraws) != 1 || out.Reserve.AvailableRaw != "200" {
		t.Fatal(out, e)
	}
	// Deterministic original receipts on restart, no re-debit/proposed amount.
	after, e := f.check(t, 5)
	if e != nil || after.TradingDeficitRaw != "0" || after.Reserve.AvailableRaw != "200" {
		t.Fatal(after, e)
	}
}
func TestRiskNativeActualCoverageAndReceiptRefusalsV1(t *testing.T) {
	f := rnTrial(t)
	f.receipts[2].TradingCoveredRaw = "51" // no extra actual funded atom
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("proposed coverage counted as settled")
	}
	f = rnTrial(t)
	f.receipts[0].TradingDeficitAddedRaw = "364" // unpaid fee improperly added
	if _, e := f.check(t, 1); e == nil {
		t.Fatal("unpaid bankruptcy fee became trading deficit")
	}
	f = rnTrial(t)
	f.facts[2].Coverage = nil
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("missing actual funded coverage posting")
	}
	f = rnTrial(t)
	f.facts[2].NativeTxID = f.facts[1].NativeTxID
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("prior committed receipt reused as new same-native transaction")
	}
	f = rnTrial(t)
	f.facts[2].Eligible.After.Custody.HeldRaw = "311"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("one unrelated held atom released")
	}
	f = rnTrial(t)
	f.ranks[2].Candidates = f.ranks[2].Candidates[1:]
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("missing actual expected start lot inferred as closed")
	}
	f = rnTrial(t)
	f.ranks[2].Candidates[0].NetProfitRaw = "0"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("nonprofitable start lot selected")
	}
	f = rnTrial(t)
	f.facts[4].Coverage.ReserveAfter.AvailableRaw = "201"
	if _, e := f.check(t, 5); e == nil {
		t.Fatal("reserve paid unverified actual atom")
	}
	f = rnTrial(t)
	f.facts[4].Coverage.AmountRaw = "320"
	f.receipts[4].TradingCoveredRaw = "320"
	if _, e := f.check(t, 5); e == nil {
		t.Fatal("reserve paid fee or excess deficit")
	}
}

func TestRiskNativeNoAvoidableDeficitOrBookForkV1(t *testing.T) {
	f := rnTrial(t)
	// Rebuild all original bytes and facts with a coherent but undercollected
	// native debit: exactly one available trading atom wrongly added to deficit.
	f.receipts[0].DebtorTradingPaidRaw = "349"
	f.receipts[0].TradingDeficitAddedRaw = "351"
	f.receipts[0].DeficitAfterRaw = "351"
	f.facts[0].Debtor.TradingDebitRaw = "349"
	f.facts[0].Debtor.After.Custody.TotalRaw = "637"
	if _, e := f.check(t, 1); e == nil {
		t.Fatal("avoidable trading deficit accepted")
	}
	f = rnTrial(t)
	f.facts[0].Debtor.FeePaidRaw = "13"
	f.facts[0].Debtor.FeeUnpaidRaw = "15"
	f.facts[0].Debtor.After.Custody.TotalRaw = "637"
	f.receipts[0].UnpaidFeeAddedRaw = "15"
	f.receipts[0].UnpaidFeeAfterRaw = "15"
	if _, e := f.check(t, 1); e == nil {
		t.Fatal("available fee atom deliberately unpaid")
	}
	f = rnTrial(t)
	f.facts[0].AfterHead.BookSequence = f.facts[0].BeforeHead.BookSequence
	if _, e := f.check(t, 1); e == nil {
		t.Fatal("same sequence changed Book digest")
	}
	f = rnTrial(t)
	f.facts[1].BeforeHead.BookSHA256 = rnTestHash("fork at prior exact Book sequence")
	if _, e := f.check(t, 2); e == nil {
		t.Fatal("next pre-head Book fork accepted")
	}
	f = rnTrial(t)
	f.facts[1].BeforeHead.SourceSequence++
	f.facts[1].AfterHead.SourceSequence++
	if _, e := f.check(t, 2); e == nil {
		t.Fatal("advancing source reused prior digest")
	}
	f = rnTrial(t)
	f.ranks[2].Candidates[0].NetProfitRaw = "801"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("net rank exceeds actual gross marked profit")
	}
}

func TestRiskNativeADLActualLossPaidNotNewDeficit(t *testing.T) {
	f := rnTrial(t)
	got, err := f.check(t, 4)
	if err != nil || got.TradingDeficitRaw != "300" || got.RemainingQtyRaw != 0 || len(got.Consumed) != 2 {
		t.Fatal("actual paid ADL losses must not add to prior deficit", got, err)
	}
	f = rnTrial(t)
	f.receipts[2].ActualTradingLossRaw = "0"
	f.receipts[2].DebtorTradingPaidRaw = "0"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("actual nonzero ADL loss and debit hidden as zero")
	}
	f = rnTrial(t)
	f.receipts[2].TradingDeficitAddedRaw = "100"
	f.receipts[2].DeficitAfterRaw = "400"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("actual paid ADL loss counted again as prior deficit")
	}
	f = rnTrial(t)
	f.facts[2].Eligible.TradingCreditRaw = "99"
	f.facts[2].Eligible.After.Custody.TotalRaw = "1049"
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("actual opposite execution profit misstated by one atom")
	}
}

func TestRiskNativeOwnerBankruptcyQuoteAllocatedAtoms(t *testing.T) {
	// Synthetic allocation E=11, R=1, q=3. Directed long ceil and short
	// floor preserve nonnegative equity, not a hardcoded live price.
	if p, ok := rnBankruptcyQuoteV1(rnI(11), 1, 3, "LONG"); !ok || p != 33333333334 {
		t.Fatal("long ceil", p, ok)
	}
	if p, ok := rnBankruptcyQuoteV1(rnI(11), 2, 3, "SHORT"); !ok || p != 43333333333 {
		t.Fatal("short floor", p, ok)
	}
	if _, ok := rnBankruptcyQuoteV1(rnI(5), 5, 1, "LONG"); ok {
		t.Fatal("zero bankruptcy quote admitted")
	}
	f := rnTrial(t)
	f.receipts[2].ExecutionPriceRaw = 1500000000001
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("actual ADL price differed from allocated bankruptcy quote")
	}
	f = rnTrial(t)
	f.facts[2].ExecutionPriceTickRaw = 7
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("unauthorized off-grid price admitted")
	}
	f = rnTrial(t)
	f.ranks[2].ExecutionCursor = nil
	if _, e := f.check(t, 3); e == nil {
		t.Fatal("missing independently proven execution eligibility cursor admitted")
	}
}

func TestRiskNativeVerifiedProspectiveCursorNoConsumption(t *testing.T) {
	f := rnTrial(t)
	entries, pin := f.inputs(t, 2)
	rank := *f.ranks[2]
	raw := rnTestJSON(t, rank)
	debtor := rnTestJSON(t, f.facts[2].Debtor.Before)
	proof := RiskNativeProposalPinV1{Scope: f.start.Scope, OriginalRankSHA256: ownerModeDigestV3(raw), IndependentRankProofSHA256: rnTestHash("actual independent current rank signature proof"), VerifiedRankSourceProofSHA256: rank.RankSourceProofSHA256, CurrentCheckpointProofSHA256: rnTestHash("actual current signed checkpoint"), CurrentDebtorSHA256: ownerModeDigestV3(debtor), CurrentDebtorProofSHA256: rnTestHash("actual current debtor native row"), CurrentLedgerProofSHA256: pin.CurrentIndependentLedgerProofSHA256, DecisionMS: f.receipts[2].DecisionMS}
	got, err := VerifyRiskNativeExecutionProposalV1(f.startRaw, entries, pin, raw, debtor, proof, "ADL")
	if err != nil || got.Kind != "ADL" || got.SelectedLotID != "eligible-lot" || got.QuantityRaw != 2 || got.ExecutionPriceRaw != 1500000000000 || got.PriorRemainingQtyRaw != 3 || got.PriorActualTradingDeficitRaw != "350" {
		t.Fatal(got, err)
	}
	again, err := VerifyRiskNativeExecutionProposalV1(f.startRaw, entries, pin, raw, debtor, proof, "ADL")
	if err != nil || again != got {
		t.Fatal("prospective replay changed actual ledger", again, err)
	}
	if _, err = VerifyRiskNativeExecutionProposalV1(f.startRaw, entries, pin, raw, debtor, proof, "RESERVE"); err == nil {
		t.Fatal("prospective reserve jumped next eligible")
	}
	rank.ExecutionCursor = nil
	bad := rnTestJSON(t, rank)
	proof.OriginalRankSHA256 = ownerModeDigestV3(bad)
	if _, err = VerifyRiskNativeExecutionProposalV1(f.startRaw, entries, pin, bad, debtor, proof, "ADL"); err == nil {
		t.Fatal("missing current ordered execution proof admitted")
	}
	proof.OriginalRankSHA256 = ownerModeDigestV3(raw)
	proof.DecisionMS = rank.Head.ExpiresMS
	if _, err = VerifyRiskNativeExecutionProposalV1(f.startRaw, entries, pin, raw, debtor, proof, "ADL"); err == nil {
		t.Fatal("expired current checkpoint/mark admitted")
	}
}
