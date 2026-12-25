package futuresv2wallet

import (
	"encoding/hex"
	"sort"
	"testing"
)

func nativePayableSmallLedgerV7(t *testing.T) (rnTrialV1, []byte) {
	t.Helper()
	f := rnTrial(t)
	s := f.start.Scope
	f.start.Debtor = rnTestLot(s, "debtor-lot", "debtor", "LONG", 10, 2, 0, "20", "2", "2")
	f.start.Head.PriceRaw = 10000000000
	f.start.TriggerEquityRaw = "-8"
	f.start.TriggerMaintenanceRaw = "1"
	f.start.EffectiveBankruptcyRateRaw8 = 0
	f.start.Starts = []RiskNativeCandidateV1{}
	f.startRaw = rnTestJSON(t, f.start)
	d := rnTestReduce(f.start.Debtor, 10, 2, 0, "20", "0", "0", "0", "2", "0", "0", "0", "0")
	r := &f.receipts[0]
	r.QuantityRaw = 10
	r.ExecutionPriceRaw = 10000000000
	r.RemainingBeforeRaw = 10
	r.RemainingAfterRaw = 0
	r.ActualTradingLossRaw = "10"
	r.DebtorTradingPaidRaw = "2"
	r.TradingDeficitAddedRaw = "8"
	r.DeficitAfterRaw = "8"
	r.UnpaidFeeAddedRaw = "0"
	r.UnpaidFeeAfterRaw = "0"
	f.facts[0].Debtor = &d
	f.facts[0].EffectiveBankruptcyRateRaw8 = 0
	marker := &f.receipts[1]
	marker.RemainingBeforeRaw = 0
	marker.RemainingAfterRaw = 0
	marker.DeficitBeforeRaw = "8"
	marker.DeficitAfterRaw = "8"
	marker.UnpaidFeeBeforeRaw = "0"
	marker.UnpaidFeeAfterRaw = "0"
	f.receipts[2] = f.receipts[4]
	f.facts[2] = f.facts[4]
	r = &f.receipts[2]
	r.Sequence = 3
	r.EffectID = "RESERVE-3"
	r.DecisionMS = 100003
	r.DeficitBeforeRaw = "8"
	r.DeficitAfterRaw = "6"
	r.TradingCoveredRaw = "2"
	r.UnpaidFeeBeforeRaw = "0"
	r.UnpaidFeeAfterRaw = "0"
	f.facts[2].EffectID = r.EffectID
	f.facts[2].NativeTxID = "903"
	f.facts[2].NativeSourceWitnessSHA256 = rnTestHash("actual small reserve source")
	f.facts[2].IndependentSettlementApprovalSHA256 = rnTestHash("actual small reserve approval")
	cov := riskPayableCoverageOriginalV7{EffectID: r.EffectID, IncidentID: s.IncidentID, DeficitLedgerRef: f.start.DeficitLedgerRef, CoveragePlanSHA256: rnTestHash("actual reserve coverage plan"), ActualDebitPostingSHA256: rnTestHash("actual reserve debit posting"), DestinationBeforeSHA256: rnTestHash("native sink before"), DestinationAfterSHA256: rnTestHash("native sink after"), DestinationBeforeVersion: 1, DestinationAfterVersion: 2, ActualCreditBeforeRaw: "0", ActualCreditAfterRaw: "2", ActualAmountRaw: "2", NativeTxID: f.facts[2].NativeTxID}
	coverage := rnTestJSON(t, cov)
	next := *f.start.Reserve
	next.Version++
	next.CustodySHA256 = rnTestHash("actual reserve after payment")
	next.AvailableRaw = "498"
	f.facts[2].Coverage = &RiskNativeCoverageV1{Kind: "SEPARATELY_PREFUNDED_RESERVE", FundingOwner: next.OwnerID, FundingRef: next.Ref, FundingEvidenceRef: next.FundingEvidenceRef, FundingSHA256: next.FundingSHA256, PostingSHA256: ownerModeDigestV3(coverage), DeficitLedgerRef: f.start.DeficitLedgerRef, CreditBeforeRaw: "0", CreditAfterRaw: "2", AmountRaw: "2", ReserveBefore: f.start.Reserve, ReserveAfter: &next}
	for j := 0; j < 3; j++ {
		n := int64(j + 1)
		before, after := rnTestHead(s, n), rnTestHead(s, n+1)
		before.PriceRaw, after.PriceRaw = 10000000000, 10000000000
		after.CheckpointRef = before.CheckpointRef
		f.facts[j].BeforeHead, f.facts[j].AfterHead = before, after
	}
	f.ranks[2] = &RiskNativeRankV1{Version: 1, Scope: s, Head: f.facts[2].BeforeHead, CompleteCurrentRosterSHA256: rnTestHash("actual complete zero remaining roster"), RankSourceProofSHA256: rnTestHash("actual independent zero remaining rank"), Candidates: []RiskNativeCandidateV1{}, ExecutionCursor: []RiskNativeExecutionCandidateV1{}}
	f.receipts = f.receipts[:3]
	f.facts = f.facts[:3]
	f.ranks = f.ranks[:3]
	if out, e := f.check(t, 3); e != nil || out.RemainingQtyRaw != 0 || out.TradingDeficitRaw != "6" {
		t.Fatal("independently verified synthetic receipt chain", out, e)
	}
	return f, coverage
}

type nativePayableSmallFixtureV7 struct {
	f                           rnTrialV1
	originals                   []RiskNativePayableOriginalInputV7
	payments                    []RiskNativePayableDisbursementEffectV7
	pin                         RiskNativePayableRosterPinV7
	clearingRef, beneficiaryRef string
}

func nativePayableFixtureV7(t *testing.T) nativePayableSmallFixtureV7 {
	t.Helper()
	f, coverage := nativePayableSmallLedgerV7(t)
	entries, _ := f.inputs(t, 3)
	s := f.start.Scope
	r := f.receipts[0]
	consent := riskPayableConsentReadV7{Version: 1, EffectID: r.EffectID, IncidentID: s.IncidentID, Scope: s, Head: f.facts[0].BeforeHead, FundedPlanSHA256: rnTestHash("actual funded plan"), PairedPlanSHA256: rnTestHash("actual paired plan"), WillingConsentSHA256: rnTestHash("actual willing proof"), BeneficiaryOwner: "willing", BeneficiaryLotID: "willing-lot", ActualLossRaw: "10", ActualPaidRaw: "2", GrossProfitRaw: "5", ImmediateCreditRaw: "2", BeneficiaryPayableRaw: "3", ClearingReceivableRaw: "5", ClearingGrossRaw: "5", ClearingActualCreditRaw: "0", DeferredPayableRaw: "8", Nonspendable: true, ExpiresMS: 101000}
	cb := rnTestJSON(t, consent)
	ck, cs := riskFixtureKeyAndSigV7(41, cb)
	plan := riskPayablePlanReadV7{consent, ownerModeDigestV3(cb)}
	pb := rnTestJSON(t, plan)
	pk, ps := riskFixtureKeyAndSigV7(42, pb)
	mkClaim := func(kind, owner, cust, fund, gross, immediate, claim, paid, out string, rev int64) RiskNativePayableOriginalInputV7 {
		o := riskPayableOriginalV2{Version: 2, PayableRef: "payable-v7-" + ownerModeDigestV3([]byte(r.EffectID+"\n"+kind)), EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: s.Symbol, Asset: s.Asset, RecipientKind: kind, RecipientOwner: owner, SourceLotID: consent.BeneficiaryLotID, CustodyRef: cust, FundingRef: fund, FundingSHA256: rnTestHash(fund + " actual funding"), PlanSHA256: ownerModeDigestV3(pb), InitialCashPostingSHA256: rnTestHash(kind + " actual original cash witness"), GrossClaimRaw: gross, ImmediateCreditRaw: immediate, DeferredPayableRaw: claim, Nonspendable: true, NativeTxID: f.facts[0].NativeTxID}
		b := rnTestJSON(t, o)
		rd := entries[0].Pin.OriginalReceiptSHA256
		sd := f.facts[0].NativeSourceWitnessSHA256
		read := RiskNativePayableOriginalReadV7{PayableRef: o.PayableRef, OriginalBytes: b, PayablePlanBytes: pb, PayableKey: pk, PayableSignature: ps, BeneficiaryConsentBytes: cb, BeneficiaryKey: ck, BeneficiarySignature: cs, CurrentTotalRaw: claim, CurrentPaidRaw: paid, CurrentOutstandingRaw: out, CurrentRevision: rev, OriginalReceiptDigest: riskFixtureHexV7(t, rd), SourceWitnessDigest: riskFixtureHexV7(t, sd)}
		pin := RiskNativePayableOriginalPinV7{OriginalSHA256: ownerModeDigestV3(b), PayablePlanSHA256: ownerModeDigestV3(pb), PayableKeySHA256: hex.EncodeToString(pk), PayableSignatureSHA256: ownerModeDigestV3(ps), BeneficiaryConsentSHA256: ownerModeDigestV3(cb), BeneficiaryKeySHA256: hex.EncodeToString(ck), BeneficiarySignatureSHA256: ownerModeDigestV3(cs), OriginalReceiptSHA256: rd, SourceWitnessSHA256: sd, IndependentReadProofSHA256: rnTestHash(kind + " actual independent claim read"), CurrentTotalRaw: claim, CurrentPaidRaw: paid, CurrentOutstandingRaw: out, CurrentRevision: rev}
		return RiskNativePayableOriginalInputV7{Read: read, Pin: pin}
	}
	benef := mkClaim("BENEFICIARY", "willing", "willing-custody", "willing-funding", "5", "2", "3", "0", "3", 1)
	clear := mkClaim("CLEARING", "clearing", "clearing-custody", "clearing-funding", "5", "0", "5", "2", "3", 2)
	rows := []RiskNativePayableOriginalInputV7{benef, clear}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Read.PayableRef < rows[j].Read.PayableRef })
	r = f.receipts[2]
	fact := f.facts[2]
	before := RiskNativePayableClearingCustodyV7{RiskNativeCustodyV1: RiskNativeCustodyV1{OwnerID: "clearing", CustodyRef: "clearing-custody", FundingEvidenceRef: "clearing-funding", FundingSHA256: rnTestHash("clearing-funding actual funding"), CustodySHA256: rnTestHash("actual pre clearing claim repayment"), TotalRaw: "8", HeldRaw: "0", Version: 1}, PrincipalRaw: "8", SurplusRaw: "0", FundedRaw: "10"}
	after := before
	after.Version++
	after.CustodySHA256 = rnTestHash("actual post clearing claim repayment")
	after.TotalRaw = "10"
	after.PrincipalRaw = "10"
	a := riskPayableAllocationItemV7{PayableRef: clear.Read.PayableRef, OriginalSHA256: clear.Pin.OriginalSHA256, OwnerID: before.OwnerID, CustodyRef: before.CustodyRef, AmountRaw: "2", ExpectedPaidRaw: "0", PayableRevision: 1, CustodyVersionBefore: before.Version, CustodySHA256Before: before.CustodySHA256, FundingSHA256: before.FundingSHA256, RecipientKind: "CLEARING"}
	alloc := riskPayableAllocationOriginalV7{Version: 1, EffectID: r.EffectID, IncidentID: s.IncidentID, Lane: s.Lane, Asset: s.Asset, Symbol: s.Symbol, CoveragePlanSHA256: rnTestHash("actual reserve coverage plan"), CoverageAmountRaw: "2", SinkPaidBeforeRaw: "0", SinkPaidVersion: 1, Allocations: []riskPayableAllocationItemV7{a}, ExpiresMS: 101000}
	ab := rnTestJSON(t, alloc)
	ak, as := riskFixtureKeyAndSigV7(43, ab)
	post := riskPayablePostingReadV7{Version: 1, EffectID: r.EffectID, IncidentID: s.IncidentID, PayableRef: a.PayableRef, PayableOriginalSHA256: a.OriginalSHA256, AllocationPlanSHA256: ownerModeDigestV3(ab), CoverageOriginalSHA256: ownerModeDigestV3(coverage), Ordinal: 1, RecipientKind: "CLEARING", AmountRaw: "2", PaidBeforeRaw: "0", PaidAfterRaw: "2", BeforeCustody: rnTestJSON(t, before), AfterCustody: rnTestJSON(t, after), NativeTxID: fact.NativeTxID}
	postb := rnTestJSON(t, post)
	collection := riskPayableClearingCollectionV7{Version: 1, CollectionKind: "CLEARING_RECEIVABLE", EffectID: r.EffectID, PayableRef: a.PayableRef, AmountRaw: "2", Before: before, After: after, NativeTxID: fact.NativeTxID}
	colb := rnTestJSON(t, collection)
	debit := riskPayableSinkDebitV7{Version: 1, EffectID: r.EffectID, IncidentID: s.IncidentID, ActualCoverageSHA256: ownerModeDigestV3(coverage), AllocationPlanSHA256: ownerModeDigestV3(ab), AmountRaw: "2", PaidBeforeRaw: "0", PaidAfterRaw: "2", BeforeRevision: 1, AfterRevision: 2, Disbursements: []riskPayableDebitItemV7{{a.PayableRef, ownerModeDigestV3(postb), "2"}}, NativeTxID: fact.NativeTxID}
	db := rnTestJSON(t, debit)
	read := RiskNativePayableDisbursementReadV7{AllocationOriginal: ab, AllocationKey: ak, AllocationSignature: as, CoverageOriginal: coverage, SinkDebitOriginal: db, BeneficiaryPostingOriginal: postb, ClearingCollectionOriginal: colb, ReceiptDigest: riskFixtureHexV7(t, entries[2].Pin.OriginalReceiptSHA256), SourceWitnessDigest: riskFixtureHexV7(t, fact.NativeSourceWitnessSHA256)}
	pin := RiskNativePayableDisbursementPinV7{AllocationSHA256: ownerModeDigestV3(ab), AllocationKeySHA256: hex.EncodeToString(ak), AllocationSignatureSHA256: ownerModeDigestV3(as), CoverageSHA256: ownerModeDigestV3(coverage), SinkDebitSHA256: ownerModeDigestV3(db), PostingSHA256: ownerModeDigestV3(postb), ClearingCollectionSHA256: ownerModeDigestV3(colb), ReceiptSHA256: entries[2].Pin.OriginalReceiptSHA256, SourceWitnessSHA256: fact.NativeSourceWitnessSHA256, IndependentReadProofSHA256: rnTestHash("independent actual disbursement read"), SameXIDProofSHA256: entries[2].Pin.SameXIDWitnessSHA256}
	g := RiskNativePayableDisbursementEffectV7{EffectID: r.EffectID, Rows: []RiskNativePayableDisbursementInputV7{{Read: read, Pin: pin}}, ActualPostClearing: []RiskNativePayableClearingCustodyV7{after}, ActualPostSourceProofSHA256: rnTestHash("actual independent clearing post source")}
	return nativePayableSmallFixtureV7{f: f, originals: rows, payments: []RiskNativePayableDisbursementEffectV7{g}, pin: RiskNativePayableRosterPinV7{Scope: s, IndependentCurrentRosterProofSHA256: rnTestHash("actual complete current payable roster"), ActualPaidRaw: "2", ActualOutstandingRaw: "6"}, clearingRef: clear.Read.PayableRef, beneficiaryRef: benef.Read.PayableRef}
}
func TestRiskNativePayableReviewV7ZeroQtyOriginalClaimsAndActualCredit(t *testing.T) {
	f := nativePayableFixtureV7(t)
	initial := append([]RiskNativePayableOriginalInputV7{}, f.originals...)
	for j := range initial {
		initial[j].Read.CurrentPaidRaw, initial[j].Read.CurrentOutstandingRaw, initial[j].Read.CurrentRevision = "0", initial[j].Read.CurrentTotalRaw, 1
		initial[j].Pin.CurrentPaidRaw, initial[j].Pin.CurrentOutstandingRaw, initial[j].Pin.CurrentRevision = "0", initial[j].Pin.CurrentTotalRaw, 1
	}
	entries, ledger := f.f.inputs(t, 2)
	p := f.pin
	p.ActualPaidRaw, p.ActualOutstandingRaw = "0", "8"
	v, e := ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, initial, nil, p)
	if e != nil {
		t.Fatal("zero quantity original claim roster", e)
	}
	status, ok := v.ObservedPayableStatus()
	if !ok || status.ActualDebtorRemainingRaw != 0 || status.OutstandingRaw != "8" || status.PayablesDischarged {
		t.Fatal("zero quantity falsely discharges claim", status)
	}
	entries, ledger = f.f.inputs(t, 3)
	v, e = ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, f.originals, f.payments, f.pin)
	if e != nil {
		t.Fatal("actual clearing disbursement", e)
	}
	status, ok = v.ObservedPayableStatus()
	if !ok || status.ActualDebtorRemainingRaw != 0 || status.PaidRaw != "2" || status.OutstandingRaw != "6" || status.PayablesDischarged {
		t.Fatal("actual original remaining6", status)
	}
	rows, ok := v.Claims()
	if !ok || len(rows) != 2 {
		t.Fatal("actual claims")
	}
	for _, r := range rows {
		if r.PayableRef == f.clearingRef && (r.PaidRaw != "2" || r.OutstandingRaw != "3") {
			t.Fatal("clearing independently selected")
		}
		if r.PayableRef == f.beneficiaryRef && (r.PaidRaw != "0" || r.OutstandingRaw != "3") {
			t.Fatal("invented later beneficiary priority")
		}
	}
	again, e := ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, f.originals, f.payments, f.pin)
	if e != nil {
		t.Fatal("same original restart", e)
	}
	replay, _ := again.Claims()
	for j := range replay {
		if replay[j] != rows[j] {
			t.Fatal("different original identity/second payment")
		}
	}
	// Both original claims join one immutable native payable_plan row.
	// Even separately repinned valid alternate signer evidence is impossible
	// for just the second claim of that same effect.
	foreign := append([]RiskNativePayableOriginalInputV7{}, f.originals...)
	key, sig := riskFixtureKeyAndSigV7(49, foreign[1].Read.PayablePlanBytes)
	foreign[1].Read.PayableKey, foreign[1].Read.PayableSignature = key, sig
	foreign[1].Pin.PayableKeySHA256, foreign[1].Pin.PayableSignatureSHA256 = hex.EncodeToString(key), ownerModeDigestV3(sig)
	if _, e = ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, foreign, f.payments, f.pin); e == nil {
		t.Fatal("same native payable plan alternate signer row")
	}
	if _, e = ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, f.originals, nil, f.pin); e == nil {
		t.Fatal("missing actual disbursement accepted")
	}
	if _, e = ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, f.originals, append(f.payments, f.payments...), f.pin); e == nil {
		t.Fatal("duplicate actual disbursement accepted")
	}
	bad := append([]RiskNativePayableDisbursementEffectV7{}, f.payments...)
	bad[0].ActualPostClearing = append([]RiskNativePayableClearingCustodyV7{}, bad[0].ActualPostClearing...)
	bad[0].ActualPostClearing[0].TotalRaw = "11"
	if _, e = ReviewRiskNativePayablesV7(f.f.startRaw, entries, ledger, f.originals, bad, f.pin); e == nil {
		t.Fatal("wrong independently pinned post-source credit accepted")
	}
}
