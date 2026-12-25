package futuresv2risk

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const now int64 = 10000

func dg(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func base() Snapshot {
	m := Mark{Symbol: "BTC-BI2XUSD", Writer: "writer", CheckpointRef: "checkpoint", SourceSHA256: dg("source"), BookSHA256: dg("book"), PolicyRef: "policy", PolicySHA256: dg("policy"), FrameSHA256: dg("frame"), MarkProofSHA256: dg("mark"), LeaseSHA256: dg("lease"), Generation: 1, SourceSeq: 1, BookSeq: 1, PriceRaw: 100000000, MaintenanceRate: 1000000, SourceMS: 9000, ObservedMS: 9100, ExpiresMS: 13000}
	return Snapshot{Scope: Scope{"release", "STOCK_NINE", "BI2XUSD", 1, 9200, 12000}, Marks: []Mark{m}, Accounts: []Custody{}}
}
func lot(id, owner, mode, side string, q, r, f int64, entry string) Lot {
	return Lot{ID: id, Owner: owner, Symbol: "BTC-BI2XUSD", Side: side, Mode: mode, PolicyRef: "policy", PolicySHA256: dg("policy"), LotSHA256: dg(id), BankruptcyFeePolicySHA256: dg("fee-policy-" + owner), EffectiveBankruptcyRate: 1000000, Version: 1, QtyRaw: q, RiskRaw: r, FeeRaw: f, EntryRaw: entry}
}
func acct(owner, total, held, non string, ls ...Lot) Custody {
	return Custody{Owner: owner, Ref: "ref-" + owner, CustodySHA256: dg("custody-" + owner), FundingEvidenceRef: "fund-" + owner, Revision: 1, TotalRaw: total, HeldRaw: held, NonLotHeldRaw: non, Lots: ls}
}
func evaluate(t *testing.T, s Snapshot) (Assessment, error) {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	return Evaluate(raw, Pin{dg(string(raw)), s.Scope.Release, s.Scope.Lane, s.Scope.Epoch, 12000}, now)
}
func TestIsolatedInclusiveAndBankruptcyEntry(t *testing.T) {
	s := base()
	// Mark N=1,000,000; entry1,090,000 and risk100,000 give equity10,000==MMR.
	l := lot("lot", "A", "ISOLATED", "LONG", 100000000, 100000, 10899, "1090000")
	s.Accounts = []Custody{acct("A", "500000", "110899", "0", l)}
	got, e := evaluate(t, s)
	if e != nil || len(got.Isolated) != 1 {
		t.Fatal(got, e)
	}
	v := got.Isolated[0]
	if !v.Trigger || v.EquityRaw != "10000" || v.MaintenanceRaw != "10000" || v.BankruptcyFeeRaw != "10900" || v.BankruptcyFeeCovered {
		t.Fatal(v)
	}
	// One atom extra margin beyond equality and fee reserve exact changes only
	// fee coverage, never the liquidation trigger formula.
	l.RiskRaw++
	l.FeeRaw++
	s.Accounts = []Custody{acct("A", "500000", "110901", "0", l)}
	got, e = evaluate(t, s)
	if e != nil || got.Isolated[0].Trigger || !got.Isolated[0].BankruptcyFeeCovered {
		t.Fatal(got, e)
	}
	// Stale mark, bad partition & incomplete held sum refuse.
	s.Marks[0].SourceMS = 6000
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("stale accepted")
	}
	s = base()
	s.Scope.Lane = "BI2X_ONLY"
	s.Accounts = []Custody{acct("A", "500000", "110901", "0", l)}
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("stock in BI2X accepted")
	}
}
func TestCrossStrictSignedOrderAndStableTie(t *testing.T) {
	s := base()
	// Two Cross LONGs: gross -50k each, R=30k each; isolated hold 20k;
	// total held=90k includes 10k other, free60k => equity20k==MMR20k.
	b := lot("b", "A", "CROSS", "LONG", 100000000, 30000, 0, "1050000")
	a := lot("a", "A", "CROSS", "LONG", 100000000, 30000, 0, "1050000")
	iso := lot("i", "A", "ISOLATED", "LONG", 100000000, 20000, 0, "1000000")
	s.Accounts = []Custody{acct("A", "150000", "90000", "10000", b, iso, a)}
	got, e := evaluate(t, s)
	if e != nil || len(got.Cross) != 1 || got.Cross[0].Trigger || got.Cross[0].EquityRaw != "20000" || got.Cross[0].MaintenanceRaw != "20000" {
		t.Fatal(got, e)
	}
	s.Accounts[0].TotalRaw = "149999"
	got, e = evaluate(t, s)
	if e != nil || !got.Cross[0].Trigger || got.Cross[0].FirstLotID != "a" {
		t.Fatal(got, e)
	}
	// Make b 1 atom worse: signed lowest first, input order is irrelevant.
	s.Accounts[0].Lots[0].EntryRaw = "1050001"
	got, e = evaluate(t, s)
	if e != nil || got.Cross[0].FirstLotID != "b" {
		t.Fatal(got, e)
	}
	s.Accounts[0].HeldRaw = "89999"
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("unreconciled holds")
	}
}
func adlFixture() Snapshot {
	s := base()
	s.Accounts = []Custody{acct("debtor", "0", "0", "0")}
	starts := []StartLot{}
	// Rank by net/R: d 1.5 highest; others .5.
	// b,c have notional2m/R+net300k vs a1m/300k; stable b<c.
	for _, v := range []struct {
		id         string
		q, r       int64
		entry, net string
	}{
		{"c", 200000000, 200000, "1900000", "100000"},
		{"a", 100000000, 200000, "900000", "100000"},
		{"d", 50000000, 100000, "350000", "150000"},
		{"b", 200000000, 200000, "1900000", "100000"},
	} {
		l := lot(v.id, v.id, "ISOLATED", "LONG", v.q, v.r, 0, v.entry)
		l.NetProfitRaw = v.net
		s.Accounts = append(s.Accounts, acct(v.id, i(v.r).String(), i(v.r).String(), "0", l))
		starts = append(starts, StartLot{v.id, v.id, "LONG", dg("start-" + v.id), 1, v.q})
	}
	s.Incident = &Incident{ID: "incident", Debtor: "debtor", Symbol: "BTC-BI2XUSD", DebtorSide: "SHORT", PolicySHA256: dg("policy"), StartSHA256: dg("start"), LedgerSHA256: dg("incident-ledger"), LiquidationCompletionSHA256: dg("actual-liquidation-completion"), CapNumerator: 1, CapDenominator: 2, InitialQtyRaw: 600000000, RemainingQtyRaw: 500000000, Starts: starts, Losses: []SettledLoss{{"loss", dg("loss"), 100000000, "40", "9000"}}}
	return s
}
func TestADLRankAndRatioCap(t *testing.T) {
	s := adlFixture()
	got, e := evaluate(t, s)
	if e != nil || len(got.ADL) != 4 {
		t.Fatal(got, e)
	}
	want := []string{"d", "b", "c", "a"}
	q := []int64{25000000, 100000000, 100000000, 50000000}
	for j, v := range got.ADL {
		if v.LotID != want[j] || v.QuantityRaw != q[j] {
			t.Fatal(got)
		}
	}
	if got.ReserveDeficitRaw != "40" || got.ReserveProposedRaw != "0" {
		t.Fatal("proposals represented as money", got)
	}
	// Actual receipt consumes part of b's fixed initial cap, not a new 50%
	// of the current remaining size. Current partial lot basis updates exactly.
	s.Incident.Consumed = []SettledADL{{"adl-b", dg("adl-b"), "b", "b", 50000000, "10"}}
	s.Incident.RemainingQtyRaw = 450000000
	for j := range s.Accounts {
		if s.Accounts[j].Owner == "b" {
			a := &s.Accounts[j]
			a.Lots[0].QtyRaw = 150000000
			a.Lots[0].EntryRaw = "1425000"
			a.Lots[0].RiskRaw = 150000
			a.Lots[0].NetProfitRaw = "75000"
			a.Lots[0].Version = 2
			a.TotalRaw = "200000"
			a.HeldRaw = "150000"
		}
	}
	got, e = evaluate(t, s)
	if e != nil {
		t.Fatal(e)
	}
	assertADLQuantity(t, got, "b", 50000000)
	if got.ReserveDeficitRaw != "30" {
		t.Fatal(got)
	}
	s.Incident.Consumed = append(s.Incident.Consumed, s.Incident.Consumed[0])
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("duplicate receipt")
	}
}
func TestReserveOnlyActualTradingDeficitAndPriorDraw(t *testing.T) {
	s := adlFixture()
	s.Incident.RemainingQtyRaw = 0
	s.Incident.Losses[0].QtyRaw = 600000000
	s.Incident.ReserveRef = "reserve"
	s.Incident.ReserveOwner = "reserve-owner"
	s.Incident.ReserveFundingEvidenceRef = "reserve-fund"
	s.Incident.ReserveRevision = 1
	s.Incident.ReserveCustodySHA256 = dg("reserve-custody")
	s.Incident.ReserveApprovalSHA256 = dg("reserve-approval")
	s.Incident.ReserveAvailableRaw = "40"
	s.Incident.ReserveApprovedMaxRaw = "40"
	got, e := evaluate(t, s)
	if e != nil || len(got.ADL) != 0 || got.ReserveProposedRaw != "40" {
		t.Fatal(got, e)
	}
	s.Incident.ReserveDraws = []SettledReserve{{"draw", dg("draw"), "reserve", "30"}}
	s.Incident.ReserveAvailableRaw = "10"
	got, e = evaluate(t, s)
	if e != nil || got.ReserveProposedRaw != "10" {
		t.Fatal(got, e)
	}
	s.Incident.ReserveAvailableRaw = "9"
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("one atom short accepted")
	}
	s.Incident.ReserveDraws = append(s.Incident.ReserveDraws, SettledReserve{"draw2", dg("draw2"), "reserve", "10"})
	s.Incident.ReserveAvailableRaw = "0"
	got, e = evaluate(t, s)
	if e != nil || got.ReserveDeficitRaw != "0" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
}
func TestCrossADLNeedsAllocatedEquityAndExactPin(t *testing.T) {
	s := adlFixture()
	a := &s.Accounts[1]
	a.Lots[0].Mode = "CROSS"
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("inferred cross equity")
	}
	a.Lots[0].CrossAllocatedEquityRaw = "300000"
	a.Lots[0].CrossAllocationSHA256 = dg("actual-cross-allocation")
	if _, e := evaluate(t, s); e != nil {
		t.Fatal(e)
	}
	a.Lots[0].CrossAllocatedEquityRaw = "300001"
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("wrong attributed equity")
	}
	raw, _ := json.Marshal(adlFixture())
	p := Pin{dg(string(raw)), "release", "STOCK_NINE", 1, 12000}
	changed := []byte(strings.Replace(string(raw), "500000000", "500000001", 1))
	if _, e := Evaluate(changed, p, now); e == nil {
		t.Fatal("changed bytes")
	}
}
func TestCrossLogicalAggregateRoundsOnce(t *testing.T) {
	s := base()
	a := lot("a", "A", "CROSS", "LONG", 100, 1, 0, "1")
	b := lot("b", "A", "CROSS", "LONG", 100, 1, 0, "1")
	s.Accounts = []Custody{acct("A", "2", "2", "0", a, b)}
	got, e := evaluate(t, s)
	if e != nil || len(got.Cross) != 1 || got.Cross[0].MaintenanceRaw != "1" || got.Cross[0].Trigger {
		t.Fatal(got, e)
	}
}

// assertADLQuantity requires exactly one actual candidate row, not a
// vacuous loop over an omitted candidate.
func assertADLQuantity(t *testing.T, got Assessment, lotID string, qty int64) {
	t.Helper()
	count := 0
	for _, v := range got.ADL {
		if v.LotID == lotID {
			count++
			if v.QuantityRaw != qty {
				t.Fatalf("lot %s quantity=%d want=%d", lotID, v.QuantityRaw, qty)
			}
		}
	}
	if count != 1 {
		t.Fatalf("lot %s candidate count=%d want=1", lotID, count)
	}
}

// Synthetic 8-unit eligible start, independently configured 1/2 cap,
// one original 2-unit liquidation, and original receipt summaries only.
// This demonstrates conservative local fixed-start cap semantics; it does
// NOT claim native receipt authority or independently owner-confirmed
// treatment of repeated cap calculations.
func fixedCapEightFixture() Snapshot {
	s := base()
	l := lot("eight", "eligible", "ISOLATED", "LONG", 800000000, 800000, 0, "7200000")
	l.NetProfitRaw = "800000"
	s.Accounts = []Custody{acct("debtor", "0", "0", "0"), acct("eligible", "800000", "800000", "0", l)}
	s.Incident = &Incident{ID: "incident-eight", Debtor: "debtor", Symbol: "BTC-BI2XUSD", DebtorSide: "SHORT", PolicySHA256: dg("policy"), StartSHA256: dg("immutable-eight-start"), LedgerSHA256: dg("actual-eight-initial-ledger"), LiquidationCompletionSHA256: dg("actual-eight-liquidation-completion"), CapNumerator: 1, CapDenominator: 2, InitialQtyRaw: 1000000000, RemainingQtyRaw: 800000000, Starts: []StartLot{{"eight", "eligible", "LONG", dg("actual-eight-start-lot"), 1, 800000000}}, Losses: []SettledLoss{{"original-liquidation", dg("original-liquidation"), 200000000, "40", "9000"}}}
	return s
}

func setEightCurrent(s *Snapshot, qty, version, risk int64, entry, net, ledger string) {
	a := &s.Accounts[1]
	l := &a.Lots[0]
	l.QtyRaw = qty
	l.Version = version
	l.RiskRaw = risk
	l.EntryRaw = entry
	l.NetProfitRaw = net
	l.LotSHA256 = dg("current-eight-" + ledger)
	a.Revision = version
	a.CustodySHA256 = dg("current-custody-" + ledger)
	a.TotalRaw = "800000"
	a.HeldRaw = i(risk).String()
	s.Incident.RemainingQtyRaw = qty
	s.Incident.LedgerSHA256 = dg(ledger)
}

func reEvaluateReconstructed(t *testing.T, s Snapshot, want Assessment) {
	t.Helper()
	raw, e := json.Marshal(s)
	if e != nil {
		t.Fatal(e)
	}
	p := Pin{dg(string(raw)), s.Scope.Release, s.Scope.Lane, s.Scope.Epoch, 12000}
	// Simulate a fresh pure evaluator invocation from the same complete
	// immutable start/cap/original receipt roster. No process or native DB
	// restart is being tested here. The exact independent pin is retained.
	var restored Snapshot
	if e = json.Unmarshal(raw, &restored); e != nil {
		t.Fatal(e)
	}
	clone, e := json.Marshal(restored)
	if e != nil || string(clone) != string(raw) {
		t.Fatal("snapshot reconstruction differs", e)
	}
	got, e := Evaluate(clone, p, now)
	if e != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("pure restart changed allowance", got, e)
	}
}

func TestADLIncidentFixedCumulativeCapEight(t *testing.T) {
	s := fixedCapEightFixture()
	got, e := evaluate(t, s)
	if e != nil || len(got.ADL) != 1 {
		t.Fatal(got, e)
	}
	assertADLQuantity(t, got, "eight", 400000000)

	// Current 6 units, but 2 of the original fixed 4-unit budget have
	// actually been consumed. The next allowance is 2, never 3.
	s.Incident.Consumed = []SettledADL{{"adl-eight-first", dg("receipt-eight-first"), "eight", "eligible", 200000000, "20"}}
	setEightCurrent(&s, 600000000, 2, 600000, "5400000", "600000", "actual-eight-ledger-first")
	got, e = evaluate(t, s)
	if e != nil || len(got.ADL) != 1 || got.ReserveDeficitRaw != "20" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	assertADLQuantity(t, got, "eight", 200000000)
	reEvaluateReconstructed(t, s, got)

	// Two distinct actual 2-unit receipts exhaust the original 4-unit
	// cap, even though the current eligible lot still holds 4 units.
	s.Incident.Consumed = append(s.Incident.Consumed, SettledADL{"adl-eight-second", dg("receipt-eight-second"), "eight", "eligible", 200000000, "20"})
	setEightCurrent(&s, 400000000, 3, 400000, "3600000", "400000", "actual-eight-ledger-second")
	got, e = evaluate(t, s)
	if e != nil || len(got.ADL) != 0 || got.ReserveDeficitRaw != "0" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	reEvaluateReconstructed(t, s, got)

	// Change only the second receipt identity. Both independently distinct
	// identity dimensions are mandatory, even with otherwise exact sums.
	original := s.Incident.Consumed[1]
	s.Incident.Consumed[1].EffectID = s.Incident.Consumed[0].EffectID
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("duplicate effect accepted")
	}
	s.Incident.Consumed[1] = original
	s.Incident.Consumed[1].ReceiptSHA256 = s.Incident.Consumed[0].ReceiptSHA256
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("duplicate receipt accepted")
	}
	s.Incident.Consumed[1] = original

	// With distinct receipt identities and exactly reconciled quantities,
	// one raw8 atom above the original cap must still refuse.
	s.Incident.Consumed[1].QtyRaw = 200000001
	setEightCurrent(&s, 399999999, 3, 400000, "3600000", "399999", "actual-eight-ledger-overcap")
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("one atom over fixed incident cap accepted")
	}
}

func TestADLAsymmetricDebtorRemainderAndImmutableRoster(t *testing.T) {
	s := fixedCapEightFixture()
	// Debtor started with 10 units, actual liquidation settled 7.
	// Eligible start is independently 8, so synthetic 1/2 cap is 4.
	s.Incident.ID = "asymmetric-incident"
	s.Incident.StartSHA256 = dg("actual-asymmetric-start")
	s.Incident.LedgerSHA256 = dg("actual-asymmetric-original-ledger")
	s.Incident.Losses[0].QtyRaw = 700000000
	s.Incident.RemainingQtyRaw = 300000000
	got, e := evaluate(t, s)
	if e != nil || len(got.ADL) != 1 || got.ReserveDeficitRaw != "40" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	assertADLQuantity(t, got, "eight", 300000000)
	// A proposal is not an actual receipt; re-evaluation does not consume it.
	reEvaluateReconstructed(t, s, got)

	// Two actual units settle. Debtor remainder is 1, eligible current
	// lot is 6 and unused start budget is 2; proposal must be exactly 1.
	s.Incident.Consumed = []SettledADL{{"asym-first", dg("asym-first-receipt"), "eight", "eligible", 200000000, "20"}}
	setEightCurrent(&s, 600000000, 2, 600000, "5400000", "600000", "actual-asym-first")
	s.Incident.RemainingQtyRaw = 100000000
	got, e = evaluate(t, s)
	if e != nil || len(got.ADL) != 1 || got.ReserveDeficitRaw != "20" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	assertADLQuantity(t, got, "eight", 100000000)

	// An observed profitable opposite lot outside the start roster is
	// ineligible even though its rank would be higher. Cross attribution
	// for this noncandidate is not required.
	fresh := lot("later-cross", "later-cross-owner", "CROSS", "LONG", 100000000, 100000, 0, "100000")
	fresh.NetProfitRaw = "900000"
	s.Accounts = append(s.Accounts, acct(fresh.Owner, "100000", "100000", "0", fresh))
	freshIsolated := lot("later-iso", "later-iso-owner", "ISOLATED", "LONG", 100000000, 100000, 0, "100000")
	freshIsolated.NetProfitRaw = "900000"
	s.Accounts = append(s.Accounts, acct(freshIsolated.Owner, "100000", "100000", "0", freshIsolated))
	got, e = evaluate(t, s)
	if e != nil || len(got.ADL) != 1 || got.ReserveDeficitRaw != "20" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	assertADLQuantity(t, got, "eight", 100000000)
	reEvaluateReconstructed(t, s, got)

	// A distinct actual 1-unit receipt settles the debtor remainder.
	// Original eligible lot still has 5 units and unused cap is 1; no
	// further proposal is allowed. Actual coverage is 20+20, not 3+2+1.
	s.Incident.Consumed = append(s.Incident.Consumed, SettledADL{"asym-second", dg("asym-second-receipt"), "eight", "eligible", 100000000, "20"})
	setEightCurrent(&s, 500000000, 3, 500000, "4500000", "500000", "actual-asym-second")
	s.Incident.RemainingQtyRaw = 0
	got, e = evaluate(t, s)
	if e != nil || len(got.ADL) != 0 || got.ReserveDeficitRaw != "0" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	reEvaluateReconstructed(t, s, got)

	// A contradictory claimed debtor remainder must not validate even
	// with otherwise complete current custody and distinct receipt IDs.
	s.Incident.RemainingQtyRaw = 1
	if _, e = evaluate(t, s); e == nil {
		t.Fatal("unreconciled debtor remainder accepted")
	}
}

func TestADLMissingStartLotNeedsActualFullTerminalConsumption(t *testing.T) {
	s := fixedCapEightFixture()
	// Start account is present and internally reconciled, but the
	// expected lot is absent without any verified terminal receipt.
	s.Accounts[1].Lots = nil
	s.Accounts[1].HeldRaw = "0"
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("missing expected start lot accepted as exit")
	}
	// Even partial original ADL receipts do not prove the remainder
	// vanished. No ordinary terminal receipt type exists in this ABI.
	s.Incident.Consumed = []SettledADL{{"first", dg("first-receipt"), "eight", "eligible", 200000000, "20"}}
	s.Incident.RemainingQtyRaw = 600000000
	if _, e := evaluate(t, s); e == nil {
		t.Fatal("missing expected partially consumed lot accepted")
	}

	// Only a genuine full-consumption receipt can justify absence here.
	// A synthetic full cap is used solely for this terminal proof fixture.
	s.Incident.CapNumerator, s.Incident.CapDenominator = 1, 1
	s.Incident.Consumed = []SettledADL{{"terminal", dg("terminal-receipt"), "eight", "eligible", 800000000, "40"}}
	s.Incident.RemainingQtyRaw = 0
	got, e := evaluate(t, s)
	if e != nil || len(got.ADL) != 0 || got.ReserveDeficitRaw != "0" || got.ReserveProposedRaw != "0" {
		t.Fatal(got, e)
	}
	// Same absent lot with full receipt but original 1/2 cap must refuse.
	s.Incident.CapNumerator, s.Incident.CapDenominator = 1, 2
	if _, e = evaluate(t, s); e == nil {
		t.Fatal("terminal receipt exceeds original cap")
	}
}
