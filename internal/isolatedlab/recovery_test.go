package isolatedlab

import (
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
	"time"
)

func recoveryFixture() RecoveryRequest {
	return RecoveryRequest{
		Enabled: true, IncidentID: "incident1", Contract: "BI2X-PERP", DebtorAccountID: "failed synthetic",
		ExpectedIncidentRevision: 3, DebtorSide: RecoveryLong, FailedOpenQuantity: 220,
		CashShortfall: 22_333, NormalExecutionExhausted: true,
		Now: time.Unix(1000, 0), MaxExecutionAge: 2 * time.Second,
		ProfitCap:   RecoveryCapPolicy{Enabled: true, Version: "synthetic20", ProfitCapAtoms: 20_000_000},
		NormalFills: []NormalFillEvidence{{FillID: "old normal execution", IncidentID: "incident1", Contract: "BI2X-PERP", Quantity: 25, Committed: true}},
	}
}

func recoveryCounterparty(r RecoveryRequest, n int) RecoveryCandidate {
	p := RecoveryCandidate{
		AccountID: fmt.Sprintf("synthetic-%02d", n), Contract: r.Contract, PositionID: fmt.Sprintf("position-%02d", n),
		PositionVersion: "1", Side: RecoveryShort, OpenQuantity: 10, Rank: int64(n),
	}
	p.Execution = RecoveryExecution{
		ProofID: fmt.Sprintf("execution-%02d", n), IncidentID: r.IncidentID, Contract: r.Contract,
		PositionID: p.PositionID, PositionVersion: p.PositionVersion, Price: 9_900, Quantity: 10,
		ObservedAt: r.Now.Add(-time.Second), ExpiresAt: r.Now.Add(time.Second),
		Profit: RecoveryProfit{FundedNetAmount: 5_000, FundingProofID: fmt.Sprintf("funded-%02d", n),
			ConfirmedFunded: true, FreshCloseOnly: true, Proratable: true},
	}
	return p
}

func TestPlanRecoverySyntheticThirty(t *testing.T) {
	r := recoveryFixture()
	for i := range 30 {
		r.Candidates = append(r.Candidates, recoveryCounterparty(r, i))
	}
	r.Treasury = RecoveryTreasury{IncidentID: r.IncidentID, Contract: r.Contract, ReservationID: "ten-synthetic", FreeAllocated: 10_000, ConfirmedFunded: true}
	p, err := PlanRecovery(r)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ReadyToFinalize || p.NormalFilledQuantity != 25 || p.ADLFilledQuantity != 195 || p.ResidualQuantity != 0 ||
		p.RecoveredProfit != 19_500 || p.TreasuryRecovery != 2_833 || p.UnfundedCash != 0 || len(p.Closes) != 20 {
		t.Fatalf("unexpected conservation or too many closes: %+v", p)
	}
	for i, c := range p.Closes {
		q, cap := int64(10), int64(1000)
		if i == 19 {
			q, cap = 5, 500
		}
		if c.AccountID != fmt.Sprintf("synthetic-%02d", i) || c.Quantity != q || c.ProfitRecovery != cap {
			t.Fatalf("unexpected ranked close %d: %+v", i, c)
		}
	}
	rand.New(rand.NewSource(2)).Shuffle(len(r.Candidates), func(i, j int) {
		r.Candidates[i], r.Candidates[j] = r.Candidates[j], r.Candidates[i]
	})
	rp, err := PlanRecovery(r)
	if err != nil || !reflect.DeepEqual(p, rp) {
		t.Fatalf("reordered snapshot changed plan: %+v %v", rp, err)
	}
}

func TestPlanRecoveryExcludesUnrelatedOrUnavailableFunding(t *testing.T) {
	type tc struct {
		name string
		edit func(*RecoveryCandidate)
		adls int64
	}
	for _, c := range []tc{
		{"same-side not eligible", func(c *RecoveryCandidate) { c.Side = RecoveryLong }, 0},
		{"wrong contract", func(c *RecoveryCandidate) { c.Contract = "ETH-PERP" }, 0},
		{"different incident", func(c *RecoveryCandidate) { c.Execution.IncidentID = "incident2" }, 0},
		{"stale position snapshot", func(c *RecoveryCandidate) { c.Execution.PositionVersion = "old" }, 0},
		{"expired execution", func(c *RecoveryCandidate) { c.Execution.ExpiresAt = time.Unix(1000, 0) }, 0},
		{"stale observation", func(c *RecoveryCandidate) { c.Execution.ObservedAt = time.Unix(997, 0) }, 0},
		{"future observation", func(c *RecoveryCandidate) { c.Execution.ObservedAt = time.Unix(1001, 0) }, 0},
		{"closed position", func(c *RecoveryCandidate) { c.OpenQuantity = 0 }, 0},
		{"no executable price", func(c *RecoveryCandidate) { c.Execution.Price = 0 }, 0},
		{"unfunded profit", func(c *RecoveryCandidate) { c.Execution.Profit.ConfirmedFunded = false }, 10},
		{"already credited", func(c *RecoveryCandidate) { c.Execution.Profit.AlreadyCredited = true }, 10},
		{"not new close profit", func(c *RecoveryCandidate) { c.Execution.Profit.FreshCloseOnly = false }, 10},
		{"nonpositive profit", func(c *RecoveryCandidate) { c.Execution.Profit.FundedNetAmount = -3000 }, 10},
		{"no funding proof", func(c *RecoveryCandidate) { c.Execution.Profit.FundingProofID = "" }, 10},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := recoveryFixture()
			candidate := recoveryCounterparty(r, 0)
			c.edit(&candidate)
			r.Candidates = []RecoveryCandidate{candidate}
			// Not actually funded, so a headline amount may not be used.
			r.Treasury = RecoveryTreasury{IncidentID: r.IncidentID, Contract: r.Contract, ReservationID: "unfunded", FreeAllocated: 999_999}
			p, err := PlanRecovery(r)
			if err != nil || p.ReadyToFinalize || p.ADLFilledQuantity != c.adls || p.RecoveredProfit != 0 ||
				p.TreasuryRecovery != 0 || p.UnfundedCash != r.CashShortfall {
				t.Fatalf("unsafe recovery plan: %+v %v", p, err)
			}
		})
	}
}

func TestPlanRecoveryNeverClosesMerelyToCollectProfit(t *testing.T) {
	r := recoveryFixture()
	r.CashShortfall = 20_000
	r.FailedOpenQuantity = 26
	r.Candidates = []RecoveryCandidate{recoveryCounterparty(r, 1), recoveryCounterparty(r, 2)}
	r.Candidates[0].Execution.Profit.Proratable = false
	p, err := PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || len(p.Closes) != 1 || p.Closes[0].Quantity != 1 ||
		p.RecoveredProfit != 0 || p.UnfundedCash != r.CashShortfall {
		t.Fatalf("unexpected additional closes or partial profit seizure: %+v %v", p, err)
	}
	r.FailedOpenQuantity = 25
	p, err = PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || len(p.Closes) != 0 || p.UnfundedCash != r.CashShortfall {
		t.Fatalf("unexpected closes after normal fill covered entire position: %+v %v", p, err)
	}
}

func TestPlanRecoveryCapDefaultOffAndTreasuryLast(t *testing.T) {
	r := recoveryFixture()
	r.FailedOpenQuantity, r.CashShortfall = 35, 100
	r.Candidates = []RecoveryCandidate{recoveryCounterparty(r, 0)}
	r.ProfitCap = RecoveryCapPolicy{}
	r.Treasury = RecoveryTreasury{IncidentID: r.IncidentID, Contract: r.Contract, ReservationID: "confirmed", ConfirmedFunded: true, FreeAllocated: 100}
	p, err := PlanRecovery(r)
	if err != nil || !p.ReadyToFinalize || p.RecoveredProfit != 0 || p.TreasuryRecovery != 100 {
		t.Fatalf("wrong default or funding: %+v %v", p, err)
	}
	r.Treasury.Contract = "ETH-PERP"
	p, err = PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || p.TreasuryRecovery != 0 {
		t.Fatalf("foreign treasury used: %+v %v", p, err)
	}
	r.Treasury.Contract = r.Contract
	r.ProfitCap = RecoveryCapPolicy{Enabled: true, Version: "synthetic20", ProfitCapAtoms: 20_000_000}
	p, err = PlanRecovery(r)
	if err != nil || !p.ReadyToFinalize || p.RecoveredProfit != 100 || p.TreasuryRecovery != 0 {
		t.Fatalf("profit fraction over-collected or treasury used first: %+v %v", p, err)
	}
}

func TestPlanRecoveryRejectsDuplicateMalformedAndUnproven(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*RecoveryRequest)
	}{
		{"disabled", func(r *RecoveryRequest) { r.Enabled = false }},
		{"normal still executable", func(r *RecoveryRequest) { r.NormalExecutionExhausted = false }},
		{"normal fill not committed", func(r *RecoveryRequest) { r.NormalFills[0].Committed = false }},
		{"normal overfills", func(r *RecoveryRequest) { r.NormalFills[0].Quantity = 221 }},
		{"duplicate normal", func(r *RecoveryRequest) { r.NormalFills = append(r.NormalFills, r.NormalFills[0]) }},
		{"duplicate with lower rank and no residual to inspect", func(r *RecoveryRequest) {
			r.FailedOpenQuantity = 35
			r.Candidates[1] = r.Candidates[0]
			r.Candidates[1].Rank = 99
		}},
		{"duplicate proof on different accounts", func(r *RecoveryRequest) { r.Candidates[1].Execution.ProofID = r.Candidates[0].Execution.ProofID }},
		{"duplicate funding proof", func(r *RecoveryRequest) {
			r.Candidates[1].Execution.Profit.FundingProofID = r.Candidates[0].Execution.Profit.FundingProofID
		}},
		{"unversioned cap", func(r *RecoveryRequest) { r.ProfitCap.Version = "" }},
		{"cap greater than all profit", func(r *RecoveryRequest) { r.ProfitCap.ProfitCapAtoms = RecoveryCapScale + 1 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := recoveryFixture()
			r.Candidates = []RecoveryCandidate{recoveryCounterparty(r, 0), recoveryCounterparty(r, 1)}
			c.edit(&r)
			if p, err := PlanRecovery(r); err == nil || p.ReadyToFinalize || len(p.Closes) != 0 {
				t.Fatalf("unsafe planning after malformed input: %+v %v", p, err)
			}
		})
	}
}

func TestRecoveryIntegerProrationAtLimits(t *testing.T) {
	if got := recoveryFloorProduct(math.MaxInt64, math.MaxInt64, math.MaxInt64); got != math.MaxInt64 {
		t.Fatalf("full-width exact proration: %d", got)
	}
	if got := recoveryFloorProduct(math.MaxInt64, 20_000_000, RecoveryCapScale); got != 1_844_674_407_370_955_161 {
		t.Fatalf("full-width cap with rounding down: %d", got)
	}
}

func TestRecoverySideTieRankAndShortfallTerminal(t *testing.T) {
	r := recoveryFixture()
	r.DebtorSide, r.FailedOpenQuantity, r.CashShortfall = RecoveryShort, 35, 0
	wrong := recoveryCounterparty(r, 0)
	z, a := recoveryCounterparty(r, 3), recoveryCounterparty(r, 2)
	z.Side, a.Side = RecoveryLong, RecoveryLong
	z.Rank, a.Rank = 1, 1
	r.Candidates = []RecoveryCandidate{wrong, z, a}
	p, err := PlanRecovery(r)
	if err != nil || !p.ReadyToFinalize || len(p.Closes) != 1 ||
		p.Closes[0].AccountID != a.AccountID || p.Closes[0].ProfitRecovery != 0 ||
		p.ExpectedIncidentRevision != r.ExpectedIncidentRevision {
		t.Fatalf("wrong side chosen, tie nondeterministic or took profit despite no deficit: %+v %v", p, err)
	}
}

func independentRecoveryFixture(r RecoveryRequest, id string, rank, fundedProfit int64) IndependentFundedClose {
	return IndependentFundedClose{
		CloseID: id, AccountID: "synthetic-owner-" + id, IncidentID: r.IncidentID, Contract: r.Contract, Rank: rank,
		ExecutedAt: r.Now.Add(-time.Second), ExpiresAt: r.Now.Add(time.Second),
		Committed: true, IndependentlyChosen: true, PendingCredit: true,
		Profit: RecoveryProfit{FundedNetAmount: fundedProfit, FundingProofID: "escrow-" + id,
			ConfirmedFunded: true, FreshCloseOnly: true},
	}
}

func TestIndependentFundedClosesAfterNormalExposureClosed(t *testing.T) {
	r := recoveryFixture()
	// Synthetic cents: normal execution already closed all exposure. The
	// $20 cash deficit needs funding but may never create another fill.
	r.FailedOpenQuantity, r.CashShortfall = 25, 2000
	r.Candidates = []RecoveryCandidate{recoveryCounterparty(r, 0), recoveryCounterparty(r, 1)}
	fund8 := independentRecoveryFixture(r, "close-a", 0, 4000)
	fund12 := independentRecoveryFixture(r, "close-b", 1, 6000)
	r.IndependentFundedCloses = []IndependentFundedClose{fund12, fund8}
	r.Treasury = RecoveryTreasury{IncidentID: r.IncidentID, Contract: r.Contract, ReservationID: "treasury", ConfirmedFunded: true, FreeAllocated: 800}
	p, err := PlanRecovery(r)
	if err != nil || !p.ReadyToFinalize || p.RecoveredProfit != 2000 || p.TreasuryRecovery != 0 || p.UnfundedCash != 0 ||
		len(p.IndependentRecoveries) != 2 || p.IndependentRecoveries[0].CloseID != "close-a" ||
		p.IndependentRecoveries[0].ProfitRecovery != 800 || p.IndependentRecoveries[1].ProfitRecovery != 1200 || len(p.Closes) != 0 {
		t.Fatalf("wanted $8+$12 without creating fills: %+v %v", p, err)
	}
	r.IndependentFundedCloses = []IndependentFundedClose{fund12}
	p, err = PlanRecovery(r)
	if err != nil || !p.ReadyToFinalize || p.RecoveredProfit != 1200 || p.TreasuryRecovery != 800 || p.UnfundedCash != 0 || len(p.Closes) != 0 {
		t.Fatalf("wanted $12 + $8 treasury without creating fills: %+v %v", p, err)
	}
	r.Treasury.FreeAllocated = 500
	p, err = PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || p.RecoveredProfit != 1200 || p.TreasuryRecovery != 500 || p.UnfundedCash != 300 || len(p.Closes) != 0 {
		t.Fatalf("wanted $3 unfunded and no create fills/finalize: %+v %v", p, err)
	}
	r.ProfitCap = RecoveryCapPolicy{}
	p, err = PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || p.RecoveredProfit != 0 || p.UnfundedCash != 1500 || len(p.IndependentRecoveries) != 0 {
		t.Fatalf("profit cap zero-value must not take pending profit: %+v %v", p, err)
	}
}

func TestIndependentRecoveryRequiresFreshFundedPendingCredit(t *testing.T) {
	for _, item := range []struct {
		name string
		edit func(*IndependentFundedClose)
	}{
		{"wrong incident", func(c *IndependentFundedClose) { c.IncidentID = "not this" }},
		{"unrelated contract", func(c *IndependentFundedClose) { c.Contract = "ETH-PERP" }},
		{"already credited", func(c *IndependentFundedClose) { c.Profit.AlreadyCredited = true }},
		{"not escrowed", func(c *IndependentFundedClose) { c.Profit.ConfirmedFunded = false }},
		{"not committed", func(c *IndependentFundedClose) { c.Committed = false }},
		{"not pending", func(c *IndependentFundedClose) { c.PendingCredit = false }},
		{"closed solely for recovery", func(c *IndependentFundedClose) { c.IndependentlyChosen = false }},
		{"future evidence", func(c *IndependentFundedClose) { c.ExecutedAt = time.Unix(1001, 0) }},
		{"expired evidence", func(c *IndependentFundedClose) { c.ExpiresAt = time.Unix(1000, 0) }},
		{"aged evidence", func(c *IndependentFundedClose) { c.ExecutedAt = time.Unix(997, 0) }},
	} {
		t.Run(item.name, func(t *testing.T) {
			r := recoveryFixture()
			r.FailedOpenQuantity, r.CashShortfall = 25, 2000
			c := independentRecoveryFixture(r, "close", 0, 10000)
			item.edit(&c)
			r.IndependentFundedCloses = []IndependentFundedClose{c}
			p, err := PlanRecovery(r)
			if err != nil || p.ReadyToFinalize || p.RecoveredProfit != 0 || p.UnfundedCash != 2000 {
				t.Fatalf("ineligible credit entered recovery: %+v %v", p, err)
			}
		})
	}
}

func TestIndependentRecoveryProhibitsDuplicateEvidence(t *testing.T) {
	for _, item := range []struct {
		name string
		edit func(*RecoveryRequest)
	}{
		{"normal fill close ID", func(r *RecoveryRequest) { r.IndependentFundedCloses[0].CloseID = r.NormalFills[0].FillID }},
		{"ADL proof ID", func(r *RecoveryRequest) { r.IndependentFundedCloses[0].CloseID = r.Candidates[0].Execution.ProofID }},
		{"ADL funding proof ID", func(r *RecoveryRequest) {
			r.IndependentFundedCloses[0].Profit.FundingProofID = r.Candidates[0].Execution.Profit.FundingProofID
		}},
		{"repeated pending close", func(r *RecoveryRequest) {
			r.IndependentFundedCloses = append(r.IndependentFundedCloses, r.IndependentFundedCloses[0])
		}},
		{"distinct closes same funding", func(r *RecoveryRequest) {
			d := r.IndependentFundedCloses[0]
			d.CloseID += "-different"
			r.IndependentFundedCloses = append(r.IndependentFundedCloses, d)
		}},
		{"same proof as treasury", func(r *RecoveryRequest) {
			r.Treasury = RecoveryTreasury{IncidentID: r.IncidentID, Contract: r.Contract,
				ReservationID: r.IndependentFundedCloses[0].Profit.FundingProofID, ConfirmedFunded: true, FreeAllocated: 1000}
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			r := recoveryFixture()
			r.IndependentFundedCloses = []IndependentFundedClose{independentRecoveryFixture(r, "close", 0, 100)}
			r.Candidates = []RecoveryCandidate{recoveryCounterparty(r, 0)}
			item.edit(&r)
			if p, err := PlanRecovery(r); err == nil || p.ReadyToFinalize || len(p.IndependentRecoveries) != 0 {
				t.Fatalf("duplicate evidence accepted: %+v %v", p, err)
			}
		})
	}
}

func TestRecoveryPreservesExactEightDecimalAdminCap(t *testing.T) {
	r := recoveryFixture()
	r.FailedOpenQuantity, r.CashShortfall = 25, 2
	r.ProfitCap = RecoveryCapPolicy{Enabled: true, Version: "precise", ProfitCapAtoms: 1}
	r.IndependentFundedCloses = []IndependentFundedClose{independentRecoveryFixture(r, "exact", 0, 100_000_000)}
	p, err := PlanRecovery(r)
	if err != nil || p.ReadyToFinalize || p.RecoveredProfit != 1 || p.UnfundedCash != 1 ||
		len(p.IndependentRecoveries) != 1 || p.IndependentRecoveries[0].ProfitRecovery != 1 {
		t.Fatalf("eighth decimal lost or rounded up: %+v %v", p, err)
	}
}
