//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

type approvedPolicyFixture func(context.Context, ReleaseScope) (ReleasePolicySnapshot, error)

func (f approvedPolicyFixture) ApprovedPolicy(c context.Context, s ReleaseScope) (ReleasePolicySnapshot, error) {
	return f(c, s)
}

type fundedFixture func(context.Context, ReleaseIncident) (ReleaseFundingSnapshot, error)

func (f fundedFixture) VerifiedFunding(c context.Context, i ReleaseIncident) (ReleaseFundingSnapshot, error) {
	return f(c, i)
}

func releaseFixture() (ReleasePolicyGate, ReleasePolicySnapshot, ReleaseOrder) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	scope := ReleaseScope{"BI2X-BI2XUSD", "synthetic-wallet", "policy-01", 3}
	p := ReleasePolicySnapshot{Scope: scope, Approved: true, ApprovalRef: "review-1", OrdinaryFeeDecisionRef: "ordinary-basis-1", ExecutionWriterRef: "matcher-ref",
		FundingWriterRef: "funding-ref", TreasuryAuthorityRef: "treasury-ref", ReadAfter: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute), MaxLeverage: 50,
		MaintenanceRate: 500000, MakerRate: 45000, TakerRate: 45000, ReserveRate: 2000000, BankruptcyRate: 2000000, ProfitRecoveryEnabled: true, ProfitCapRate: 20000000}
	f := func(_ context.Context, _ ReleaseScope) (ReleasePolicySnapshot, error) { return p, nil }
	return ReleasePolicyGate{true, approvedPolicyFixture(f), func() time.Time { return now }}, p,
		ReleaseOrder{Scope: scope, ExplicitV2: true, MarginMode: "ISOLATED", OrderKind: "LIMIT", FundingMode: "MATCHED_ZERO_SUM", Leverage: 10}
}

func TestReleasePolicyOptInAndLegacyIsolation(t *testing.T) {
	ctx := context.Background()
	g, p, r := releaseFixture()
	off := ReleasePolicyGate{}
	if _, ok, e := off.Permit(ctx, r); ok || !errors.Is(e, ErrReleaseDisabled) {
		t.Fatal(ok, e)
	}
	old := r
	old.ExplicitV2 = false
	old.LegacyPosition = true
	old.OrderKind = "MARKET"
	if _, ok, e := off.Permit(ctx, old); ok || e != nil {
		t.Fatal("ordinary legacy flow was intercepted")
	}
	approved, ok, e := g.Permit(ctx, r)
	if !ok || e != nil || approved != p {
		t.Fatal(approved, ok, e)
	}
	for name, mutate := range map[string]func(*ReleaseOrder){
		"cross":                      func(o *ReleaseOrder) { o.MarginMode = "CROSS" },
		"market":                     func(o *ReleaseOrder) { o.OrderKind = "MARKET" },
		"legacy explicitly opted in": func(o *ReleaseOrder) { o.LegacyPosition = true },
		"unproven broader pnl":       func(o *ReleaseOrder) { o.FundingMode = "GENERAL" },
		"too much leverage":          func(o *ReleaseOrder) { o.Leverage = 51 },
	} {
		t.Run(name, func(t *testing.T) {
			q := r
			mutate(&q)
			if _, ok, e := g.Permit(ctx, q); ok || !errors.Is(e, ErrReleaseScope) {
				t.Fatal(ok, e)
			}
		})
	}
	reduce := r
	reduce.ReduceOnly = true
	if _, ok, e := g.Permit(ctx, reduce); ok || !errors.Is(e, ErrReleaseScope) {
		t.Fatal("owned V2 unwind must not use admission paths", e)
	}
	atMaintenance := p
	atMaintenance.MaintenanceRate = 10000000
	g.Policy = approvedPolicyFixture(func(context.Context, ReleaseScope) (ReleasePolicySnapshot, error) { return atMaintenance, nil })
	if _, ok, e := g.Permit(ctx, r); ok || !errors.Is(e, ErrReleaseScope) {
		t.Fatal("entry at maintenance passed", ok, e)
	}
}

func TestReleasePolicyApprovalAndProvenanceCannotBeInferred(t *testing.T) {
	g, p, r := releaseFixture()
	for name, mutate := range map[string]func(*ReleasePolicySnapshot){
		"ordinary fee basis missing": func(p *ReleasePolicySnapshot) { p.OrdinaryFeeDecisionRef = "" },
		"wrong market":               func(p *ReleasePolicySnapshot) { p.Scope.Symbol = "BTC-USD" },
		"wrong actor":                func(p *ReleasePolicySnapshot) { p.Scope.Account = "someone-else" },
		"wrong revision":             func(p *ReleasePolicySnapshot) { p.Scope.Revision++ },
		"no treasury role":           func(p *ReleasePolicySnapshot) { p.TreasuryAuthorityRef = "" },
		"no matching authority":      func(p *ReleasePolicySnapshot) { p.ExecutionWriterRef = "" },
		"no funding authority":       func(p *ReleasePolicySnapshot) { p.FundingWriterRef = "" },
		"approval absent":            func(p *ReleasePolicySnapshot) { p.Approved = false },
		"expired":                    func(p *ReleasePolicySnapshot) { p.ExpiresAt = g.Now() },
		"future":                     func(p *ReleasePolicySnapshot) { p.ReadAfter = g.Now().Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			eg := g
			q := p
			mutate(&q)
			eg.Policy = approvedPolicyFixture(func(context.Context, ReleaseScope) (ReleasePolicySnapshot, error) { return q, nil })
			if _, ok, e := eg.Permit(context.Background(), r); ok || !errors.Is(e, ErrReleaseEvidence) {
				t.Fatal(ok, e)
			}
		})
	}
}

func TestReleaseWalletTenableRaw6AndConservedPnL(t *testing.T) {
	_, p, _ := releaseFixture()
	const qty = int64(830200000)
	const entry = int64(10000000000)
	if e := CheckReleasePartition(p, ReleaseHold{83020000, 16604000, 373590}, 10, qty, 330200000, entry, entry, false); e != nil {
		t.Fatal(e)
	}
	if e := CheckReleasePartition(p, ReleaseHold{20001, 4001, 91}, 10, 200002, 100001, entry, entry, false); !errors.Is(e, ErrReleasePrecision) {
		t.Fatal("rounding drift passed", e)
	}
	if e := CheckReleasePartition(p, ReleaseHold{83020000, 16604000, 373590}, 10, qty, 330200000, entry+1, entry+1, false); !errors.Is(e, ErrReleasePrecision) {
		t.Fatal("sub-atom notional passed", e)
	}
	if e := CheckReleaseMatchedPnL(-40000000, 40000000); e != nil {
		t.Fatal(e)
	}
	for _, x := range [][2]int64{{-60000000, 40000000}, {0, 1}, {math.MinInt64, math.MinInt64}} {
		if e := CheckReleaseMatchedPnL(x[0], x[1]); !errors.Is(e, ErrReleaseScope) {
			t.Fatal("unfunded or overflowing gain passed", e)
		}
	}
}

func TestReleaseFundedRecoveryCannotCreateAClaim(t *testing.T) {
	ctx := context.Background()
	g, p, o := releaseFixture()
	i := ReleaseIncident{o.Scope, "recovery-001", 1}
	donor := ReleaseFundedSource{"pending-profit-proof", "pending-profit-fill", "verified-donor", "profit", i.ID, i.Scope.Symbol, 60000000, true, true, true, true}
	buffer := ReleaseFundedSource{"treasury-proof", "treasury-entitlement", "treasury-wallet", "treasury", i.ID, i.Scope.Symbol, 8000000, true, false, false, false}
	s := ReleaseFundingSnapshot{p, true, i, "historical-executed-fill", p.FundingWriterRef, p.TreasuryAuthorityRef, p.ReadAfter, p.ExpiresAt, true, 20000000, []ReleaseFundedSource{buffer, donor}}
	via := func(s ReleaseFundingSnapshot) fundedFixture {
		return func(context.Context, ReleaseIncident) (ReleaseFundingSnapshot, error) { return s, nil }
	}
	actual, e := g.CheckReleaseFunding(ctx, i, via(s))
	if e != nil || actual != (ReleaseFundingCoverage{12000000, 8000000, 0}) {
		t.Fatal(actual, e)
	}
	expired := s
	expired.ExpiresAt = g.Now()
	if v, e := g.CheckReleaseFunding(ctx, i, via(expired)); v != (ReleaseFundingCoverage{}) || !errors.Is(e, ErrReleaseEvidence) {
		t.Fatal(v, e)
	}
	foreign := s
	foreign.Sources = append([]ReleaseFundedSource(nil), s.Sources...)
	foreign.Sources[0].Symbol = "different-contract"
	if v, e := g.CheckReleaseFunding(ctx, i, via(foreign)); v != (ReleaseFundingCoverage{}) || !errors.Is(e, ErrReleaseEvidence) {
		t.Fatal(v, e)
	}
	g.Enabled = false
	laterPolicy := p
	laterPolicy.ProfitCapRate = 15000000
	laterPolicy.Scope.Revision++
	g.Policy = approvedPolicyFixture(func(context.Context, ReleaseScope) (ReleasePolicySnapshot, error) { return laterPolicy, nil })
	archived := s
	archived.FrozenPolicy.ExpiresAt = g.Now().Add(-time.Minute)
	if v, e := g.CheckReleaseFunding(ctx, i, via(archived)); v != (ReleaseFundingCoverage{12000000, 8000000, 0}) || e != nil {
		t.Fatal("drain repriced pinned historical cap", v, e)
	}
	next := s
	next.Incident.Scope = laterPolicy.Scope
	next.FrozenPolicy = laterPolicy
	next.Sources = []ReleaseFundedSource{donor}
	if v, e := g.CheckReleaseFunding(ctx, next.Incident, via(next)); v != (ReleaseFundingCoverage{RemainingRaw: 11000000}) || !errors.Is(e, ErrReleaseUnfunded) {
		t.Fatal("new pinned 15% cap incorrectly used old terms", v, e)
	}
	zero := s
	zero.Sources = []ReleaseFundedSource{donor}
	actual, e = g.CheckReleaseFunding(ctx, i, via(zero))
	if !errors.Is(e, ErrReleaseUnfunded) || actual != (ReleaseFundingCoverage{RemainingRaw: 8000000}) {
		t.Fatal(actual, e)
	}
	for _, bad := range []ReleaseFundedSource{
		{"shadow-proof", donor.EntitlementID, "another-wallet", "profit", i.ID, i.Scope.Symbol, 60000000, true, true, true, true},
		{"self-proof", "self-claimed", i.Scope.Account, "profit", i.ID, i.Scope.Symbol, 60000000, true, true, true, true},
		{"credited-proof", "credited-historical", "wrong-wallet", "profit", i.ID, i.Scope.Symbol, 60000000, true, true, false, true},
		{"unfunded-proof", "no-ownership", "empty-treasury", "treasury", i.ID, i.Scope.Symbol, 8000000, false, false, false, false},
	} {
		q := s
		q.Sources = append([]ReleaseFundedSource{bad}, s.Sources...)
		if a, e := g.CheckReleaseFunding(ctx, i, via(q)); a != (ReleaseFundingCoverage{}) || !errors.Is(e, ErrReleaseEvidence) {
			t.Fatal(a, e)
		}
	}
}

type ownedFixture func(context.Context, ReleaseScope, string) (ReleaseOwnedLot, error)

func (f ownedFixture) VerifiedOwnedLot(c context.Context, s ReleaseScope, id string) (ReleaseOwnedLot, error) {
	return f(c, s, id)
}

func TestReleaseDrainRetainsPinnedReduceOnly(t *testing.T) {
	ctx := context.Background()
	g, _, order := releaseFixture()
	g.Enabled = false
	if _, ok, e := g.Permit(ctx, order); ok || !errors.Is(e, ErrReleaseDisabled) {
		t.Fatal(ok, e)
	}
	q := ReleaseReduction{Scope: order.Scope, LotID: "old-v2-lot", Side: "SELL", MarginMode: "ISOLATED", OrderKind: "LIMIT", ExpectedVersion: 2, Quantity: 3}
	orig := ReleaseOwnedLot{q.Scope, q.LotID, "LONG", 2, 5, true, false}
	read := func(l ReleaseOwnedLot) ownedFixture {
		return func(context.Context, ReleaseScope, string) (ReleaseOwnedLot, error) { return l, nil }
	}
	if e := PermitReleaseReduction(ctx, q, read(orig)); e != nil {
		t.Fatal("draining lost an owned V2 reduction", e)
	}
	shorter := orig
	shorter.Quantity = 2
	foreign := orig
	foreign.Scope.Account = "other-owner"
	newer := orig
	newer.Version++
	different := orig
	different.Scope.Revision++
	uncertain := orig
	uncertain.Uncertain = true
	for _, l := range []ReleaseOwnedLot{shorter, foreign, newer, different, uncertain, {}} {
		if e := PermitReleaseReduction(ctx, q, read(l)); !errors.Is(e, ErrReleaseEvidence) {
			t.Fatal("unproved reduction allowed", e)
		}
	}
	wrong := q
	wrong.Side = "BUY"
	if e := PermitReleaseReduction(ctx, wrong, read(orig)); !errors.Is(e, ErrReleaseEvidence) {
		t.Fatal("increasing close permitted", e)
	}
}
