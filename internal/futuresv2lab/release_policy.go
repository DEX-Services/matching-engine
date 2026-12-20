//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"math"
	"math/big"
	"time"
)

var (
	ErrReleaseDisabled  = errors.New("isolated Futures V2 release not explicitly enabled")
	ErrReleaseScope     = errors.New("release policy does not permit this V2 exposure")
	ErrReleaseEvidence  = errors.New("authoritative V2 release evidence missing, expired, or mismatched")
	ErrReleasePrecision = errors.New("execution cannot be represented or collateralized at standard wallet precision")
	ErrReleaseUnfunded  = errors.New("V2 treasury and eligible funded profit do not cover this incident")
)

const releaseRateScale int64 = 100_000_000
const releaseNotionalDen int64 = 10_000_000_000

// ReleaseScope is selected by the internal gateway from the order and known
// wallet/manifest revision, never trusted as client policy input.
type ReleaseScope struct {
	Symbol, Account, PolicyID string
	Revision                  int64
}

// ReleasePolicySnapshot is read from an authoritative configuration service.
// IDs here are references, not independent proof. Only a trusted reader
// may establish the approval and current actor/role/authority provenance.
// This lab package provides no production reader or registration.
type ReleasePolicySnapshot struct {
	Scope                                                      ReleaseScope
	Approved                                                   bool
	ApprovalRef, OrdinaryFeeDecisionRef                        string
	ExecutionWriterRef, FundingWriterRef, TreasuryAuthorityRef string
	ReadAfter, ExpiresAt                                       time.Time
	MaxLeverage, MaintenanceRate                               int64
	MakerRate, TakerRate, ReserveRate, BankruptcyRate          int64
	ProfitRecoveryEnabled                                      bool
	ProfitCapRate                                              int64
}

type ReleasePolicyReader interface {
	ApprovedPolicy(context.Context, ReleaseScope) (ReleasePolicySnapshot, error)
}

type ReleaseOrder struct {
	Scope                                  ReleaseScope
	ExplicitV2, LegacyPosition, ReduceOnly bool
	MarginMode, OrderKind, FundingMode     string
	Leverage                               int64
}

// ReleasePolicyGate is opt-in. Its zero value never intercepts default/V1
// activity. An explicit but invalid V2 request fails closed, never falling
// through to a V1 open. The caller must keep its old V1 execution path intact.
type ReleasePolicyGate struct {
	Enabled bool
	Policy  ReleasePolicyReader
	Now     func() time.Time
}

func (g ReleasePolicyGate) Permit(ctx context.Context, in ReleaseOrder) (ReleasePolicySnapshot, bool, error) {
	if !in.ExplicitV2 {
		return ReleasePolicySnapshot{}, false, nil
	}
	if !g.Enabled {
		return ReleasePolicySnapshot{}, false, ErrReleaseDisabled
	}
	if in.LegacyPosition || in.ReduceOnly || in.MarginMode != "ISOLATED" || in.OrderKind != "LIMIT" ||
		in.FundingMode != "MATCHED_ZERO_SUM" || in.Leverage < 1 ||
		!validReleaseScope(in.Scope) {
		return ReleasePolicySnapshot{}, false, ErrReleaseScope
	}
	p, e := g.approved(ctx, in.Scope)
	if e != nil {
		return ReleasePolicySnapshot{}, false, e
	}
	if in.Leverage > p.MaxLeverage || p.MaintenanceRate > (releaseRateScale-1)/in.Leverage {
		return ReleasePolicySnapshot{}, false, ErrReleaseScope
	}
	return p, true, nil
}

func validReleaseScope(s ReleaseScope) bool {
	return s.Revision > 0 && id.MatchString(s.Symbol) && id.MatchString(s.Account) && id.MatchString(s.PolicyID)
}

func (g ReleasePolicyGate) approved(ctx context.Context, s ReleaseScope) (ReleasePolicySnapshot, error) {
	if ctx == nil || g.Policy == nil {
		return ReleasePolicySnapshot{}, ErrReleaseEvidence
	}
	p, e := g.Policy.ApprovedPolicy(ctx, s)
	if e != nil {
		return ReleasePolicySnapshot{}, ErrReleaseEvidence
	}
	now := time.Now()
	if g.Now != nil {
		now = g.Now()
	}
	if !p.Approved || p.Scope != s || !validReleaseScope(p.Scope) ||
		!id.MatchString(p.ApprovalRef) || !id.MatchString(p.OrdinaryFeeDecisionRef) ||
		!id.MatchString(p.ExecutionWriterRef) || !id.MatchString(p.FundingWriterRef) ||
		!id.MatchString(p.TreasuryAuthorityRef) || p.ReadAfter.IsZero() || p.ReadAfter.After(now) ||
		!p.ExpiresAt.After(now) || !p.ExpiresAt.After(p.ReadAfter) ||
		p.MaxLeverage < 1 || p.MaintenanceRate < 1 || p.MaintenanceRate >= releaseRateScale ||
		p.MakerRate < 0 || p.MakerRate >= releaseRateScale || p.TakerRate < 0 || p.TakerRate >= releaseRateScale ||
		p.BankruptcyRate < 0 || p.ReserveRate < p.BankruptcyRate || p.ReserveRate >= releaseRateScale ||
		p.ProfitCapRate < 0 || p.ProfitCapRate > releaseRateScale {
		return ReleasePolicySnapshot{}, ErrReleaseEvidence
	}
	return p, nil
}

// ReleaseHold uses standard wallet minor units (six decimal places). An
// execution price and quantity use the engine's eight-decimal representation.
type ReleaseHold struct{ Risk, Fee, Opening int64 }

// CheckReleasePartition is a side-effect-free preflight of one opening leg.
// It requires exactly representable raw6 notional per supported fill and checks
// independent ceiling obligations against the existing order hold. It never
// rounds a positive residual DOWN to create artificial collateral. The native
// wallet still must repeat validation under row lock and claim its own receipt.
func CheckReleasePartition(p ReleasePolicySnapshot, held ReleaseHold, leverage,
	wholeQty, fillQty, matchPrice, reservationCeiling int64, maker bool) error {
	if leverage < 1 || wholeQty < 1 || fillQty < 1 || fillQty > wholeQty || matchPrice < 1 ||
		reservationCeiling < matchPrice || p.ReserveRate < 0 || p.ReserveRate >= releaseRateScale ||
		p.MakerRate < 0 || p.MakerRate >= releaseRateScale || p.TakerRate < 0 || p.TakerRate >= releaseRateScale {
		return ErrReleasePrecision
	}
	taken, e := releaseProduct(fillQty, matchPrice, releaseNotionalDen, true, false)
	if e != nil || taken == 0 {
		return ErrReleasePrecision
	}
	residual, e := releaseProduct(wholeQty-fillQty, reservationCeiling, releaseNotionalDen, false, true)
	if e != nil {
		return e
	}
	rate := p.TakerRate
	if maker {
		rate = p.MakerRate
	}
	want := []struct{ available, a, b, rateA, rateB, den int64 }{
		{held.Risk, taken, residual, 1, 1, leverage},
		{held.Fee, taken, residual, p.ReserveRate, p.ReserveRate, releaseRateScale},
		{held.Opening, taken, residual, rate, max(p.MakerRate, p.TakerRate), releaseRateScale},
	}
	for _, w := range want {
		first, e := releaseProduct(w.a, w.rateA, w.den, false, true)
		if e != nil {
			return e
		}
		rest, e := releaseProduct(w.b, w.rateB, w.den, false, true)
		if e != nil {
			return e
		}
		if w.available < 0 || first > w.available || rest > w.available-first {
			return ErrReleasePrecision
		}
	}
	return nil
}

func releaseProduct(a, b, den int64, exact, ceil bool) (int64, error) {
	if a < 0 || b < 0 || den <= 0 {
		return 0, ErrReleasePrecision
	}
	product := new(big.Int).Mul(big.NewInt(a), big.NewInt(b))
	quot, rem := new(big.Int), new(big.Int)
	quot.QuoRem(product, big.NewInt(den), rem)
	if rem.Sign() != 0 {
		if exact {
			return 0, ErrReleasePrecision
		}
		if ceil {
			quot.Add(quot, big.NewInt(1))
		}
	}
	if !quot.IsInt64() {
		return 0, ErrReleasePrecision
	}
	return quot.Int64(), nil
}

// CheckReleaseMatchedPnL does not assert that a positive amount is funded;
// it only fences the supported conserved two-party path. The standard wallet
// still needs both owned lots, synchronized revisions and funding validation.
func CheckReleaseMatchedPnL(a, b int64) error {
	if a == math.MinInt64 || b == math.MinInt64 || a != -b {
		return ErrReleaseScope
	}
	return nil
}

// ReleaseIncident names the exact immutable already-executed loss. It does
// not carry caller-chosen loss or funding amounts.
type ReleaseIncident struct {
	Scope   ReleaseScope
	ID      string
	Version int64
}
type ReleaseFundedSource struct {
	ProofID, EntitlementID, Owner, Kind, IncidentID, Symbol                   string
	FundedRaw                                                                 int64
	CurrentlyOwned, PendingPositivePnL, NotYetCredited, IndependentlyExecuted bool
}
type ReleaseFundingSnapshot struct {
	FrozenPolicy                                              ReleasePolicySnapshot
	PolicyPinned                                              bool
	Incident                                                  ReleaseIncident
	HistoricalFillRef, FundingWriterRef, TreasuryAuthorityRef string
	ReadAfter, ExpiresAt                                      time.Time
	Verified                                                  bool
	LossRaw                                                   int64
	Sources                                                   []ReleaseFundedSource
}
type ReleaseFundingReader interface {
	VerifiedFunding(context.Context, ReleaseIncident) (ReleaseFundingSnapshot, error)
}
type ReleaseFundingCoverage struct{ ProfitRaw, TreasuryRaw, RemainingRaw int64 }

// CheckReleaseFunding is a readiness check, not a transferable authorization.
// A trusted source resolves the incident's pinned historical policy and fresh
// owned funds. A new admission policy or drain state cannot change a prior cap.
// It never creates an order or credits a wallet; terminal
// incident settlement must atomically verify, rank, and claim eligible sources
// again under its database locks. Uncovered losses have no payable plan.
func (g ReleasePolicyGate) CheckReleaseFunding(ctx context.Context, i ReleaseIncident, funding ReleaseFundingReader) (ReleaseFundingCoverage, error) {
	if ctx == nil || !validReleaseScope(i.Scope) || !id.MatchString(i.ID) || i.Version < 1 || funding == nil {
		return ReleaseFundingCoverage{}, ErrReleaseEvidence
	}
	f, e := funding.VerifiedFunding(ctx, i)
	p := f.FrozenPolicy
	now := time.Now()
	if g.Now != nil {
		now = g.Now()
	}
	if e != nil || !f.Verified || !f.PolicyPinned || !p.Approved || p.Scope != i.Scope || !id.MatchString(p.ApprovalRef) || !id.MatchString(p.FundingWriterRef) || !id.MatchString(p.TreasuryAuthorityRef) || p.ProfitCapRate < 0 || p.ProfitCapRate > releaseRateScale || f.Incident != i || f.FundingWriterRef != p.FundingWriterRef ||
		f.TreasuryAuthorityRef != p.TreasuryAuthorityRef || !id.MatchString(f.HistoricalFillRef) ||
		f.ReadAfter.IsZero() || f.ReadAfter.After(now) || !f.ExpiresAt.After(now) ||
		f.LossRaw <= 0 || len(f.Sources) > 1024 {
		return ReleaseFundingCoverage{}, ErrReleaseEvidence
	}
	left := f.LossRaw
	ptr := ReleaseFundingCoverage{}
	proofs, entitlements := map[string]bool{}, map[string]bool{}
	var treasury int64
	for _, s := range f.Sources {
		if !id.MatchString(s.ProofID) || !id.MatchString(s.EntitlementID) || !id.MatchString(s.Owner) || s.FundedRaw <= 0 ||
			s.IncidentID != i.ID || s.Symbol != i.Scope.Symbol || !s.CurrentlyOwned || proofs[s.ProofID] || entitlements[s.EntitlementID] || s.Owner == i.Scope.Account {
			return ReleaseFundingCoverage{}, ErrReleaseEvidence
		}
		proofs[s.ProofID] = true
		entitlements[s.EntitlementID] = true
		switch s.Kind {
		case "profit":
			if !s.PendingPositivePnL || !s.NotYetCredited || !s.IndependentlyExecuted {
				return ReleaseFundingCoverage{}, ErrReleaseEvidence
			}
			if p.ProfitRecoveryEnabled {
				cap, e := releaseProduct(s.FundedRaw, p.ProfitCapRate, releaseRateScale, false, false)
				if e != nil {
					return ReleaseFundingCoverage{}, e
				}
				take := min(left, cap)
				ptr.ProfitRaw += take
				left -= take
			}
		case "treasury":
			if s.PendingPositivePnL || s.IndependentlyExecuted {
				return ReleaseFundingCoverage{}, ErrReleaseEvidence
			}
			// Bound accumulation by the incident loss, avoiding overflow even if
			// several independently backed sources contain surplus amounts.
			treasury += min(f.LossRaw-treasury, s.FundedRaw)
		default:
			return ReleaseFundingCoverage{}, ErrReleaseEvidence
		}
	}
	ptr.TreasuryRaw = min(left, treasury)
	left -= ptr.TreasuryRaw
	if left != 0 {
		return ReleaseFundingCoverage{RemainingRaw: left}, ErrReleaseUnfunded
	}
	return ptr, nil
}

// ReleaseReduction identifies a bounded reduce-only order against exactly one
// previously committed V2 lot and its frozen policy. It is not a new admission.
type ReleaseReduction struct {
	Scope                              ReleaseScope
	LotID, Side, MarginMode, OrderKind string
	ExpectedVersion, Quantity          int64
}
type ReleaseOwnedLot struct {
	Scope                ReleaseScope
	LotID, Side          string
	Version, Quantity    int64
	Committed, Uncertain bool
}
type ReleaseOwnedLotReader interface {
	VerifiedOwnedLot(context.Context, ReleaseScope, string) (ReleaseOwnedLot, error)
}

// PermitReleaseReduction intentionally does not use a current admission
// toggle or look up fresh fee approvals. During draining an existing V2 lot
// keeps its pinned policy and the ability to reduce; a fresh locked wallet
// contract must recheck version, quantity and ownership before settlement.
// Unknown/legacy/unsettled lots never migrate or fall back.
func PermitReleaseReduction(ctx context.Context, q ReleaseReduction, repo ReleaseOwnedLotReader) error {
	if ctx == nil || repo == nil || !validReleaseScope(q.Scope) || !id.MatchString(q.LotID) ||
		q.MarginMode != "ISOLATED" || q.OrderKind != "LIMIT" || q.ExpectedVersion < 1 || q.Quantity <= 0 ||
		(q.Side != "BUY" && q.Side != "SELL") {
		return ErrReleaseScope
	}
	l, e := repo.VerifiedOwnedLot(ctx, q.Scope, q.LotID)
	if e != nil || l.Scope != q.Scope || l.LotID != q.LotID || l.Version != q.ExpectedVersion || !l.Committed ||
		l.Uncertain || l.Quantity < q.Quantity || !(l.Side == "LONG" && q.Side == "SELL" || l.Side == "SHORT" && q.Side == "BUY") {
		return ErrReleaseEvidence
	}
	return nil
}
