package isolatedlab

import (
	"cmp"
	"errors"
	"math/bits"
	"slices"
	"time"
)

// The ADL model is an isolated, opt-in planner. It performs no executions,
// ledger writes, external calls or policy activation.
type RecoverySide string

const (
	RecoveryLong  RecoverySide = "LONG"
	RecoveryShort RecoverySide = "SHORT"

	// RecoveryCapScale represents 100% in the versioned cap configuration.
	RecoveryCapScale int64 = 100_000_000
)

// RecoveryCapPolicy applies ONLY to eligible, independently funded net
// profit from new ADL closes. The zero value never takes user profit.
type RecoveryCapPolicy struct {
	Enabled        bool
	Version        string
	ProfitCapAtoms int64
}

// NormalFillEvidence references one irrevocably completed normal executable
// close. The caller must source it from committed execution state, not the
// order request. The planner does not replace, amend, or reverse these fills.
type NormalFillEvidence struct {
	FillID, IncidentID, Contract string
	Quantity                     int64
	Committed                    bool
}

type RecoveryCandidate struct {
	AccountID, Contract, PositionID, PositionVersion string
	Side                                             RecoverySide
	OpenQuantity                                     int64
	// Smaller ranks have priority. This is a trusted pre-ranked input from
	// risk; it is not assigned here from mutable prices or by a customer.
	Rank int64
	// A new executable close of up to Quantity for this exact incident,
	// position version and contract, furnished by the lab exercise.
	Execution RecoveryExecution
}

type RecoveryExecution struct {
	ProofID, IncidentID, Contract, PositionID, PositionVersion string
	ObservedAt, ExpiresAt                                      time.Time
	Quantity, Price                                            int64
	// A separate, attested positive, independently funded NET profit
	// attributable to this close at Quantity (after attributable costs).
	// Unfunded or already credited profit is never eligible.
	Profit RecoveryProfit
}

type RecoveryProfit struct {
	FundedNetAmount                  int64
	FundingProofID                   string
	ConfirmedFunded, AlreadyCredited bool
	FreshCloseOnly                   bool
	// Must be independently proven by the out-of-band cash reservation.
	// Otherwise it may fund only the quoted quantity in full.
	Proratable bool
}

// IndependentFundedClose is a committed close already chosen for a genuine
// reason independent of deficit recovery. It is eligible only before credit,
// when incident-bound escrow can prove its net profit is new and funded.
// Recovery may reduce the pending credit but never alters the executed fill.
type IndependentFundedClose struct {
	CloseID, AccountID, IncidentID, Contract      string
	Rank                                          int64
	ExecutedAt, ExpiresAt                         time.Time
	Committed, IndependentlyChosen, PendingCredit bool
	Profit                                        RecoveryProfit
}

type IndependentRecovery struct {
	CloseID, AccountID, FundingProofID string
	ProfitRecovery                     int64
}

// RecoveryTreasury is an already funded, segregated reservation for this
// incident and contract. A budget, estimate, expected inflow or public balance
// is not a reservation and must not set ConfirmedFunded.
type RecoveryTreasury struct {
	IncidentID, Contract, ReservationID string
	FreeAllocated                       int64
	ConfirmedFunded                     bool
}

type RecoveryRequest struct {
	Enabled                               bool
	IncidentID, Contract, DebtorAccountID string
	ExpectedIncidentRevision              uint64
	DebtorSide                            RecoverySide
	FailedOpenQuantity, CashShortfall     int64
	NormalExecutionExhausted              bool
	NormalFills                           []NormalFillEvidence
	Now                                   time.Time
	MaxExecutionAge                       time.Duration
	ProfitCap                             RecoveryCapPolicy
	Candidates                            []RecoveryCandidate
	IndependentFundedCloses               []IndependentFundedClose
	Treasury                              RecoveryTreasury
}

type RecoveryClose struct {
	AccountID, PositionID, ExpectedPositionVersion, ExecutionProofID string
	Quantity, Price                                                  int64
	FundingProofID                                                   string
	ProfitRecovery                                                   int64
}

type RecoveryPlan struct {
	IncidentID, Contract, ProfitPolicyVersion, TreasuryReservationID string
	ExpectedIncidentRevision                                         uint64
	NormalFilledQuantity, ADLFilledQuantity, ResidualQuantity        int64
	CashShortfall, RecoveredProfit, TreasuryRecovery, UnfundedCash   int64
	Closes                                                           []RecoveryClose
	IndependentRecoveries                                            []IndependentRecovery
	// Plans are side-effect free. Even when true this is NOT confirmation
	// that a fill or credit occurred. Commit requires a single durable
	// transaction with compare-and-swap, proof consumption and replay guard.
	ReadyToFinalize bool
}

// PlanRecovery takes a post-normal-execution snapshot and computes proposed
// ADL closes and loss funding. It never creates extra closes to fund a gap;
// treasury funding is planned only after all eligible genuine closes.
func PlanRecovery(r RecoveryRequest) (RecoveryPlan, error) {
	if !r.Enabled {
		return RecoveryPlan{}, errors.New("isolated ADL is disabled")
	}
	if r.IncidentID == "" || r.Contract == "" || r.DebtorAccountID == "" ||
		r.ExpectedIncidentRevision == 0 || (r.DebtorSide != RecoveryLong && r.DebtorSide != RecoveryShort) ||
		r.FailedOpenQuantity <= 0 || r.CashShortfall < 0 || r.Now.IsZero() || r.MaxExecutionAge <= 0 {
		return RecoveryPlan{}, errors.New("invalid recovery incident")
	}
	if !r.NormalExecutionExhausted {
		return RecoveryPlan{}, errors.New("normal liquidation must be exhausted first")
	}
	if r.ProfitCap.Enabled && (r.ProfitCap.Version == "" || r.ProfitCap.ProfitCapAtoms < 0 || r.ProfitCap.ProfitCapAtoms > RecoveryCapScale) {
		return RecoveryPlan{}, errors.New("invalid versioned profit cap")
	}

	p := RecoveryPlan{
		IncidentID: r.IncidentID, Contract: r.Contract, ExpectedIncidentRevision: r.ExpectedIncidentRevision,
		ResidualQuantity: r.FailedOpenQuantity, CashShortfall: r.CashShortfall, UnfundedCash: r.CashShortfall,
	}
	if r.ProfitCap.Enabled {
		p.ProfitPolicyVersion = r.ProfitCap.Version
	}
	seenFills := map[string]bool{}
	for _, f := range r.NormalFills {
		if !f.Committed || f.FillID == "" || seenFills[f.FillID] || f.IncidentID != r.IncidentID ||
			f.Contract != r.Contract || f.Quantity <= 0 || f.Quantity > p.ResidualQuantity {
			return RecoveryPlan{}, errors.New("invalid committed normal-fill evidence")
		}
		seenFills[f.FillID] = true
		p.NormalFilledQuantity += f.Quantity
		p.ResidualQuantity -= f.Quantity
	}

	cs := slices.Clone(r.Candidates)
	slices.SortFunc(cs, func(a, b RecoveryCandidate) int {
		if a.Rank < b.Rank {
			return -1
		}
		if a.Rank > b.Rank {
			return 1
		}
		if a.AccountID < b.AccountID {
			return -1
		}
		if a.AccountID > b.AccountID {
			return 1
		}
		return 0
	})
	seenAcct, seenPos, seenExecution, seenFunding := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	eligible := make([]RecoveryCandidate, 0, len(cs))
	if p.ResidualQuantity > 0 {
		for _, c := range cs {
			if !eligibleRecoveryCandidate(r, c) {
				continue
			}
			x := c.Execution
			if seenAcct[c.AccountID] || seenPos[c.PositionID] || seenExecution[x.ProofID] || seenFills[x.ProofID] {
				return RecoveryPlan{}, errors.New("duplicate close evidence")
			}
			seenAcct[c.AccountID], seenPos[c.PositionID], seenExecution[x.ProofID] = true, true, true
			if profit := x.Profit; r.ProfitCap.Enabled && fundedRecoveryProfit(profit) {
				if seenFunding[profit.FundingProofID] {
					return RecoveryPlan{}, errors.New("duplicate profit funding evidence")
				}
				seenFunding[profit.FundingProofID] = true
			}
			eligible = append(eligible, c)
		}
	}
	for _, c := range eligible {
		if p.ResidualQuantity == 0 {
			break
		}
		x := c.Execution
		qty := min(p.ResidualQuantity, x.Quantity, c.OpenQuantity)
		close := RecoveryClose{AccountID: c.AccountID, PositionID: c.PositionID, ExpectedPositionVersion: c.PositionVersion,
			ExecutionProofID: x.ProofID, Quantity: qty, Price: x.Price}
		profit := x.Profit
		if r.ProfitCap.Enabled && p.UnfundedCash > 0 && fundedRecoveryProfit(profit) &&
			(qty == x.Quantity || profit.Proratable) {
			// A close may use less than the executable quantity. Floor both
			// proration and cap, so neither a rounding increment nor other
			// principal ever becomes a recovery source.
			net := recoveryFloorProduct(profit.FundedNetAmount, qty, x.Quantity)
			recovered := min(p.UnfundedCash, recoveryFloorProduct(net, r.ProfitCap.ProfitCapAtoms, RecoveryCapScale))
			if recovered > 0 {
				close.ProfitRecovery, close.FundingProofID = recovered, profit.FundingProofID
				p.RecoveredProfit += recovered
				p.UnfundedCash -= recovered
			}
		}
		p.Closes = append(p.Closes, close)
		p.ResidualQuantity -= qty
		p.ADLFilledQuantity += qty
	}

	// Genuine independent closes can remain pending credit after ordinary
	// execution has covered all exposure. They supply cash, not quantity.
	if r.ProfitCap.Enabled {
		independent := slices.Clone(r.IndependentFundedCloses)
		slices.SortFunc(independent, func(a, b IndependentFundedClose) int {
			if n := cmp.Compare(a.Rank, b.Rank); n != 0 {
				return n
			}
			return cmp.Compare(a.CloseID, b.CloseID)
		})
		seenCloseIDs := map[string]bool{}
		for _, c := range independent {
			if !eligibleIndependentClose(r, c) {
				continue
			}
			if seenFills[c.CloseID] || seenExecution[c.CloseID] || seenCloseIDs[c.CloseID] ||
				seenFunding[c.Profit.FundingProofID] {
				return RecoveryPlan{}, errors.New("duplicate independent close or funding evidence")
			}
			seenCloseIDs[c.CloseID], seenFunding[c.Profit.FundingProofID] = true, true
			recovered := min(p.UnfundedCash, recoveryFloorProduct(c.Profit.FundedNetAmount, r.ProfitCap.ProfitCapAtoms, RecoveryCapScale))
			if recovered > 0 {
				p.IndependentRecoveries = append(p.IndependentRecoveries, IndependentRecovery{
					CloseID: c.CloseID, AccountID: c.AccountID, FundingProofID: c.Profit.FundingProofID, ProfitRecovery: recovered,
				})
				p.RecoveredProfit += recovered
				p.UnfundedCash -= recovered
			}
		}
	}

	t := r.Treasury
	if p.UnfundedCash > 0 && t.ConfirmedFunded && t.ReservationID != "" && t.FreeAllocated > 0 &&
		t.IncidentID == r.IncidentID && t.Contract == r.Contract {
		if seenFunding[t.ReservationID] {
			return RecoveryPlan{}, errors.New("treasury and profit funding evidence overlap")
		}
		p.TreasuryRecovery = min(p.UnfundedCash, t.FreeAllocated)
		p.TreasuryReservationID = t.ReservationID
		p.UnfundedCash -= p.TreasuryRecovery
	}
	p.ReadyToFinalize = p.ResidualQuantity == 0 && p.UnfundedCash == 0
	return p, nil
}

func eligibleIndependentClose(r RecoveryRequest, c IndependentFundedClose) bool {
	return c.CloseID != "" && c.AccountID != "" && c.AccountID != r.DebtorAccountID &&
		c.IncidentID == r.IncidentID && c.Contract == r.Contract && c.Rank >= 0 &&
		c.Committed && c.IndependentlyChosen && c.PendingCredit && fundedRecoveryProfit(c.Profit) &&
		!c.ExecutedAt.IsZero() && !c.ExecutedAt.After(r.Now) && c.ExpiresAt.After(r.Now) &&
		r.Now.Sub(c.ExecutedAt) <= r.MaxExecutionAge
}

func fundedRecoveryProfit(p RecoveryProfit) bool {
	return p.ConfirmedFunded && !p.AlreadyCredited && p.FreshCloseOnly &&
		p.FundedNetAmount > 0 && p.FundingProofID != ""
}

func eligibleRecoveryCandidate(r RecoveryRequest, c RecoveryCandidate) bool {
	x := c.Execution
	if c.Contract != r.Contract || c.AccountID == "" || c.AccountID == r.DebtorAccountID ||
		c.PositionID == "" || c.PositionVersion == "" || c.OpenQuantity <= 0 || c.Rank < 0 ||
		x.ProofID == "" || x.IncidentID != r.IncidentID || x.Contract != r.Contract ||
		x.PositionID != c.PositionID || x.PositionVersion != c.PositionVersion ||
		x.Quantity <= 0 || x.Price <= 0 || x.ObservedAt.IsZero() || x.ObservedAt.After(r.Now) ||
		!x.ExpiresAt.After(r.Now) || r.Now.Sub(x.ObservedAt) > r.MaxExecutionAge {
		return false
	}
	return (r.DebtorSide == RecoveryLong && c.Side == RecoveryShort) ||
		(r.DebtorSide == RecoveryShort && c.Side == RecoveryLong)
}

// Constraints a>=0 and 0<=b<=d keep the mathematical result in int64.
// Full-width integer arithmetic avoids overflow in the intermediate product.
func recoveryFloorProduct(a, b, d int64) int64 {
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	q, _ := bits.Div64(hi, lo, uint64(d))
	return int64(q)
}
