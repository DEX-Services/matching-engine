// Package isolatedlabflow links the candidate collateral math to the fenced
// PostgreSQL lab only. These functions are not live matching, wallet, or HTTP routes.
package isolatedlabflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	lab "github.com/dex/matching-engine/internal/isolatedlab"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
)

const feeTreasury = "fee-treasury"
const clearing = "funded-clearing"

var key = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,60}$`)

type Held struct {
	Account string
	Hold    lab.OrderHold
}
type Lot struct {
	Account  string
	Side     lab.Side
	Schedule lab.Schedule
	Open     lab.OpenLot
	Version  uint64
}
type Scenario struct {
	Contract         string
	Orders           map[string]Held
	Lots             map[string]Lot
	Incidents        map[string]Incident
	Matches          map[string]MatchProof
	NativeReceipts   map[string]NativeOpeningReceipt
	NativeReductions map[string]NativeReduction
}

// MatchProof is immutable lab-owned execution evidence. It is not inferred
// from an order, a display price, or a requester-supplied risk mark.
type MatchProof struct {
	Kind, Account, Contract, OrderID, LotID, IncidentID string
	Quantity, Price, Sequence, Mark                     int64
	CloseKind                                           lab.CloseKind
	Maker, NormalExecutionExhausted                     bool
	ObservedAt, ExpiresAt                               time.Time
	ExpectedLotVersion                                  uint64
}
type LossSlice struct {
	FillID                  string
	Original                Lot
	Quantity, ExecutedPrice int64
}
type Incident struct {
	Candidate           lab.RecoveryRequest
	CompletedLossSlices []LossSlice
	DebtorLotID         string
	DebtorLotVersion    uint64
	DebtorMark          int64
	Completion          *lab.RecoveryPlan
}
type Command struct {
	Kind, ID, Account, OrderID, LotID, IncidentID, ProofID string
	Ticket                                                 *lab.Ticket
	Schedule                                               *lab.Schedule
}

func Wallet(a string) string         { return "w:" + a }
func Lock(o string) string           { return "h:" + o }
func Risk(l string) string           { return "r:" + l }
func Reserve(l string) string        { return "f:" + l }
func Funds(proof string) string      { return "p:" + proof }
func treasury(res string) string     { return "t:" + res }
func benefit(incident string) string { return "b:" + incident }

const Place = "place"
const Fill = "fill"
const Cancel = "cancel"
const Close = "close"
const Recover = "recover"

func jsonObject(v any) json.RawMessage {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

// Seed has no ability to fund a live account. The fenced store accepts exactly
// one genesis and refuses to top up existing accounts.
func Seed(ctx context.Context, store *j.Store, stream string, state Scenario, balances map[string]int64) error {
	if !key.MatchString(state.Contract) {
		return j.ErrInvalid
	}
	if state.Orders == nil {
		state.Orders = make(map[string]Held)
	}
	if state.Lots == nil {
		state.Lots = make(map[string]Lot)
	}
	if state.Incidents == nil {
		state.Incidents = make(map[string]Incident)
	}
	return store.Seed(ctx, stream, jsonObject(state), balances)
}

func Run(ctx context.Context, store *j.Store, stream string, c Command) (j.Result, error) {
	// Explicitly no user-accessible route, runtime activation, or acceptance of
	// externally supplied role/side. Caller is a synthetic engine fixture.
	if !key.MatchString(c.ID) || (c.Kind != Recover && !key.MatchString(c.Account)) {
		return j.Result{}, j.ErrInvalid
	}
	e := jsonObject(c)
	replay, result, err := store.ReadEffect(ctx, stream, c.ID)
	switch {
	case err == nil:
		var old Command
		if json.Unmarshal(replay.Evidence, &old) != nil || !bytes.Equal(e, jsonObject(old)) {
			return j.Result{}, j.ErrConflict
		}
		return result, nil
	case errors.Is(err, j.ErrNotFound): // no prior event
	default:
		return j.Result{}, err
	}
	snap, err := store.Load(ctx, stream)
	if err != nil {
		return j.Result{}, err
	}
	var state Scenario
	if err = json.Unmarshal(snap.State, &state); err != nil {
		return j.Result{}, err
	}
	transfers := []j.Transfer{}
	claims := []string{}
	match := MatchProof{}
	if c.Kind == Fill || c.Kind == Close {
		var exists bool
		match, exists = state.Matches[c.ProofID]
		now := time.Now()
		if !exists || !key.MatchString(c.ProofID) || match.Kind != c.Kind || match.Account != c.Account || match.OrderID != c.OrderID || match.LotID != c.LotID ||
			match.IncidentID != c.IncidentID || match.Contract != state.Contract || match.ObservedAt.IsZero() || match.ObservedAt.After(now) ||
			match.ExpiresAt.Before(now) || match.ExpiresAt.Sub(match.ObservedAt) > 2*time.Minute {
			return j.Result{}, errors.New("expired or mismatched lab execution evidence")
		}
		claims = append(claims, "execution:"+c.ProofID)
	} else if c.ProofID != "" {
		return j.Result{}, j.ErrInvalid
	}

	move := func(from, to string, n int64) {
		if n > 0 {
			transfers = append(transfers, j.Transfer{From: from, To: to, Atoms: n})
		}
	}
	incident := c.IncidentID
	switch c.Kind {
	case Place:
		if !key.MatchString(c.OrderID) || c.Ticket == nil || c.Schedule == nil || c.IncidentID != "" {
			return j.Result{}, j.ErrInvalid
		}
		if _, exists := state.Orders[c.OrderID]; exists {
			return j.Result{}, j.ErrConflict
		}
		h, err := lab.NewHold(c.OrderID, *c.Ticket, *c.Schedule, snap.Balances[Wallet(c.Account)])
		if err != nil {
			return j.Result{}, err
		}
		total, err := h.Remaining.Total()
		if err != nil {
			return j.Result{}, err
		}
		move(Wallet(c.Account), Lock(c.OrderID), total)
		state.Orders[c.OrderID] = Held{c.Account, h}
		incident = "order-" + c.OrderID
	case Fill:
		h, exists := state.Orders[c.OrderID]
		if !exists || h.Account != c.Account {
			return j.Result{}, j.ErrNotFound
		}
		if !key.MatchString(c.LotID) || c.IncidentID != "" {
			return j.Result{}, j.ErrInvalid
		}
		if _, exists := state.Lots[c.LotID]; exists {
			return j.Result{}, j.ErrConflict
		}
		v, err := lab.Fill(h.Hold, match.Sequence, match.Quantity, match.Price, match.Maker)
		if err != nil {
			return j.Result{}, err
		}
		order := Lock(c.OrderID)
		move(order, Risk(c.LotID), v.Lot.RiskMargin)
		move(order, Reserve(c.LotID), v.Lot.ForcedReserve)
		move(order, feeTreasury, v.OpeningFee)
		move(order, Wallet(c.Account), v.Released)
		state.Orders[c.OrderID] = Held{c.Account, v.Hold}
		state.Lots[c.LotID] = Lot{c.Account, h.Hold.Ticket.Side, h.Hold.Schedule, v.Lot, 1}
		incident = "order-" + c.OrderID
	case Cancel:
		h, exists := state.Orders[c.OrderID]
		if !exists || h.Account != c.Account {
			return j.Result{}, j.ErrNotFound
		}
		if c.IncidentID != "" {
			return j.Result{}, j.ErrInvalid
		}
		n, release, err := lab.Cancel(h.Hold)
		if err != nil {
			return j.Result{}, err
		}
		move(Lock(c.OrderID), Wallet(c.Account), release)
		state.Orders[c.OrderID] = Held{c.Account, n}
		incident = "order-" + c.OrderID
	case Close:
		lot, exists := state.Lots[c.LotID]
		if !exists || lot.Account != c.Account {
			return j.Result{}, j.ErrNotFound
		}
		if match.ExpectedLotVersion != lot.Version {
			return j.Result{}, j.ErrStale
		}
		if match.CloseKind == lab.BankruptcyADL {
			return j.Result{}, errors.New("bankruptcy closes require atomic paired recovery")
		}
		if match.CloseKind != lab.Ordinary {
			if !key.MatchString(c.IncidentID) {
				return j.Result{}, j.ErrInvalid
			}
			trigger, _, err := lab.RiskAt(lot.Open, lot.Schedule, lot.Side, match.Mark)
			if err != nil || !trigger || match.CloseKind != lab.Liquidation {
				return j.Result{}, errors.New("unsafe forced-close stage")
			}
		} else {
			if c.IncidentID != "" {
				return j.Result{}, j.ErrInvalid
			}
			incident = "normal-" + c.LotID
		}
		cp, err := lab.PlanClose(lot.Open, lot.Schedule, lot.Side, match.CloseKind, match.Quantity, match.Price, match.Maker)
		if err != nil {
			return j.Result{}, err
		}
		// A loss after a bad fill is not waived or posted without recovery.
		// This slice refuses new unproved/mismatched fills; previously committed
		// normal fills are captured separately as immutable recovery evidence.
		if cp.TradingDeficit != 0 {
			return j.Result{}, errors.New("unfunded trading deficit: no close credit finalized")
		}
		rk, res, w := Risk(c.LotID), Reserve(c.LotID), Wallet(c.Account)
		if snap.Balances[rk] != lot.Open.RiskMargin || snap.Balances[res] != lot.Open.ForcedReserve {
			return j.Result{}, errors.New("lot custody differs from durable ledger")
		}
		fromMargin := cp.Closed.RiskMargin
		if cp.PnL < 0 {
			move(rk, clearing, -cp.PnL)
			fromMargin += cp.PnL
		}
		fromClearing := max(0, cp.PnL)
		fee := cp.OrdinaryFee
		txMargin := min(fee, fromMargin)
		fee -= txMargin
		txProfit := min(fee, fromClearing)
		fee -= txProfit
		move(rk, feeTreasury, txMargin)
		move(clearing, feeTreasury, txProfit)
		move(rk, w, fromMargin-txMargin)
		move(clearing, w, fromClearing-txProfit)
		if fee != cp.OrdinaryFeeFromFree {
			return j.Result{}, errors.New("ordinary fee routing invariant")
		}
		move(w, feeTreasury, fee)
		move(res, feeTreasury, cp.ForcedFee)
		move(res, w, cp.ReserveReleased)
		if cp.Remaining.Qty == 0 {
			delete(state.Lots, c.LotID)
		} else {
			lot.Open = cp.Remaining
			if lot.Version == math.MaxUint64 {
				return j.Result{}, errors.New("lot version overflow")
			}
			lot.Version++
			state.Lots[c.LotID] = lot
		}
	case Recover:
		in, exists := state.Incidents[c.IncidentID]
		if !exists || in.Completion != nil || in.Candidate.IncidentID != c.IncidentID {
			return j.Result{}, j.ErrNotFound
		}
		if in.Candidate.Contract != state.Contract {
			return j.Result{}, j.ErrInvalid
		}
		// Only the immutable historical fill and original loss-bearing cash
		// can size the gap. The request's CashShortfall never authorizes cash.
		var gap int64
		historical := make(map[string]int64)
		for _, nf := range in.Candidate.NormalFills {
			historical[nf.FillID] = nf.Quantity
		}
		seen := make(map[string]bool)
		for _, old := range in.CompletedLossSlices {
			if !key.MatchString(old.FillID) || seen[old.FillID] || historical[old.FillID] != old.Quantity ||
				old.Original.Account != in.Candidate.DebtorAccountID || old.Original.Side != lab.Side(in.Candidate.DebtorSide) {
				return j.Result{}, errors.New("missing authenticated historical loss evidence")
			}
			seen[old.FillID] = true
			previous, err := lab.PlanClose(old.Original.Open, old.Original.Schedule, old.Original.Side, lab.Liquidation, old.Quantity, old.ExecutedPrice, false)
			if err != nil || previous.TradingDeficit > math.MaxInt64-gap {
				return j.Result{}, errors.New("unprovable historical loss")
			}
			gap += previous.TradingDeficit
			claims = append(claims, "covered-loss:"+old.FillID)
		}
		if in.Candidate.CashShortfall != 0 && gap != in.Candidate.CashShortfall {
			return j.Result{}, errors.New("historical loss does not match durable claim")
		}
		in.Candidate.Now = time.Now()
		in.Candidate.CashShortfall = gap
		plan, err := lab.PlanRecovery(in.Candidate)
		if err != nil {
			return j.Result{}, err
		}
		if !plan.ReadyToFinalize {
			return j.Result{}, fmt.Errorf("unfunded recovery or unresolved exposure: %d cash, %d quantity", plan.UnfundedCash, plan.ResidualQuantity)
		}
		if len(plan.Closes) > 0 {
			debt, exists := state.Lots[in.DebtorLotID]
			if !exists || debt.Account != in.Candidate.DebtorAccountID || debt.Version != in.DebtorLotVersion ||
				debt.Side != lab.Side(in.Candidate.DebtorSide) || debt.Open.Qty != plan.ADLFilledQuantity {
				return j.Result{}, errors.New("missing versioned residual exposure")
			}
			_, bankrupt, e := lab.RiskAt(debt.Open, debt.Schedule, debt.Side, in.DebtorMark)
			if e != nil || !bankrupt {
				return j.Result{}, errors.New("verified debtor mark does not support bankruptcy")
			}
			if snap.Balances[Risk(in.DebtorLotID)] != debt.Open.RiskMargin ||
				snap.Balances[Reserve(in.DebtorLotID)] != debt.Open.ForcedReserve {
				return j.Result{}, errors.New("debtor collateral and escrow disagree")
			}
			for _, a := range plan.Closes {
				position, ok := state.Lots[a.PositionID]
				if !ok || position.Account != a.AccountID || position.Side == debt.Side ||
					strconv.FormatUint(position.Version, 10) != a.ExpectedPositionVersion {
					return j.Result{}, errors.New("counterpart exposure changed")
				}
				var proof *lab.RecoveryExecution
				for i := range in.Candidate.Candidates {
					x := &in.Candidate.Candidates[i].Execution
					if x.ProofID == a.ExecutionProofID && x.PositionID == a.PositionID {
						proof = x
						break
					}
				}
				if proof == nil || !key.MatchString(proof.ProofID) || !key.MatchString(proof.Profit.FundingProofID) ||
					!proof.Profit.ConfirmedFunded || proof.Profit.AlreadyCredited || !proof.Profit.FreshCloseOnly {
					return j.Result{}, errors.New("counterpart profit is not independently funded")
				}
				price, err := lab.BankruptcyPrice(debt.Open, debt.Side)
				if err != nil || price != a.Price {
					return j.Result{}, errors.New("counterpart price is not the debtor's bankruptcy execution price")
				}
				owed, err := lab.PlanClose(debt.Open, debt.Schedule, debt.Side, lab.BankruptcyADL, a.Quantity, a.Price, false)
				if err != nil || owed.TradingDeficit != 0 || owed.RiskEquity < 0 || owed.PnL > 0 {
					return j.Result{}, errors.New("unfunded debtor execution")
				}
				// Selected counterparty is forced, but is not the bankrupt
				// party: no ordinary close fee or second bankruptcy fee.
				noForcedCounterFee := position.Schedule
				noForcedCounterFee.MakerRate = 0
				noForcedCounterFee.TakerRate = 0
				their, err := lab.PlanClose(position.Open, noForcedCounterFee, position.Side, lab.Ordinary, a.Quantity, a.Price, false)
				if err != nil || their.PnL <= 0 || their.PnL < a.ProfitRecovery {
					return j.Result{}, errors.New("no eligible counterparty gain")
				}
				p := Funds(proof.Profit.FundingProofID)
				if proof.Quantity != a.Quantity || proof.Profit.FundedNetAmount != their.PnL || snap.Balances[p] != their.PnL || snap.Balances[Risk(a.PositionID)] != position.Open.RiskMargin ||
					snap.Balances[Reserve(a.PositionID)] != position.Open.ForcedReserve {
					return j.Result{}, errors.New("counterparty funded escrow and position disagree")
				}
				claims = append(claims, "execution:"+proof.ProofID, "recovery-funding:"+proof.Profit.FundingProofID)
				move(Risk(in.DebtorLotID), clearing, -owed.PnL)
				move(Risk(in.DebtorLotID), Wallet(debt.Account), owed.RiskEquity)
				move(Reserve(in.DebtorLotID), feeTreasury, owed.ForcedFee)
				move(Reserve(in.DebtorLotID), Wallet(debt.Account), owed.ReserveReleased)
				move(Risk(a.PositionID), Wallet(a.AccountID), their.Closed.RiskMargin)
				move(Reserve(a.PositionID), Wallet(a.AccountID), their.ReserveReleased)
				move(p, benefit(c.IncidentID), a.ProfitRecovery)
				move(p, Wallet(a.AccountID), their.PnL-a.ProfitRecovery)
				if their.Remaining.Qty == 0 {
					delete(state.Lots, a.PositionID)
				} else {
					if position.Version == math.MaxUint64 {
						return j.Result{}, errors.New("position version overflow")
					}
					position.Version++
					position.Open = their.Remaining
					state.Lots[a.PositionID] = position
				}
				debt.Open = owed.Remaining
			}
			if debt.Open.Qty != 0 {
				return j.Result{}, errors.New("residual debtor exposure remains")
			}
			delete(state.Lots, in.DebtorLotID)
		}
		for _, a := range plan.IndependentRecoveries {
			var donor *lab.IndependentFundedClose
			for i := range in.Candidate.IndependentFundedCloses {
				ci := &in.Candidate.IndependentFundedCloses[i]
				if ci.CloseID == a.CloseID && ci.AccountID == a.AccountID && ci.Profit.FundingProofID == a.FundingProofID {
					donor = ci
					break
				}
			}
			if donor == nil || !key.MatchString(a.CloseID) || !key.MatchString(a.FundingProofID) || !key.MatchString(a.AccountID) {
				return j.Result{}, errors.New("missing funded independently closed profit")
			}
			p := Funds(a.FundingProofID)
			if snap.Balances[p] != donor.Profit.FundedNetAmount || a.ProfitRecovery <= 0 || a.ProfitRecovery > donor.Profit.FundedNetAmount {
				return j.Result{}, errors.New("pending profit escrow differs from durable credit")
			}
			claims = append(claims, "independent-close:"+a.CloseID, "recovery-funding:"+a.FundingProofID)
			move(p, benefit(c.IncidentID), a.ProfitRecovery)
			move(p, Wallet(a.AccountID), donor.Profit.FundedNetAmount-a.ProfitRecovery)
		}
		if plan.TreasuryRecovery > 0 {
			if !key.MatchString(plan.TreasuryReservationID) || snap.Balances[treasury(plan.TreasuryReservationID)] != in.Candidate.Treasury.FreeAllocated {
				return j.Result{}, errors.New("treasury allocation does not match funded ledger")
			}
			claims = append(claims, "recovery-funding:"+plan.TreasuryReservationID)
			move(treasury(plan.TreasuryReservationID), benefit(c.IncidentID), plan.TreasuryRecovery)
		}
		in.Completion = &plan
		state.Incidents[c.IncidentID] = in
	default:
		return j.Result{}, j.ErrInvalid
	}
	return store.Apply(ctx, j.Request{Stream: stream, EffectID: c.ID, IncidentID: incident, Evidence: e, ExpectedVersion: snap.Version, NextState: jsonObject(state), Transfers: transfers, ConsumeProofIDs: claims})
}
