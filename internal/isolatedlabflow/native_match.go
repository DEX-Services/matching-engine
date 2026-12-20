package isolatedlabflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	lab "github.com/dex/matching-engine/internal/isolatedlab"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
	"github.com/dex/matching-engine/internal/models"
)

type NativeOpeningReceipt struct {
	FilledQty int64
	Trades    int64
}

type settledOpening struct {
	Trade                                        string
	Contract                                     string
	BuyOrder, BuyAccount, SellOrder, SellAccount string
	Qty, Price                                   int64
	MakerBuy                                     bool
	ReduceBuy, ReduceSell                        bool
	BuyGeneration, SellGeneration                string
}

func NativeLot(order string, sequence int64) string { return fmt.Sprintf("%s-f%d", order, sequence) }

// SettleNativeOpening is a LAB matching.Engine settlement callback. One
// successful trade commits both opener lots, fees and remaining collateral in
// the same disposable PostgreSQL transaction. There is no external endpoint
// that accepts this evidence: only the local matching book can invoke it.
func SettleNativeOpening(ctx context.Context, db *j.Store, stream string, t *models.Trade) (j.Result, error) {
	if t == nil || t.BuyOrder == nil || t.SellOrder == nil || t.Market != models.Futures ||
		!key.MatchString(t.ID) || !key.MatchString(t.Symbol) || !key.MatchString(t.BuyOrder.ID) || !key.MatchString(t.SellOrder.ID) ||
		t.BuyOrder.ID == t.SellOrder.ID || t.BuyOrder.AccountID == t.SellOrder.AccountID || t.Quantity <= 0 || t.Price <= 0 ||
		(t.MakerSide != models.Buy && t.MakerSide != models.Sell) ||
		(t.BuyOrder.ReduceOnly && t.SellOrder.ReduceOnly) {
		return j.Result{}, errors.New("invalid native matching evidence")
	}
	e := settledOpening{t.ID, t.Symbol, t.BuyOrder.ID, t.BuyOrder.AccountID, t.SellOrder.ID, t.SellOrder.AccountID, int64(t.Quantity), int64(t.Price), t.MakerSide == models.Buy, t.BuyOrder.ReduceOnly, t.SellOrder.ReduceOnly, t.BuyOrder.ReduceOnlyGeneration, t.SellOrder.ReduceOnlyGeneration}
	effect := "native-match-" + t.ID
	request := jsonObject(e)
	previous, result, err := db.ReadEffect(ctx, stream, effect)
	switch {
	case err == nil:
		var old settledOpening
		if json.Unmarshal(previous.Evidence, &old) != nil || !bytes.Equal(request, jsonObject(old)) {
			return j.Result{}, j.ErrConflict
		}
		return result, nil
	case !errors.Is(err, j.ErrNotFound):
		return j.Result{}, err
	}
	snap, err := db.Load(ctx, stream)
	if err != nil {
		return j.Result{}, err
	}
	var state Scenario
	if json.Unmarshal(snap.State, &state) != nil || state.Contract != t.Symbol {
		return j.Result{}, j.ErrInvalid
	}
	if state.NativeReceipts == nil {
		state.NativeReceipts = make(map[string]NativeOpeningReceipt)
	}
	tx := []j.Transfer{}
	move := func(from, to string, n int64) {
		if n > 0 {
			tx = append(tx, j.Transfer{From: from, To: to, Atoms: n})
		}
	}
	for _, side := range []struct {
		id, account, generation string
		direction               lab.Side
		maker, reduce           bool
	}{
		{e.BuyOrder, e.BuyAccount, e.BuyGeneration, lab.Long, e.MakerBuy, e.ReduceBuy}, {e.SellOrder, e.SellAccount, e.SellGeneration, lab.Short, !e.MakerBuy, e.ReduceSell},
	} {
		if side.reduce {
			reduction, ok := state.NativeReductions[side.id]
			lot, exists := state.Lots[reduction.Lot]
			pending := state.NativeReceipts[side.id]
			if !ok || !exists || reduction.Account != side.account || lot.Account != side.account || reduction.Done ||
				reduction.Side != side.direction || side.generation != reduction.Lot || lot.Side == side.direction || pending.FilledQty > reduction.Qty || e.Qty > reduction.Qty-pending.FilledQty ||
				e.Qty > lot.Open.Qty || (side.direction == lab.Long && e.Price > reduction.Limit) || (side.direction == lab.Short && e.Price < reduction.Limit) {
				return j.Result{}, errors.New("native reduce-only capacity changed")
			}
			fill, err := lab.PlanClose(lot.Open, lot.Schedule, lot.Side, lab.Ordinary, e.Qty, e.Price, side.maker)
			if err != nil || fill.TradingDeficit > 0 {
				return j.Result{}, errors.New("unfunded native voluntary close")
			}
			risk, reserve, w := Risk(reduction.Lot), Reserve(reduction.Lot), Wallet(side.account)
			if snap.Balances[risk] != lot.Open.RiskMargin || snap.Balances[reserve] != lot.Open.ForcedReserve {
				return j.Result{}, errors.New("native close custody diverged")
			}
			margin := fill.Closed.RiskMargin
			if fill.PnL < 0 {
				move(risk, clearing, -fill.PnL)
				margin += fill.PnL
			}
			gain := max(0, fill.PnL)
			fromMargin := min(fill.OrdinaryFee, margin)
			fromGain := min(fill.OrdinaryFee-fromMargin, gain)
			freeFee := fill.OrdinaryFee - fromMargin - fromGain
			if freeFee != fill.OrdinaryFeeFromFree {
				return j.Result{}, errors.New("native fee segregation mismatch")
			}
			move(risk, feeTreasury, fromMargin)
			move(clearing, feeTreasury, fromGain)
			move(w, feeTreasury, freeFee)
			move(risk, w, margin-fromMargin)
			move(clearing, w, gain-fromGain)
			move(reserve, w, fill.ReserveReleased)
			if fill.Remaining.Qty == 0 {
				delete(state.Lots, reduction.Lot)
			} else {
				if lot.Version == math.MaxUint64 {
					return j.Result{}, errors.New("lot version overflow")
				}
				lot.Version++
				lot.Open = fill.Remaining
				state.Lots[reduction.Lot] = lot
			}
		} else {
			h, ok := state.Orders[side.id]
			if !ok || h.Account != side.account || h.Hold.Ticket.Side != side.direction || h.Hold.Canceled {
				return j.Result{}, errors.New("both native orders need matching durable funded holds")
			}
			if open, err := h.Hold.Remaining.Total(); err != nil || snap.Balances[Lock(side.id)] != open {
				return j.Result{}, errors.New("order balance and held wallet disagree")
			}
			seq := h.Hold.NextSequence
			lot := NativeLot(side.id, seq)
			if _, exists := state.Lots[lot]; exists {
				return j.Result{}, j.ErrConflict
			}
			f, err := lab.Fill(h.Hold, seq, e.Qty, e.Price, side.maker)
			if err != nil {
				return j.Result{}, err
			}
			if _, ok := snap.Balances[Risk(lot)]; !ok {
				return j.Result{}, errors.New("lot risk bucket not provisioned")
			}
			if _, ok := snap.Balances[Reserve(lot)]; !ok {
				return j.Result{}, errors.New("lot fee bucket not provisioned")
			}
			move(Lock(side.id), Risk(lot), f.Lot.RiskMargin)
			move(Lock(side.id), Reserve(lot), f.Lot.ForcedReserve)
			move(Lock(side.id), feeTreasury, f.OpeningFee)
			move(Lock(side.id), Wallet(side.account), f.Released)
			state.Orders[side.id] = Held{side.account, f.Hold}
			state.Lots[lot] = Lot{Account: side.account, Side: side.direction, Schedule: h.Hold.Schedule, Open: f.Lot, Version: 1}
		}
		old := state.NativeReceipts[side.id]
		if old.FilledQty > math.MaxInt64-e.Qty || old.Trades >= math.MaxInt64 {
			return j.Result{}, errors.New("receipt overflow")
		}
		state.NativeReceipts[side.id] = NativeOpeningReceipt{FilledQty: old.FilledQty + e.Qty, Trades: old.Trades + 1}
	}
	return db.Apply(ctx, j.Request{Stream: stream, EffectID: effect, IncidentID: effect, Evidence: request, ExpectedVersion: snap.Version, NextState: jsonObject(state), Transfers: tx, ConsumeProofIDs: []string{"execution:" + t.ID}})
}

func GetNativeOrder(ctx context.Context, db *j.Store, stream, account, id string) (Held, NativeOpeningReceipt, error) {
	snap, e := db.Load(ctx, stream)
	if e != nil {
		return Held{}, NativeOpeningReceipt{}, e
	}
	var state Scenario
	if e = json.Unmarshal(snap.State, &state); e != nil {
		return Held{}, NativeOpeningReceipt{}, e
	}
	h, ok := state.Orders[id]
	if !ok || h.Account != account {
		return Held{}, NativeOpeningReceipt{}, j.ErrNotFound
	}
	return h, state.NativeReceipts[id], nil
}

type NativeReduction struct {
	Account, OrderID, Lot string
	Side                  lab.Side
	Qty, Limit            int64
	Done                  bool
}

func SetNativeReduction(ctx context.Context, db *j.Store, stream string, x NativeReduction, finish bool) (j.Result, error) {
	if !key.MatchString(x.Account) || !key.MatchString(x.OrderID) || !key.MatchString(x.Lot) || x.Qty <= 0 || x.Limit <= 0 {
		return j.Result{}, j.ErrInvalid
	}
	x.Done = false
	req := jsonObject(x)
	effect := "reduce-" + x.OrderID
	if finish {
		effect = "expire-" + x.OrderID
	}
	old, out, e := db.ReadEffect(ctx, stream, effect)
	if e == nil {
		var before NativeReduction
		if json.Unmarshal(old.Evidence, &before) != nil || !bytes.Equal(jsonObject(before), req) {
			return j.Result{}, j.ErrConflict
		}
		return out, nil
	}
	if !errors.Is(e, j.ErrNotFound) {
		return j.Result{}, e
	}
	snap, e := db.Load(ctx, stream)
	if e != nil {
		return j.Result{}, e
	}
	var state Scenario
	if e = json.Unmarshal(snap.State, &state); e != nil {
		return j.Result{}, e
	}
	if state.NativeReductions == nil {
		state.NativeReductions = make(map[string]NativeReduction)
	}
	oldRed, ok := state.NativeReductions[x.OrderID]
	if finish {
		if !ok || oldRed != x {
			return j.Result{}, j.ErrConflict
		}
		oldRed.Done = true
		state.NativeReductions[x.OrderID] = oldRed
	} else {
		lot, exists := state.Lots[x.Lot]
		if ok || !exists || lot.Account != x.Account || x.Side == lot.Side || x.Qty > lot.Open.Qty {
			return j.Result{}, errors.New("no sufficient owner-isolated position to reduce")
		}
		state.NativeReductions[x.OrderID] = x
	}
	return db.Apply(ctx, j.Request{Stream: stream, EffectID: effect, IncidentID: "reduce-" + x.OrderID, Evidence: req, ExpectedVersion: snap.Version, NextState: jsonObject(state)})
}

func GetNativeReduction(ctx context.Context, db *j.Store, stream, account, id string) (NativeReduction, NativeOpeningReceipt, int64, error) {
	snap, e := db.Load(ctx, stream)
	if e != nil {
		return NativeReduction{}, NativeOpeningReceipt{}, 0, e
	}
	var state Scenario
	if e = json.Unmarshal(snap.State, &state); e != nil {
		return NativeReduction{}, NativeOpeningReceipt{}, 0, e
	}
	r, ok := state.NativeReductions[id]
	if !ok || r.Account != account {
		return NativeReduction{}, NativeOpeningReceipt{}, 0, j.ErrNotFound
	}
	found := state.Lots[r.Lot]
	receipt := state.NativeReceipts[id]
	capacity := int64(0)
	if !r.Done && found.Account == r.Account && found.Side != r.Side && receipt.FilledQty <= r.Qty {
		capacity = min(found.Open.Qty, r.Qty-receipt.FilledQty)
	}
	return r, receipt, capacity, nil
}
