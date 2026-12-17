package recovery

import (
	"fmt"
	"sort"

	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
)

// Effect is one settlement journal row that covers trades the state store does
// not reflect.
type Effect struct {
	ID      string
	State   string
	Payload string
}

// Repair is the result of bringing a stale state store forward with the
// journaled effects it missed.
type Repair struct {
	// Snapshot is the repaired copy; the input is not modified.
	Snapshot statestore.Snapshot
	// TradeIDs are the trades the repaired snapshot now reflects.
	TradeIDs []string
	// Orders are the order changes to persist (Order nil means removed).
	Orders []orderbook.OrderState
	// Positions are the position changes to persist.
	Positions []settlement.PositionSnapshot
	// Issues are reasons the store cannot be repaired; each holds all trading.
	Issues []string
}

// RepairFromJournal applies, in journal order, the post-effect state of every
// applied effect that covers a missing trade.
//
// The store is always a consistent point-in-time snapshot: a flush writes the
// current state and the trades it reflects in one transaction, and a later
// flush carries everything an earlier one left dirty. So the trades it lacks
// are exactly those settled after that point, and applying their effects in
// order yields the true state. An effect that is not proven applied, or one
// recorded without post state, cannot be applied and is reported as an issue.
func RepairFromJournal(snap statestore.Snapshot, missing []string, effects []Effect) Repair {
	out := Repair{Snapshot: statestore.Snapshot{Reservations: snap.Reservations}}
	orders := map[string]*models.Order{}
	var order []string
	for _, o := range snap.Orders {
		cp := o.Copy()
		orders[cp.ID] = cp
		order = append(order, cp.ID)
	}
	positions := map[string]settlement.PositionSnapshot{}
	for _, p := range snap.Positions {
		positions[p.Key] = p
	}

	need := map[string]bool{}
	for _, id := range missing {
		need[id] = true
	}
	changedOrders := map[string]bool{}
	changedPositions := map[string]bool{}
	covered := map[string]bool{}

	for _, e := range effects {
		ids, post, err := settlement.DecodeIntent(e.Payload)
		if err != nil {
			out.Issues = append(out.Issues, fmt.Sprintf("effect %s: %v", e.ID, err))
			continue
		}
		if e.State != "applied" {
			out.Issues = append(out.Issues, fmt.Sprintf(
				"effect %s is %s, so whether the backend applied it is unproven; resolve it with /admin/settlement/replay and restart", e.ID, e.State))
			continue
		}
		if post == nil {
			out.Issues = append(out.Issues, fmt.Sprintf("effect %s was journaled without post-fill state and cannot be replayed into the store", e.ID))
			continue
		}
		for _, po := range post.Orders {
			o, ok := orders[po.ID]
			if !ok {
				continue // a taker that never rested, or an order already gone
			}
			o.Filled, o.Status = po.Filled, po.Status
			if po.Type != "" {
				o.Type = po.Type
			}
			if po.Quantity != nil {
				o.Quantity = *po.Quantity
			}
			if po.SpotHoldRemaining != nil {
				if o.SpotHold == nil {
					out.Issues = append(out.Issues, fmt.Sprintf("effect %s: order %s has no saved Spot hold", e.ID, o.ID))
					continue
				}
				o.SpotHold.Remaining = *po.SpotHoldRemaining
			}
			if po.FuturesHoldRemaining != nil {
				if o.FuturesHold == nil {
					out.Issues = append(out.Issues, fmt.Sprintf("effect %s: order %s has no saved Futures hold", e.ID, o.ID))
					continue
				}
				o.FuturesHold.Remaining = *po.FuturesHoldRemaining
			}
			changedOrders[po.ID] = true
		}
		for _, pp := range post.Positions {
			if pp.Position == nil {
				delete(positions, pp.Key)
				positions[pp.Key] = settlement.PositionSnapshot{Key: pp.Key, Closed: true}
			} else {
				positions[pp.Key] = settlement.PositionSnapshot{Key: pp.Key, Position: *pp.Position}
			}
			changedPositions[pp.Key] = true
		}
		for _, id := range ids {
			covered[id] = true
		}
	}
	for id := range need {
		if !covered[id] {
			out.Issues = append(out.Issues, fmt.Sprintf("trade %s is not covered by any applied journal effect", id))
		}
	}

	for _, id := range order {
		o := orders[id]
		if o.IsTerminal() || o.RemainingQty().Sign() <= 0 {
			if changedOrders[id] {
				out.Orders = append(out.Orders, orderbook.OrderState{ID: id})
			}
			continue
		}
		out.Snapshot.Orders = append(out.Snapshot.Orders, o)
		if changedOrders[id] {
			out.Orders = append(out.Orders, orderbook.OrderState{ID: id, Order: o.Copy()})
		}
	}
	keys := make([]string, 0, len(positions))
	for k := range positions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := positions[k]
		if !p.Closed {
			out.Snapshot.Positions = append(out.Snapshot.Positions, p)
		}
		if changedPositions[k] {
			out.Positions = append(out.Positions, p)
		}
	}
	for id := range covered {
		out.TradeIDs = append(out.TradeIDs, id)
	}
	sort.Strings(out.TradeIDs)
	return out
}
