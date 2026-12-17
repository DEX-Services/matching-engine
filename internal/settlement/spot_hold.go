package settlement

import (
	"fmt"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

// A FOK aggressor appears in several fills before its book counters change.
// Stage the spent quantity and the hold together; publish neither on failure.
type spotHoldProgress map[*models.Order]fillHoldProgress

func (holds spotHoldProgress) consume(txn *risk.Txn, o *models.Order, asset string, qty, spend fixedpoint.Fixed) (fixedpoint.Fixed, error) {
	unavailable := func() (fixedpoint.Fixed, error) {
		return 0, &models.SpotCapacityUnavailable{OrderID: o.ID, Reason: "this Spot order's own lock does not cover the fill"}
	}
	if o.SpotHold == nil {
		if o.ID == "" {
			// Unmanaged in-memory trades may use free funds, never pooled locks.
			return 0, txn.DebitAvailable(o.AccountID, models.Spot, asset, spend)
		}
		// Legacy resting orders held principal only. An OCO exit shares
		// one base hold with its sibling; matching shrinks both together.
		if o.IsBuy() && spend.GreaterThan(risk.SpotWalletAmount(o.Price.Mul(qty))) {
			return unavailable()
		}
		if !o.IsBuy() && o.AttachedParentID == "" && o.StopPrice.IsPositive() && !o.Price.IsPositive() {
			// A pre-upgrade standalone stop-market has no durable hold proof.
			return unavailable()
		}
		return 0, txn.ConsumeOrderHold(o.AccountID, models.Spot, asset, spend, spend)
	}
	prior, ok := holds[o]
	if !ok {
		prior.hold = o.SpotHold.Remaining
	}
	after := prior.qty.Add(qty)
	if after.GreaterThan(o.RemainingQty()) {
		return 0, fmt.Errorf("Spot fill exceeds remaining quantity for %s", o.ID)
	}
	unfilled := o.RemainingQty().Sub(after)
	keep := risk.SpotHoldForRemaining(o, unfilled)
	slice := prior.hold.Sub(keep)
	if o.Type == models.Market || o.Type == models.IOC || o.Type == models.FOK {
		// Non-resting orders can use more of their own hold at a worse
		// price. The last fill frees all unused collateral atomically.
		slice = fixedpoint.Max(slice, spend)
	}
	if slice.GreaterThan(prior.hold) || spend.GreaterThan(slice) {
		return unavailable()
	}
	if !o.IsBuy() && slice != spend {
		return 0, fmt.Errorf("Spot sell hold mismatch for %s", o.ID)
	}
	if err := txn.ConsumeOrderHold(o.AccountID, models.Spot, asset, slice, spend); err != nil {
		return 0, err
	}
	holds[o] = fillHoldProgress{hold: prior.hold.Sub(slice), qty: after}
	return slice.Sub(spend), nil
}
