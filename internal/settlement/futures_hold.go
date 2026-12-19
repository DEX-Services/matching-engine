package settlement

import (
	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

type fillHoldProgress struct {
	hold, qty fixedpoint.Fixed
}

// applyFuturesHold slices the exact hold for this fill. A maker keeps
// collateral for its untouched remainder, and price improvement or a
// closing trade releases unused collateral in the same settlement effect.
func (t *settleTx) applyFuturesHold(o *models.Order, asset string, qty, margin, fee fixedpoint.Fixed) error {
	saved, ok := t.orderHolds[o]
	if !ok {
		saved.hold = o.FuturesHold.Remaining
	}
	after := saved.qty.Add(qty)
	var slice fixedpoint.Fixed
	if o.Budget.IsPositive() {
		slice = margin.Add(fee)
	} else {
		unfilled := fixedpoint.Max(0, o.RemainingQty().Sub(after))
		slice = fixedpoint.Max(0, saved.hold.Sub(risk.FuturesHoldForRemaining(o, unfilled)))
		if o.Type == models.Market || o.Type == models.IOC || o.Type == models.FOK {
			// Non-resting orders can spend more of their own hold on a
			// worse level, but never draw from another order's lock.
			slice = fixedpoint.Max(slice, fixedpoint.Min(saved.hold, margin.Add(fee)))
		}
	}
	if slice.GreaterThan(saved.hold) || margin.GreaterThan(slice) {
		return &models.FuturesCapacityUnavailable{OrderID: o.ID, Reason: "the futures order’s own hold no longer covers this fill"}
	}
	if err := t.txn.ConsumeOrderHold(o.AccountID, models.Futures, asset, slice, margin); err != nil {
		return err
	}
	if t.orderHolds == nil {
		t.orderHolds = make(map[*models.Order]fillHoldProgress)
	}
	t.orderHolds[o] = fillHoldProgress{hold: saved.hold.Sub(slice), qty: after}
	if t.isJournaled() {
		for _, leg := range []struct {
			op     string
			amount fixedpoint.Fixed
		}{{"settle_locked", margin}, {"unlock", slice.Sub(margin)}} {
			if leg.amount.IsPositive() {
				t.legs = append(t.legs, backendclient.FillLeg{UserID: o.AccountID, Market: string(models.Futures),
					Asset: asset, Op: leg.op, Amount: backendclient.ToRawUnits(leg.amount)})
			}
		}
	}
	return nil
}

// MaxOrderFeeRate reserves the ordinary worst-case fee only for a paying
// order. The official desk still has to reserve the full initial margin.
func (f *FuturesSettlement) MaxOrderFeeRate(o *models.Order) fixedpoint.Fixed {
	if o.TradingFeeExemptMarketMaker() {
		return 0
	}
	return f.MaxFeeRate(o.Symbol, o.AccountID)
}

// MaxFeeRate conservatively reserves either maker or taker fees. The exact
// fill still uses the account's tier and role at settlement.
func (f *FuturesSettlement) MaxFeeRate(symbol, accountID string) fixedpoint.Fixed {
	if f.fees == nil {
		return 0
	}
	maker, taker := f.fees(symbol, models.Futures, accountID)
	return fixedpoint.Max(0, fixedpoint.Max(maker, taker))
}
