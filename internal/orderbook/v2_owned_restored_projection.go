package orderbook

import (
	"reflect"
	"sort"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// The current independently signed ordinary wallet recovery ABI limits its
// resting-order roster to 512. A restored mirror must not accept a larger
// roster under the same recovery contract.
const V2OwnedRestoredOrderCapacity = 512

// VerifyV2OwnedRestoredProjection compares the complete real price/FIFO
// structure and both indexes against a canonical ordinary owned projection.
// It only checks an already restored private Book, never matches, publishes,
// releases, changes orders, or supplies wallet custody/version authority.
func (b *Book) VerifyV2OwnedRestoredProjection(expected []*models.Order) error {
	if b == nil || b.market != models.Futures ||
		len(expected) > V2OwnedRestoredOrderCapacity || len(expected) != len(b.orderIndex) ||
		len(b.stopOrders) != 0 || len(b.buyStopLevels) != 0 || len(b.sellStopLevels) != 0 ||
		len(b.buyStopPrices) != 0 || len(b.sellStopPrices) != 0 || len(b.protectiveLegs) != 0 ||
		len(b.bidPrices) != len(b.bids) || len(b.askPrices) != len(b.asks) {
		return ErrV2OwnedMirrorScope
	}
	if len(b.bidPrices) > 0 && len(b.askPrices) > 0 && b.bidPrices[0] >= b.askPrices[0] {
		return ErrV2OwnedMirrorScope
	}
	ordered := append([]*models.Order(nil), expected...)
	seen := make(map[string]bool, len(ordered))
	for _, o := range ordered {
		if !ordinaryV2LimitMirrorOrder(o) || o.Symbol != b.symbol || seen[o.ID] ||
			o.CreatedAt.IsZero() || o.CreatedAt.UnixNano() <= 0 ||
			!((o.Status == models.StatusOpen && o.Filled == 0) ||
				(o.Status == models.StatusPartiallyFilled && o.Filled > 0)) {
			return ErrV2OwnedMirrorScope
		}
		// The native mirror projection deliberately carries only these
		// order terms, not a second hold, position, stop, dynamic priority,
		// internal liquidation or any legacy/risk-owned field.
		plain := &models.Order{ID: o.ID, ClientOrderID: o.ClientOrderID, AccountID: o.AccountID,
			Symbol: o.Symbol, Market: models.Futures, Type: models.Limit, Side: o.Side, TimeInForce: models.GTC,
			Price: o.Price, Quantity: o.Quantity, Filled: o.Filled, Leverage: o.Leverage,
			MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", Status: o.Status, CreatedAt: o.CreatedAt}
		if !reflect.DeepEqual(o, plain) {
			return ErrV2OwnedMirrorScope
		}
		seen[o.ID] = true
	}
	// Independent expected price rank and FIFO order. CreatedAt+ID is the
	// canonical recovery order (ordinary restored rows have no amendments).
	sort.Slice(ordered, func(i, j int) bool {
		a, z := ordered[i], ordered[j]
		if a.Side != z.Side {
			return a.Side == models.Buy
		}
		if a.Price != z.Price {
			if a.Side == models.Buy {
				return a.Price > z.Price
			}
			return a.Price < z.Price
		}
		if !a.CreatedAt.Equal(z.CreatedAt) {
			return a.CreatedAt.Before(z.CreatedAt)
		}
		return a.ID < z.ID
	})
	n := 0
	walk := func(side models.OrderSide, prices []fixedpoint.Fixed, levels map[fixedpoint.Fixed]*PriceLevel) bool {
		for i, price := range prices {
			if !price.IsPositive() || (i > 0 && ((side == models.Buy && prices[i-1] <= price) ||
				(side == models.Sell && prices[i-1] >= price))) {
				return false
			}
			level := levels[price]
			if level == nil || level.Price != price || level.orders == nil || level.orders.Len() == 0 ||
				len(level.index) != level.orders.Len() {
				return false
			}
			for elem := level.orders.Front(); elem != nil; elem = elem.Next() {
				actual, ok := elem.Value.(*models.Order)
				if !ok || actual == nil || n >= len(ordered) || actual.Side != side || actual.Price != price ||
					level.index[actual.ID] != elem || b.orderIndex[actual.ID] != actual ||
					!reflect.DeepEqual(actual, ordered[n]) {
					return false
				}
				n++
			}
		}
		return true
	}
	if !walk(models.Buy, b.bidPrices, b.bids) || !walk(models.Sell, b.askPrices, b.asks) || n != len(ordered) {
		return ErrV2OwnedMirrorScope
	}
	return nil
}
