package orderbook

import (
	"errors"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// The existing backend held-opening response accepts at most 64 trade IDs.
// This is a bound on the current canonical transport, not a new fee, risk,
// price, sizing or fill rule. Never create an outcome its gateway cannot read.
const V2OwnedLimitReceiptTradeCapacity = 64

var (
	ErrV2OwnedLimitReceiptCapacity = errors.New("owned V2 limit placement exceeds current receipt capacity")
	ErrV2OwnedMirrorScope          = errors.New("owned V2 limit mirror scope unavailable")
)

// V2OwnedLimitFill is a value-only observation of an ordinary maker. It does
// not establish the maker's canonical wallet version, funding or authority.
type V2OwnedLimitFill struct {
	MakerOrderID, MakerAccountID  string
	MakerSide                     models.OrderSide
	Price, Qty, MakerAvailableQty fixedpoint.Fixed
}

type V2OwnedLimitPreview struct {
	BestOpposingPrice fixedpoint.Fixed // zero only when the opposite side is empty
	Fills             []V2OwnedLimitFill
}

// V2OwnedLimitFillCount preserves the existing count-only entry point.
func (b *Book) V2OwnedLimitFillCount(o *models.Order) (int, error) {
	p, err := b.V2OwnedLimitPreview(o)
	return len(p.Fills), err
}

// V2OwnedLimitPreview runs only on the private serialized owned mirror for
// an ordinary, newly admitted isolated LIMIT GTC order. Walk the actual
// matching order of levels and FIFO makers using the same price criterion and
// min(remaining quantities) as normal matching. No trade ID, Book mutation,
// reservation, settlement, cancellation or fallback is performed here.
// The caller owns the only mirror mutation lane across preview and submit.
func (b *Book) V2OwnedLimitPreview(o *models.Order) (V2OwnedLimitPreview, error) {
	return b.v2OwnedLimitPreview(o, false)
}

// V2OwnedPostOnlyPreview observes the true best level without simulating
// any fill. A crossing post-only refusal is independent of receipt capacity.
func (b *Book) V2OwnedPostOnlyPreview(o *models.Order) (V2OwnedLimitPreview, error) {
	return b.v2OwnedLimitPreview(o, true)
}

func (b *Book) v2OwnedLimitPreview(o *models.Order, bestOnly bool) (V2OwnedLimitPreview, error) {
	var p V2OwnedLimitPreview
	if b == nil || o == nil || b.market != models.Futures || o.Symbol != b.symbol ||
		!ordinaryV2LimitMirrorOrder(o) || o.Filled != 0 || len(b.stopOrders) != 0 {
		return V2OwnedLimitPreview{}, ErrV2OwnedMirrorScope
	}
	remaining := o.Quantity
	for _, level := range b.oppositeLevels(o) {
		if level == nil || level.orders == nil || level.orders.Len() == 0 {
			return V2OwnedLimitPreview{}, ErrV2OwnedMirrorScope
		}
		if !level.Price.IsPositive() {
			return V2OwnedLimitPreview{}, ErrV2OwnedMirrorScope
		}
		if p.BestOpposingPrice == 0 {
			p.BestOpposingPrice = level.Price
			if bestOnly {
				return p, nil
			}
		}
		if !b.priceAcceptable(o, level.Price) {
			break
		}
		for entry := level.orders.Front(); entry != nil; entry = entry.Next() {
			maker, ok := entry.Value.(*models.Order)
			if !ok || maker == nil || !ordinaryV2LimitMirrorOrder(maker) ||
				maker.Symbol != o.Symbol || maker.Side == o.Side || maker.Price != level.Price ||
				maker.ID == o.ID || maker.AccountID == o.AccountID ||
				!((maker.Status == models.StatusOpen && maker.Filled == 0) || (maker.Status == models.StatusPartiallyFilled && maker.Filled > 0)) {
				return V2OwnedLimitPreview{}, ErrV2OwnedMirrorScope
			}
			fill := fixedpoint.Min(remaining, maker.RemainingQty())
			if !fill.IsPositive() {
				return V2OwnedLimitPreview{}, ErrV2OwnedMirrorScope
			}
			if len(p.Fills) == V2OwnedLimitReceiptTradeCapacity {
				return V2OwnedLimitPreview{}, ErrV2OwnedLimitReceiptCapacity
			}
			p.Fills = append(p.Fills, V2OwnedLimitFill{
				MakerOrderID: maker.ID, MakerAccountID: maker.AccountID, MakerSide: maker.Side,
				Price: maker.Price, Qty: fill, MakerAvailableQty: maker.RemainingQty(),
			})
			remaining -= fill
			if remaining == 0 {
				return p, nil
			}
		}
	}
	return p, nil
}

func ordinaryV2LimitMirrorOrder(o *models.Order) bool {
	return o != nil && o.ID != "" && o.AccountID != "" && o.ClientOrderID != "" && o.Market == models.Futures &&
		(o.Side == models.Buy || o.Side == models.Sell) && o.Type == models.Limit && o.TimeInForce == models.GTC &&
		o.MarginMode == models.MarginIsolated && o.QuoteCurrency == "BI2XUSD" && o.Leverage >= 1 && o.Leverage <= 100 &&
		!o.ReduceOnly && o.ReduceOnlyGeneration == "" && !o.SpotBudgetBuy && o.Budget == 0 &&
		o.StopPrice == 0 && o.ProtectionPlan == nil && o.Price.IsPositive() && o.Quantity.IsPositive() &&
		o.Filled >= 0 && o.Filled < o.Quantity
}
