package orderbook

import (
	"errors"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

var ErrSpotBudgetNoFill = errors.New("No executable Spot liquidity within your budget and exchange minimum.")

// SpotBudgetPreview is informational. At execution the same planner runs
// against live asks; neither the quote's price nor its size becomes an order limit.
type SpotBudgetPreview struct {
	BestAsk, Qty, Notional, Fee fixedpoint.Fixed
}

type spotBudgetStep struct {
	maker *models.Order
	qty   fixedpoint.Fixed
	cost  fixedpoint.Fixed
}

func (b *Book) planSpotBudgetBuy(o *models.Order) ([]spotBudgetStep, SpotBudgetPreview, error) {
	var steps []spotBudgetStep
	var p SpotBudgetPreview
	remaining := o.Budget
	for _, level := range b.oppositeLevels(o) {
		for _, maker := range level.Orders() {
			if maker.AccountID == o.AccountID {
				// Budget buys must not self-match or alter the user's other orders.
				continue
			}
			maxQty := fixedpoint.Min(maker.RemainingQty(), o.SpotBudgetMaxQty-p.Qty)
			if maxQty < o.BudgetLotSize {
				continue // a dust ask need not block the next tradable maker
			}
			lo, hi := fixedpoint.Fixed(0), maxQty/o.BudgetLotSize
			for lo < hi {
				mid := lo + (hi-lo)/2 + 1
				n, f, ok := risk.SpotBudgetFillCost(maker.Price, mid*o.BudgetLotSize, o.BudgetFeeRate)
				if ok && n+f <= remaining {
					lo = mid
				} else {
					hi = mid - 1
				}
			}
			if lo == 0 {
				// Even one lot at this price is unaffordable. Later asks are
				// no cheaper. Avoid touching orders after this point.
				goto done
			}
			qty := lo * o.BudgetLotSize
			n, f, ok := risk.SpotBudgetFillCost(maker.Price, qty, o.BudgetFeeRate)
			if !ok || n <= 0 {
				continue // no representable positive quote debit from this maker
			}
			if len(steps) == 0 {
				p.BestAsk = maker.Price
			}
			steps = append(steps, spotBudgetStep{maker, qty, n + f})
			p.Qty += qty
			p.Notional += n
			p.Fee += f
			remaining -= n + f
			if remaining <= 0 || o.SpotBudgetMaxQty-p.Qty < o.BudgetLotSize {
				goto done
			}
		}
	}
done:
	if p.Qty == 0 || p.Notional < o.SpotBudgetMinNotional {
		return nil, SpotBudgetPreview{}, ErrSpotBudgetNoFill
	}
	return steps, p, nil
}

func (b *Book) PreviewSpotBudgetBuy(o *models.Order) (SpotBudgetPreview, error) {
	if err := validateOrder(o); err != nil {
		return SpotBudgetPreview{}, err
	}
	_, p, err := b.planSpotBudgetBuy(o)
	return p, err
}

func (b *Book) processSpotBudgetBuy(o *models.Order) ([]*models.Trade, []*models.Order, error) {
	steps, p, err := b.planSpotBudgetBuy(o)
	if err != nil {
		o.Status, o.RejectReason = models.StatusRejected, err.Error()
		return nil, nil, err
	}
	// Quantity represents actual execution, not the customer's requested
	// budget. Set it before journal capture so recovery agrees with the book.
	o.Quantity = p.Qty
	trades := make([]*models.Trade, 0, len(steps))
	for _, step := range steps {
		trades = append(trades, b.buildTrade(o, step.maker, step.qty, step.maker.Price))
	}
	if b.batchGate == nil {
		o.Quantity = 0
		err = errors.New("Atomic Spot budget settlement is unavailable.")
		o.Status, o.RejectReason = models.StatusRejected, err.Error()
		return nil, nil, err
	}
	if idx, err := b.batchGate(trades); err != nil {
		o.Quantity = 0
		if _, reason, known := recoverableOrderRefusal(err); known {
			o.Status, o.RejectReason = models.StatusRejected, reason
			return nil, nil, errors.New(reason)
		}
		if idx < 0 || idx >= len(trades) {
			idx = 0
		}
		b.failAggressor(o, err)
		b.fillErr = &SettlementFailedError{Trade: trades[idx], Err: err}
		return nil, nil, b.fillErr
	}
	var cancelled []*models.Order
	for i, step := range steps {
		cancelled = append(cancelled, b.applyFill(o, step.maker, trades[i], step.qty, step.cost)...)
	}
	o.Status = models.StatusFilled
	return trades, cancelled, nil
}
