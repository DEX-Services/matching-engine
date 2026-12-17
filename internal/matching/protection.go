package matching

import (
	"errors"
	"fmt"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

type ProtectionOutcome struct {
	Order *models.Order
	Err   error
}

// PlaceProtection submits prevalidated legs in one symbol-book turn. A
// sibling cannot slip in between the first leg's fills and confirmation
// of the remaining coverage. Input order specifies placement priority.
func (e *Engine) PlaceProtection(orders []*models.Order) []ProtectionOutcome {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqProtection, orders: orders, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.protection
}

func (e *Engine) placeProtection(orders []*models.Order) ([]ProtectionOutcome, []*models.Trade) {
	results := make([]ProtectionOutcome, len(orders))
	if len(orders) == 0 {
		return results, nil
	}
	if err := e.validateProtection(orders); err != nil {
		for i := range results {
			results[i].Err = err
		}
		return results, nil
	}
	e.placingProtectionGroup = orders[0].GroupID
	defer func() { e.placingProtectionGroup = "" }()
	remaining := orders[0].Quantity
	var allTrades []*models.Trade
	for i, o := range orders {
		switch {
		case e.halted.Load():
			results[i].Err = fmt.Errorf("symbol %s/%s is halted", e.symbol, e.market)
			o.Status = models.StatusRejected
		case !remaining.IsPositive():
			o.Status = models.StatusCancelled
			o.RejectReason = "cancelled: attached protection filled by sibling"
		default:
			o.Quantity = fixedpoint.Min(o.Quantity, remaining)
			trades, cancelled, err := e.book.Submit(o)
			results[i].Err = err
			allTrades = append(allTrades, trades...)
			remaining = remaining.Sub(o.Filled)
			var failed *orderbook.SettlementFailedError
			if err == nil || errors.As(err, &failed) {
				e.postProcessAndCancel(o, trades, cancelled, failed)
			} else {
				e.publishEvent(models.EventOrderRejected, o, nil)
			}
		}
	}
	for i, o := range orders {
		// SL activation in the same turn may have changed the TP while
		// placing the SL. Return the actual final book state.
		if live, ok := e.book.OrderByID(o.ID); ok {
			results[i].Order = live
		} else {
			results[i].Order = o.Copy()
		}
	}
	return results, allTrades
}

func (e *Engine) validateProtection(orders []*models.Order) error {
	if len(orders) > 2 || orders[0] == nil {
		return fmt.Errorf("invalid attached protection pair")
	}
	first := orders[0]
	roles := map[string]bool{}
	for _, o := range orders {
		if o == nil || o.Symbol != e.symbol || o.Market != e.market || o.AccountID != first.AccountID ||
			o.Side != first.Side || !o.ReduceOnly || o.GroupID == "" || o.GroupID != first.GroupID ||
			o.AttachedParentID == "" || o.AttachedParentID != first.AttachedParentID ||
			(o.GroupRole != "TP" && o.GroupRole != "SL") || roles[o.GroupRole] ||
			(o.GroupRole == "TP" && o.Type != models.Limit) ||
			(o.GroupRole == "SL" && (o.Type != models.Stop || o.Price.IsPositive())) {
			return fmt.Errorf("invalid attached protection pair")
		}
		if _, exists := e.book.OrderByID(o.ID); exists {
			return fmt.Errorf("attached protection order already rests")
		}
		roles[o.GroupRole] = true
	}
	return nil
}
