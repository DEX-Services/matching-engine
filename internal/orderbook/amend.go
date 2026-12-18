package orderbook

import (
	"errors"
	"fmt"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

var (
	ErrAmendStale       = errors.New("order changed; refresh before editing")
	ErrAmendUnsupported = errors.New("only standalone resting Spot limit orders support this edit")
	ErrAmendCrosses     = errors.New("amended price would trade immediately; original order unchanged")
)

// PassiveAmend is a compare-and-set request for an unfilled remainder. The
// matching goroutine resolves ownership, the version and the opposing book
// before the reservation callback runs. The callback is allowed to set only
// the detached candidate's Spot hold; on error the book remains unchanged.
type PassiveAmend struct {
	Account, OrderID string
	Version          time.Time
	Price, Remaining fixedpoint.Fixed
}

func (b *Book) AmendPassive(a PassiveAmend, confirm func(old, candidate *models.Order) error) (*models.Order, bool, error) {
	order, ok := b.orderIndex[a.OrderID]
	if !ok || order.AccountID != a.Account {
		return nil, false, ErrOrderNotFound
	}
	if b.market != models.Spot || order.Type != models.Limit || order.SpotHold == nil ||
		order.IsMarketMaker || order.ReduceOnly || order.GroupID != "" || order.GroupRole != "" ||
		order.AttachedParentID != "" || order.ProtectionPlan != nil || confirm == nil ||
		(order.Status != models.StatusOpen && order.Status != models.StatusPartiallyFilled) {
		return nil, false, ErrAmendUnsupported
	}
	if a.Version.IsZero() || !order.UpdatedAt.Equal(a.Version) {
		return nil, false, ErrAmendStale
	}
	if !a.Price.IsPositive() || !a.Remaining.IsPositive() {
		return nil, false, fmt.Errorf("%w: price and remaining size must be positive", ErrInvalidOrder)
	}
	previousRemaining := order.RemainingQty()
	if a.Price == order.Price && a.Remaining == previousRemaining {
		return order.Copy(), false, nil
	}
	next := order.Copy()
	next.Price = a.Price
	next.Quantity = order.Filled.Add(a.Remaining)
	if next.Quantity <= order.Filled {
		return nil, false, fmt.Errorf("%w: size out of range", ErrInvalidOrder)
	}
	if err := validateOrder(next); err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalidOrder, err)
	}
	if b.wouldCross(next) {
		return nil, false, ErrAmendCrosses
	}
	if err := confirm(order.Copy(), next); err != nil {
		return nil, false, err
	}

	// Size reductions at the same price retain queue priority. A price
	// change or increase joins the back without changing the creation time.
	losesPriority := next.Price != order.Price || a.Remaining > previousRemaining
	next.UpdatedAt = time.Now()
	if losesPriority {
		next.PriorityAt = next.UpdatedAt
		b.removeFromBook(order)
		b.addToBook(next)
	} else {
		*order = *next
		b.markDirty(order.ID)
		b.version++
	}
	return next.Copy(), true, nil
}
