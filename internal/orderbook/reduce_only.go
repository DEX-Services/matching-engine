package orderbook

import (
	"errors"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// ReduceOnlyCancellationReason identifies an order cancelled by the position guard.
const ReduceOnlyCancellationReason = "cancelled: reduce-only position is no longer available"

// SetReduceOnlyCapacity installs the futures settlement's advisory position
// lookup. Only futures reduce-only orders use it.
func (b *Book) SetReduceOnlyCapacity(f func(*models.Order) (fixedpoint.Fixed, string)) {
	b.reduceOnlyCapacity = f
}

func (b *Book) isReduceOnly(o *models.Order) bool {
	return b.market == models.Futures && o.ReduceOnly
}

func (b *Book) bindReduceOnly(o *models.Order) bool {
	if b.reduceOnlyCapacity == nil {
		return false
	}
	size, generation := b.reduceOnlyCapacity(o)
	if !size.IsPositive() {
		return false
	}
	o.ReduceOnlyGeneration = generation
	return true
}

func (b *Book) reduceOnlyRemaining(o *models.Order) fixedpoint.Fixed {
	if b.reduceOnlyCapacity == nil {
		return 0
	}
	qty, _ := b.reduceOnlyCapacity(o)
	return qty
}

func (b *Book) reduceOnlyExhausted(o *models.Order) bool {
	return b.isReduceOnly(o) && o.RemainingQty().IsPositive() && !b.reduceOnlyRemaining(o).IsPositive()
}

func (b *Book) cancelReduceOnly(o *models.Order) {
	o.Status = models.StatusCancelled
	o.RejectReason = ReduceOnlyCancellationReason
	o.UpdatedAt = time.Now()
}

func (b *Book) cancelReduceOnlyMaker(o *models.Order) *models.Order {
	b.cancelReduceOnly(o)
	b.removeFromBook(o)
	return o
}

func recoverableOrderRefusal(err error) (id string, reason string, ok bool) {
	var stale *models.ReduceOnlyUnavailable
	if errors.As(err, &stale) {
		return stale.OrderID, ReduceOnlyCancellationReason, true
	}
	var spot *models.SpotCapacityUnavailable
	if errors.As(err, &spot) {
		return spot.OrderID, spot.Reason, true
	}
	var capacity *models.FuturesCapacityUnavailable
	if errors.As(err, &capacity) {
		return capacity.OrderID, capacity.Reason, true
	}
	return "", "", false
}

func (b *Book) cancelUnavailable(o *models.Order, reason string) {
	o.Status = models.StatusCancelled
	o.RejectReason = reason
	o.UpdatedAt = time.Now()
}
