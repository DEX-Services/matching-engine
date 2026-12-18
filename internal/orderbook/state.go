package orderbook

import (
	"fmt"
	"sort"

	"github.com/dex/matching-engine/internal/models"
)

// OrderState is the current state of an order the book has changed. Order is
// nil when the order is no longer on the book (filled, cancelled or rejected).
type OrderState struct {
	ID    string
	Order *models.Order
}

func (b *Book) markDirty(id string) {
	if b.dirty == nil {
		b.dirty = make(map[string]struct{})
	}
	b.dirty[id] = struct{}{}
}

// DrainDirty returns the current state of every order added, removed or filled
// since the last drain. Resting orders are returned as copies. It must be
// called from the goroutine that owns the book.
func (b *Book) DrainDirty() []OrderState {
	if len(b.dirty) == 0 {
		return nil
	}
	ids := make([]string, 0, len(b.dirty))
	for id := range b.dirty {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	b.dirty = nil
	out := make([]OrderState, 0, len(ids))
	for _, id := range ids {
		st := OrderState{ID: id}
		if o, ok := b.orderIndex[id]; ok {
			st.Order = o.Copy()
		} else if o, ok := b.stopOrders[id]; ok {
			st.Order = o.Copy()
		}
		out = append(out, st)
	}
	return out
}

// Requeue marks orders dirty again after a failed persist.
func (b *Book) Requeue(ids []string) {
	for _, id := range ids {
		b.markDirty(id)
	}
}

// Restore puts previously resting orders back on an empty book without
// matching or settling anything. Orders are restored in time priority. It
// refuses a book that already holds orders, so it cannot run after trading
// has started. Restored orders are not marked dirty: they are already durable.
func (b *Book) Restore(orders []*models.Order) error {
	if len(b.orderIndex) != 0 || len(b.stopOrders) != 0 {
		return fmt.Errorf("restore: book %s/%s is not empty", b.symbol, b.market)
	}
	sorted := append([]*models.Order(nil), orders...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, z := sorted[i].CreatedAt, sorted[j].CreatedAt
		if !sorted[i].PriorityAt.IsZero() {
			a = sorted[i].PriorityAt
		}
		if !sorted[j].PriorityAt.IsZero() {
			z = sorted[j].PriorityAt
		}
		if !a.Equal(z) {
			return a.Before(z)
		}
		return sorted[i].ID < sorted[j].ID
	})
	for _, o := range sorted {
		if o.Symbol != b.symbol || o.Market != b.market {
			return fmt.Errorf("restore: order %s belongs to %s/%s, not %s/%s", o.ID, o.Symbol, o.Market, b.symbol, b.market)
		}
		if o.RemainingQty().Sign() <= 0 {
			return fmt.Errorf("restore: order %s has no remaining quantity", o.ID)
		}
		cp := o.Copy()
		if b.isReduceOnly(cp) && cp.ReduceOnlyGeneration == "" {
			// Never rebind an old close to a post-upgrade position, even
			// if that position reopened on the same side.
			cp.ReduceOnlyGeneration = models.LegacyReduceOnlyGeneration
		}
		if cp.Type == models.Stop {
			b.stopOrders[cp.ID] = cp
			b.addToStopIndex(cp)
		} else {
			b.addToBook(cp)
		}
	}
	b.dirty = nil
	return nil
}
