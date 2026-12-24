package orderbook

import (
	"errors"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func TestV2OwnedRestoredProjectionVerifiesCompleteFIFO(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	orders := func() []*models.Order {
		mk := func(id string, side models.OrderSide, price, qty, filled, ns int64) *models.Order {
			status := models.StatusOpen
			if filled > 0 {
				status = models.StatusPartiallyFilled
			}
			return &models.Order{ID: id, ClientOrderID: id, AccountID: "owner-" + id, Symbol: symbol, Market: models.Futures,
				Type: models.Limit, TimeInForce: models.GTC, Side: side, Price: fp.Fixed(price), Quantity: fp.Fixed(qty),
				Filled: fp.Fixed(filled), Status: status, CreatedAt: time.Unix(0, ns).UTC(), Leverage: 10,
				MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD"}
		}
		// Deliberately unsorted input. Same-time ask priority ties by ID;
		// an older worse-price order does not precede the best level.
		return []*models.Order{mk("later", models.Sell, 101, 5, 2, 3),
			mk("worst", models.Sell, 102, 7, 0, 1), mk("bid-low", models.Buy, 98, 4, 0, 2),
			mk("tie-z", models.Sell, 101, 2, 0, 2), mk("bid-best", models.Buy, 100, 4, 0, 1),
			mk("tie-a", models.Sell, 101, 1, 0, 2)}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Book, []*models.Order)
	}{
		{"same price FIFO reorder", func(b *Book, _ []*models.Order) {
			level := b.asks[fp.Fixed(101)]
			level.orders.MoveToFront(level.orders.Back())
		}},
		{"wrong owner", func(b *Book, _ []*models.Order) { b.orderIndex["tie-a"].AccountID = "wrong" }},
		{"wrong filled remainder", func(b *Book, _ []*models.Order) { b.orderIndex["later"].Filled++ }},
		{"wrong status", func(b *Book, _ []*models.Order) { b.orderIndex["later"].Status = models.StatusOpen }},
		{"wrong native time", func(b *Book, _ []*models.Order) { b.orderIndex["tie-a"].CreatedAt = time.Unix(0, 99).UTC() }},
		{"unexpected priority", func(b *Book, _ []*models.Order) { b.orderIndex["tie-a"].PriorityAt = time.Unix(0, 99).UTC() }},
		{"wrong risk-owned field", func(b *Book, _ []*models.Order) { b.orderIndex["tie-a"].InternalLiquidation = true }},
		{"missing order index", func(b *Book, _ []*models.Order) { delete(b.orderIndex, "tie-a") }},
		{"wrong level index", func(b *Book, _ []*models.Order) {
			level := b.asks[fp.Fixed(101)]
			level.index["tie-a"] = level.index["tie-z"]
		}},
		{"orphaned price level", func(b *Book, _ []*models.Order) { b.asks[fp.Fixed(103)] = NewPriceLevel(fp.Fixed(103)) }},
		{"price rank drift", func(b *Book, _ []*models.Order) { b.bidPrices[0], b.bidPrices[1] = b.bidPrices[1], b.bidPrices[0] }},
		{"missing roster", func(b *Book, rows []*models.Order) { rows[0] = rows[1] }},
		{"unadmitted expected fields", func(b *Book, rows []*models.Order) { rows[0].IsMarketMaker = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := orders()
			b := New(symbol, models.Futures)
			if err := b.Restore(rows); err != nil {
				t.Fatal(err)
			}
			if err := b.VerifyV2OwnedRestoredProjection(rows); err != nil {
				t.Fatal("exact actual Book refused", err)
			}
			tc.mutate(b, rows)
			if err := b.VerifyV2OwnedRestoredProjection(rows); !errors.Is(err, ErrV2OwnedMirrorScope) {
				t.Fatal("noncanonical actual projection accepted", err)
			}
		})
	}
	if err := New(symbol, models.Futures).VerifyV2OwnedRestoredProjection(nil); err != nil {
		t.Fatal("exact empty mirror refused", err)
	}
	if err := New(symbol, models.Spot).VerifyV2OwnedRestoredProjection(nil); !errors.Is(err, ErrV2OwnedMirrorScope) {
		t.Fatal("non-V2 scope accepted", err)
	}
}
