package orderbook

import (
	"errors"
	"strconv"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func TestV2OwnedLimitFillCountActualPriceFIFO(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	b := New(symbol, models.Futures)
	mk := func(id string, side models.OrderSide, price, qty int64, created int64) *models.Order {
		return &models.Order{ID: id, ClientOrderID: id, AccountID: id, Symbol: symbol, Market: models.Futures,
			Type: models.Limit, TimeInForce: models.GTC, Side: side, Price: fp.FromInt64(price), Quantity: fp.FromInt64(qty),
			Status: models.StatusOpen, Leverage: 10, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", CreatedAt: time.Unix(0, created)}
	}
	// The oldest at the best level alone can fill the small taker. Later
	// smaller orders and a worse-price maker must not change its FIFO count.
	orders := []*models.Order{mk("best-oldest", models.Sell, 100, 5, 1), mk("worse", models.Sell, 101, 1, 2)}
	for i := 0; i < 65; i++ {
		orders = append(orders, mk("later-"+strconv.Itoa(i), models.Sell, 100, 1, int64(i+3)))
	}
	if e := b.Restore(orders); e != nil {
		t.Fatal(e)
	}
	o := mk("taker", models.Buy, 100, 5, 100)
	if n, e := b.V2OwnedLimitFillCount(o); e != nil || n != 1 {
		t.Fatal("FIFO partial preview", n, e)
	}
	o.Quantity = fp.FromInt64(68)
	if n, e := b.V2OwnedLimitFillCount(o); e != nil || n != 64 {
		t.Fatal("exact limit preview", n, e)
	}
	o.Quantity = fp.FromInt64(69)
	if _, e := b.V2OwnedLimitFillCount(o); !errors.Is(e, ErrV2OwnedLimitReceiptCapacity) {
		t.Fatal("extra maker bound", e)
	}
	o.Price = fp.FromInt64(99)
	if n, e := b.V2OwnedLimitFillCount(o); e != nil || n != 0 {
		t.Fatal("noncrossing price preview", n, e)
	}
	if len(b.AllOrders()) != 67 || !o.Filled.IsZero() {
		t.Fatal("preview mutated Book")
	}
	o.Price = fp.FromInt64(100)
	o.Quantity = fp.FromInt64(5)
	trades, cancelled, e := b.Submit(o)
	if e != nil || len(trades) != 1 || len(cancelled) != 0 || trades[0].MakerOrderID != "best-oldest" {
		t.Fatal("real Book differs from preview", e)
	}
}
