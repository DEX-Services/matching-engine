package orderbook

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func TestAffordableBudgetQuantity(t *testing.T) {
	for _, tc := range []struct{ price, want string }{
		{"50000", "0.00198"},
		{"55000", "0.0018"},
		{"45000", "0.0022"},
	} {
		t.Run(tc.price, func(t *testing.T) {
			got := affordableBudgetQuantity(fixedpoint.MustFromString("10"), fixedpoint.MustFromString(tc.price), fixedpoint.MustFromString("0.001"), fixedpoint.MustFromString("0.00001"), 10)
			if got.String() != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestBudgetMarketOrderStopsAtBudgetAcrossPriceLevels(t *testing.T) {
	book := New("BTC-USDT", models.Futures)
	for _, order := range []*models.Order{
		mkOrder("ask1", models.Sell, models.Limit, "50000", "0.001"),
		mkOrder("ask2", models.Sell, models.Limit, "50200", "0.01"),
	} {
		if _, _, err := book.Submit(order); err != nil {
			t.Fatal(err)
		}
	}
	order := mkOrder("buyer", models.Buy, models.Market, "0", "0")
	order.Budget = fixedpoint.MustFromString("10")
	order.BudgetFeeRate = fixedpoint.MustFromString("0.001")
	order.BudgetLotSize = fixedpoint.MustFromString("0.00001")
	order.Leverage = 10
	trades, _, err := book.Submit(order)
	if err != nil {
		t.Fatal(err)
	}
	if len(trades) != 2 {
		t.Fatalf("got %d trades", len(trades))
	}
	if order.BudgetSpent.GreaterThan(order.Budget) {
		t.Fatalf("spent %s > budget %s", order.BudgetSpent, order.Budget)
	}
	if order.Filled.String() != "0.00197" {
		t.Fatalf("filled %s", order.Filled)
	}
}

// A short budget order walks the bids, so affordability is computed at each
// bid price and never capped by the best ask.
func TestBudgetShortMarketOrderUsesBidPrices(t *testing.T) {
	book := New("BTC-USDT", models.Futures)
	for _, order := range []*models.Order{
		mkOrder("bid1", models.Buy, models.Limit, "50000", "0.001"),
		mkOrder("bid2", models.Buy, models.Limit, "49800", "0.01"),
	} {
		if _, _, err := book.Submit(order); err != nil {
			t.Fatal(err)
		}
	}
	order := mkOrder("seller", models.Sell, models.Market, "0", "0")
	order.Budget = fixedpoint.MustFromString("10")
	order.BudgetFeeRate = fixedpoint.MustFromString("0.001")
	order.BudgetLotSize = fixedpoint.MustFromString("0.00001")
	order.Leverage = 10
	if _, _, err := book.Submit(order); err != nil {
		t.Fatal(err)
	}
	if order.BudgetSpent.GreaterThan(order.Budget) {
		t.Fatalf("spent %s > budget %s", order.BudgetSpent, order.Budget)
	}
	if order.Filled.IsZero() {
		t.Fatal("short budget order filled nothing")
	}
}
