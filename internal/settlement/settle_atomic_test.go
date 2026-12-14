package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

// TestFuturesSettle_SellerFailureRollsBackBuyer verifies that when the seller
// side cannot be applied, the buyer side that was already applied in the same
// settlement is rolled back: balances, reserved funds and positions are unchanged.
func TestFuturesSettle_SellerFailureRollsBackBuyer(t *testing.T) {
	ledger := risk.NewLedger()
	ledger.Credit("buyer", models.Futures, "USDC", fixedpoint.FromInt64(1_000_000))
	// The seller has no collateral, so its margin debit fails after the buyer applied.

	f := NewFuturesSettlement(ledger, nil, nil, discountedFees(fixedpoint.Fixed(0), fixedpoint.MustFromString("0.00045"), nil))

	trade := &models.Trade{
		ID: "t-atomic", Symbol: "BTC-USDC", Market: models.Futures,
		Price: fixedpoint.FromInt64(50000), Quantity: fixedpoint.FromInt64(1), MakerSide: models.Sell,
		BuyOrder:  &models.Order{AccountID: "buyer", Leverage: 10, MarginMode: models.MarginIsolated},
		SellOrder: &models.Order{AccountID: "seller", Leverage: 10, MarginMode: models.MarginIsolated},
	}

	balBefore := ledger.Balance("buyer", models.Futures, "USDC")
	if err := f.Settle(trade); err == nil {
		t.Fatal("expected seller settlement to fail")
	}

	if got := ledger.Balance("buyer", models.Futures, "USDC"); !got.Equal(balBefore) {
		t.Errorf("buyer balance changed after failed settlement: got %s, want %s", got, balBefore)
	}
	if p := f.GetPosition("buyer", "BTC-USDC"); p != nil {
		t.Errorf("buyer position created by failed settlement: %+v", p)
	}
	if p := f.GetPosition("seller", "BTC-USDC"); p != nil {
		t.Errorf("seller position created by failed settlement: %+v", p)
	}
}
