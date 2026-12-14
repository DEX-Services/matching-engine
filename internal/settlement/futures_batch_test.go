package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

// batchTrade builds a futures trade of qty @ price between buyer and seller.
func batchTrade(id, buyer, seller string, qty int64) *models.Trade {
	return &models.Trade{
		ID: id, Symbol: "BTC-USDC", Market: models.Futures,
		Price: fixedpoint.FromInt64(50000), Quantity: fixedpoint.FromInt64(qty), MakerSide: models.Sell,
		BuyOrder:  &models.Order{AccountID: buyer, Leverage: 10, MarginMode: models.MarginIsolated},
		SellOrder: &models.Order{AccountID: seller, Leverage: 10, MarginMode: models.MarginIsolated},
	}
}

func batchFixture(t *testing.T, funded ...string) (*risk.Ledger, *FuturesSettlement) {
	t.Helper()
	ledger := risk.NewLedger()
	for _, id := range funded {
		ledger.Credit(id, models.Futures, "USDC", fixedpoint.FromInt64(1_000_000))
	}
	f := NewFuturesSettlement(ledger, nil, nil, discountedFees(fixedpoint.Fixed(0), fixedpoint.MustFromString("0.00045"), nil))
	return ledger, f
}

func TestFuturesSettleBatch_AllFillsSettle(t *testing.T) {
	ledger, f := batchFixture(t, "buyer", "s1", "s2")
	trades := []*models.Trade{batchTrade("b1", "buyer", "s1", 1), batchTrade("b2", "buyer", "s2", 1)}

	if idx, err := f.SettleBatch(trades); err != nil {
		t.Fatalf("batch failed at %d: %v", idx, err)
	}
	if p := f.GetPosition("buyer", "BTC-USDC"); p == nil || !p.Size.Equal(fixedpoint.FromInt64(2)) {
		t.Fatalf("buyer position after batch = %+v, want size 2", p)
	}
	for _, s := range []string{"s1", "s2"} {
		if p := f.GetPosition(s, "BTC-USDC"); p == nil || p.Side != models.Sell || !p.Size.Equal(fixedpoint.FromInt64(1)) {
			t.Errorf("%s position = %+v, want short size 1", s, p)
		}
	}
	if trades[0].TakerFeePaid.IsZero() {
		t.Error("fee fields should be set on success")
	}
	if ledger.Balance("buyer", models.Futures, "USDC").Equal(fixedpoint.FromInt64(1_000_000)) {
		t.Error("buyer balance unchanged after settled batch")
	}
}

// Each case fails one leg of one fill and checks that nothing from the batch
// survives: balances, positions and fee fields all match the pre-batch state.
func TestFuturesSettleBatch_FailureRollsBackWholeBatch(t *testing.T) {
	cases := []struct {
		name    string
		funded  []string
		trades  []*models.Trade
		wantIdx int
		wantLeg string
	}{
		{
			name:    "buyer fails on first fill",
			funded:  []string{"s1", "s2"},
			trades:  []*models.Trade{batchTrade("b1", "unfunded", "s1", 1), batchTrade("b2", "unfunded", "s2", 1)},
			wantIdx: 0, wantLeg: "buyer",
		},
		{
			name:    "seller fails on first fill after buyer applied",
			funded:  []string{"buyer"},
			trades:  []*models.Trade{batchTrade("b1", "buyer", "unfunded", 1)},
			wantIdx: 0, wantLeg: "seller",
		},
		{
			name:    "buyer fails on later fill",
			funded:  []string{"buyer", "s1"},
			trades:  []*models.Trade{batchTrade("b1", "buyer", "s1", 1), batchTrade("b2", "unfunded", "s1", 1)},
			wantIdx: 1, wantLeg: "buyer",
		},
		{
			name:    "seller fails on later fill",
			funded:  []string{"buyer", "s1"},
			trades:  []*models.Trade{batchTrade("b1", "buyer", "s1", 1), batchTrade("b2", "buyer", "unfunded", 1)},
			wantIdx: 1, wantLeg: "seller",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger, f := batchFixture(t, tc.funded...)
			accounts := []string{"buyer", "s1", "unfunded"}
			before := map[string]string{}
			for _, a := range accounts {
				before[a] = ledger.Balance(a, models.Futures, "USDC").String()
			}

			idx, err := f.SettleBatch(tc.trades)
			if err == nil {
				t.Fatal("expected batch failure")
			}
			if idx != tc.wantIdx {
				t.Errorf("failed index = %d, want %d (%v)", idx, tc.wantIdx, err)
			}
			for _, a := range accounts {
				if got := ledger.Balance(a, models.Futures, "USDC").String(); got != before[a] {
					t.Errorf("%s balance changed: got %s, want %s", a, got, before[a])
				}
				if p := f.GetPosition(a, "BTC-USDC"); p != nil {
					t.Errorf("%s position left behind by failed batch: %+v", a, p)
				}
			}
			for _, tr := range tc.trades {
				if !tr.TakerFeePaid.IsZero() || !tr.MakerFeePaid.IsZero() {
					t.Errorf("trade %s has fee fields set after failed batch", tr.ID)
				}
			}
		})
	}
}

func TestFuturesSettleBatch_RejectsMixedSymbols(t *testing.T) {
	_, f := batchFixture(t, "buyer", "s1")
	other := batchTrade("b2", "buyer", "s1", 1)
	other.Symbol = "ETH-USDC"
	if idx, err := f.SettleBatch([]*models.Trade{batchTrade("b1", "buyer", "s1", 1), other}); err == nil || idx != 1 {
		t.Fatalf("want mixed-symbol error at index 1, got idx=%d err=%v", idx, err)
	}
	if p := f.GetPosition("buyer", "BTC-USDC"); p != nil {
		t.Errorf("position created by rejected batch: %+v", p)
	}
}
