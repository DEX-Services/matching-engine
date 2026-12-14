package settlement

import (
	"sync"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

func spotTrade(id, buyer, seller string, qty int64) *models.Trade {
	return &models.Trade{
		ID: id, Symbol: "BTC-USDT", Market: models.Spot,
		Price: fixedpoint.FromInt64(50000), Quantity: fixedpoint.FromInt64(qty), MakerSide: models.Sell,
		BuyOrder:  &models.Order{AccountID: buyer},
		SellOrder: &models.Order{AccountID: seller},
	}
}

// spotFixture funds buyers with quote and sellers with base.
func spotFixture(t *testing.T, quote, base []string) (*risk.Ledger, *SpotSettlement) {
	t.Helper()
	ledger := risk.NewLedger()
	for _, a := range quote {
		ledger.Credit(a, models.Spot, "USDT", fixedpoint.FromInt64(1_000_000))
	}
	for _, a := range base {
		ledger.Credit(a, models.Spot, "BTC", fixedpoint.FromInt64(10))
	}
	return ledger, NewSpotSettlement(ledger, nil, discountedFees(fixedpoint.MustFromString("0.0005"), fixedpoint.MustFromString("0.001"), nil))
}

func TestSpotSettleBatch_AllFillsSettleWithFees(t *testing.T) {
	ledger, s := spotFixture(t, []string{"buyer"}, []string{"s1", "s2"})
	trades := []*models.Trade{spotTrade("t1", "buyer", "s1", 1), spotTrade("t2", "buyer", "s2", 2)}

	if idx, err := s.SettleBatch(trades); err != nil {
		t.Fatalf("batch failed at %d: %v", idx, err)
	}
	if got := ledger.Balance("buyer", models.Spot, "BTC"); !got.Equal(fixedpoint.FromInt64(3)) {
		t.Errorf("buyer BTC = %s, want 3", got)
	}
	// Taker fee 0.1% of each trade's notional is charged to the buyer's quote.
	notional := fixedpoint.FromInt64(50000 * 3)
	wantQuote := fixedpoint.FromInt64(1_000_000).Sub(notional).Sub(notional.Mul(fixedpoint.MustFromString("0.001")))
	if got := ledger.Balance("buyer", models.Spot, "USDT"); !got.Equal(wantQuote) {
		t.Errorf("buyer USDT = %s, want %s", got, wantQuote)
	}
	if trades[0].TakerFeePaid.IsZero() {
		t.Error("fee fields must be set after a successful batch")
	}
}

func TestSpotSettleBatch_FailureRollsBackWholeBatch(t *testing.T) {
	cases := []struct {
		name    string
		quote   []string
		base    []string
		trades  []*models.Trade
		wantIdx int
	}{
		{"buyer fails on first fill", []string{"s1"}, []string{"s1", "s2"},
			[]*models.Trade{spotTrade("t1", "unfunded", "s1", 1), spotTrade("t2", "unfunded", "s2", 1)}, 0},
		{"seller fails on first fill after buyer applied", []string{"buyer"}, nil,
			[]*models.Trade{spotTrade("t1", "buyer", "unfunded", 1)}, 0},
		{"buyer fails on later fill", []string{"buyer"}, []string{"s1"},
			[]*models.Trade{spotTrade("t1", "buyer", "s1", 1), spotTrade("t2", "unfunded", "s1", 1)}, 1},
		{"seller fails on later fill", []string{"buyer"}, []string{"s1"},
			[]*models.Trade{spotTrade("t1", "buyer", "s1", 1), spotTrade("t2", "buyer", "unfunded", 1)}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger, s := spotFixture(t, tc.quote, tc.base)
			accounts := []string{"buyer", "s1", "s2", "unfunded"}
			before := map[string][2]string{}
			for _, a := range accounts {
				before[a] = [2]string{
					ledger.Balance(a, models.Spot, "USDT").String(),
					ledger.Balance(a, models.Spot, "BTC").String(),
				}
			}

			idx, err := s.SettleBatch(tc.trades)
			if err == nil {
				t.Fatal("expected batch failure")
			}
			if idx != tc.wantIdx {
				t.Errorf("failed index = %d, want %d (%v)", idx, tc.wantIdx, err)
			}
			for _, a := range accounts {
				got := [2]string{ledger.Balance(a, models.Spot, "USDT").String(), ledger.Balance(a, models.Spot, "BTC").String()}
				if got != before[a] {
					t.Errorf("%s balances changed: got %v, want %v", a, got, before[a])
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

// TestSpotSettleBatch_ConcurrentCreditsNotLost runs batches while other
// goroutines credit and debit the same buyer. Every operation must be visible
// in the final balance, which fails if a batch restores a stale snapshot.
func TestSpotSettleBatch_ConcurrentCreditsNotLost(t *testing.T) {
	ledger, s := spotFixture(t, []string{"buyer"}, []string{"s1"})
	const rounds = 200
	// Each batch costs 50,050 USDT and moves 1 BTC, so fund both sides.
	ledger.Credit("buyer", models.Spot, "USDT", fixedpoint.FromInt64(20_000_000))
	ledger.Credit("s1", models.Spot, "BTC", fixedpoint.FromInt64(rounds))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			ledger.Credit("buyer", models.Spot, "USDT", fixedpoint.FromInt64(1))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			// Each batch sells 1 BTC to the buyer and fails if it cannot pay.
			if _, err := s.SettleBatch([]*models.Trade{spotTrade("t", "buyer", "s1", 1)}); err != nil {
				t.Errorf("batch %d: %v", i, err)
				return
			}
		}
	}()
	wg.Wait()

	notional := fixedpoint.FromInt64(50000)
	fee := notional.Mul(fixedpoint.MustFromString("0.001"))
	want := fixedpoint.FromInt64(21_000_000 + rounds).Sub(notional.Add(fee).Mul(fixedpoint.FromInt64(rounds)))
	if got := ledger.Balance("buyer", models.Spot, "USDT"); !got.Equal(want) {
		t.Errorf("buyer USDT = %s, want %s (a concurrent update was lost or double-counted)", got, want)
	}
}
