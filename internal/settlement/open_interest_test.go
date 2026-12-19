package settlement

import (
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestOpenInterestSnapshot(t *testing.T) {
	const sym = "BTC-BI2XUSD"
	ledger := risk.NewLedger()
	fp := fixedpoint.MustFromString
	for _, account := range []string{"a", "b", "c"} {
		ledger.Credit(account, models.Futures, "BI2XUSD", fp("10000"))
	}
	f := NewFuturesSettlement(ledger, nil, nil, nil)
	require.NotNil(t, f.OpenInterestSnapshot())
	fill := func(id, buy, sell, qty string) {
		t.Helper()
		require.NoError(t, f.Settle(&models.Trade{ID: id, Symbol: sym, Market: models.Futures, Price: fp("100"), Quantity: fp(qty),
			BuyOrder:  &models.Order{AccountID: buy, Leverage: 10, MarginMode: models.MarginIsolated},
			SellOrder: &models.Order{AccountID: sell, Leverage: 10, MarginMode: models.MarginIsolated}}))
	}
	fill("open", "a", "b", "1.25")
	require.Equal(t, "1.25", f.OpenInterestSnapshot()[sym])
	fill("transfer", "c", "a", "0.25")
	require.Equal(t, "1.25", f.OpenInterestSnapshot()[sym])
	fill("reduce", "b", "a", "1")
	require.Equal(t, "0.25", f.OpenInterestSnapshot()[sym])
	f.openInterestPending.Add(1)
	require.Nil(t, f.OpenInterestSnapshot())
	f.openInterestPending.Add(-1)
	f.settleMu.Lock()
	require.Nil(t, f.OpenInterestSnapshot())
	f.settleMu.Unlock()
	f.blockAccounts([]string{"b"})
	require.Nil(t, f.OpenInterestSnapshot())
	f.unblockAccounts([]string{"b"})
	fill("close", "b", "c", "0.25")
	require.NotContains(t, f.OpenInterestSnapshot(), sym)
	f.positions["bad"] = &Position{AccountID: "a", Symbol: sym, Side: models.Buy, Size: fp("1")}
	require.Contains(t, f.OpenInterestSnapshot(), sym)
	require.Empty(t, f.OpenInterestSnapshot()[sym], "inconsistent exposure is unavailable, not zero")
}
