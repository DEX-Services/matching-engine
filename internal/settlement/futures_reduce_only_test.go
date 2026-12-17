package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestReduceOnlyGuardRollsBackWholeFuturesBatch(t *testing.T) {
	l, s := batchFixture(t, "owner", "peer", "other", "counterparty")
	require.NoError(t, s.Settle(batchTrade("open", "owner", "peer", 1)))

	owner := s.GetPosition("owner", "BTC-USDC")
	before := l.Balance("owner", models.Futures, "USDC")
	sell := &models.Order{ID: "close", AccountID: "owner", Market: models.Futures, Side: models.Sell,
		ReduceOnly: true, ReduceOnlyGeneration: owner.ReduceOnlyGeneration(), Leverage: 10}

	first := batchTrade("first", "other", "owner", 1)
	second := batchTrade("second", "counterparty", "owner", 1)
	first.SellOrder, second.SellOrder = sell, sell
	idx, err := s.SettleBatch([]*models.Trade{first, second})
	var stale *models.ReduceOnlyUnavailable
	require.ErrorAs(t, err, &stale)
	require.Equal(t, sell.ID, stale.OrderID)
	require.Equal(t, 1, idx)
	require.Equal(t, before, l.Balance("owner", models.Futures, "USDC"))
	require.Equal(t, owner, s.GetPosition("owner", "BTC-USDC"))
	require.Nil(t, s.GetPosition("other", "BTC-USDC"))
	require.Nil(t, s.GetPosition("counterparty", "BTC-USDC"))
	require.True(t, first.TakerFeePaid.IsZero())
	require.True(t, second.TakerFeePaid.IsZero())
}

func TestReduceOnlyPostStateRecordsCancelledSurplus(t *testing.T) {
	_, s := batchFixture(t, "owner", "peer")
	require.NoError(t, s.Settle(batchTrade("open", "owner", "peer", 1)))
	pos := s.GetPosition("owner", "BTC-USDC")
	close := batchTrade("close", "peer", "owner", 1)
	close.BuyOrder.ID = "buy"
	close.BuyOrder.Quantity = fixedpoint.FromInt64(1)
	close.SellOrder.ID = "close-surplus"
	close.SellOrder.Side = models.Sell
	close.SellOrder.Quantity = fixedpoint.FromInt64(2)
	close.SellOrder.ReduceOnly = true
	close.SellOrder.ReduceOnlyGeneration = pos.ReduceOnlyGeneration()
	require.NoError(t, s.Settle(close))

	s.settleMu.Lock()
	post := s.capturePost([]*models.Trade{close}, []string{"peer", "owner"}, close.Symbol)
	s.settleMu.Unlock()
	require.Equal(t, []PostOrder{
		{ID: "buy", Filled: fixedpoint.FromInt64(1), Status: models.StatusFilled},
		{ID: "close-surplus", Filled: fixedpoint.FromInt64(1), Status: models.StatusCancelled},
	}, post.Orders)
	require.Nil(t, s.GetPosition("owner", close.Symbol))
}
