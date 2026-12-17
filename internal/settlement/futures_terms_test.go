package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestFuturesReversalBeginsNewPositionWithNewTerms(t *testing.T) {
	_, f := batchFixture(t, "owner", "peer", "another")
	require.NoError(t, f.Settle(batchTrade("initial", "owner", "peer", 2)))
	previous := f.GetPosition("owner", "BTC-USDC")
	rev := batchTrade("reverse", "another", "owner", 3)
	rev.SellOrder.MarginMode = models.MarginCross
	rev.SellOrder.Leverage = 25
	require.NoError(t, f.Settle(rev))
	next := f.GetPosition("owner", "BTC-USDC")
	require.Equal(t, models.Sell, next.Side)
	require.Equal(t, fixedpoint.FromInt64(1), next.Size)
	require.Equal(t, 25, next.Leverage)
	require.Equal(t, models.MarginCross, next.MarginMode)
	require.Equal(t, fixedpoint.FromInt64(2000), next.Margin)
	require.NotEqual(t, previous.Generation, next.Generation)
}
