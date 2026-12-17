package main

import (
	"context"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestSlippageRoundsTowardBestQuote(t *testing.T) {
	f := fixedpoint.MustFromString
	for _, tt := range []struct{ ref, bps, tick, buy, sell string }{
		{"100", "50", "1", "100", "100"},
		{"100", "50", "0.25", "100.5", "99.5"},
		{"123.4", "50", "0.1", "124", "122.8"},
		{"0.00000101", "50", "0.00000001", "0.00000101", "0.00000101"},
		{"100", "0", "0.01", "100", "100"},
	} {
		for _, buy := range []bool{true, false} {
			got, err := inwardSlippageLimit(f(tt.ref), f(tt.bps), f(tt.tick), buy)
			require.NoError(t, err)
			want := tt.sell
			if buy {
				want = tt.buy
			}
			require.Equal(t, f(want), got)
		}
	}
}
func TestSlippageGuardCannotFallBackToUnboundedExecution(t *testing.T) {
	d, _ := spotHoldFixture(t)
	for _, bps := range []string{"50", "10000", "-1"} {
		o := heldSpotOrder("empty-"+bps, models.Buy, models.Market, 0, 1, 0)
		_, _, status, err := submitOrderPipeline(context.Background(), d, o, bps)
		require.Error(t, err)
		require.Equal(t, 400, status)
		require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	}
	submitHeld(t, d, heldSpotOrder("near", models.Sell, models.Limit, 100, 1, 0))
	submitHeld(t, d, heldSpotOrder("far", models.Sell, models.Limit, 101, 1, 0))
	snap, trades, _, err := submitOrderPipeline(context.Background(), d, heldSpotOrder("buy", models.Buy, models.Market, 0, 2, 0), "50")
	require.NoError(t, err)
	require.Equal(t, models.IOC, snap.Type)
	require.Len(t, trades, 1)
	require.Equal(t, fixedpoint.FromInt64(100), trades[0].Price)
	require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
}
