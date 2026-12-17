package main

import (
	"context"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestFuturesPositionTermsCannotBeChangedByAdding(t *testing.T) {
	d := holdSetup(t)
	n := fixedpoint.FromInt64
	for _, a := range []string{"owner", "peer"} {
		require.NoError(t, d.ledger.Deposit(a, models.Futures, "USDC", n(1000)))
	}
	holdSubmit(t, d, holdOrder("peer", models.Sell, models.Limit, 100, 2, 10))
	entry := holdOrder("owner", models.Buy, models.Market, 0, 1, 5)
	entry.MarginMode = models.MarginCross
	holdSubmit(t, d, entry)

	for _, change := range []struct {
		mode string
		lev  int
	}{{models.MarginIsolated, 5}, {models.MarginCross, 10}, {"garbage", 5}} {
		o := holdOrder("owner", models.Buy, models.Market, 0, 1, change.lev)
		o.MarginMode = change.mode
		_, trades, status, err := submitOrderPipeline(context.Background(), d, o, "")
		require.Error(t, err)
		require.Equal(t, 400, status)
		require.Empty(t, trades)
		require.Equal(t, n(1), d.futuresSettlement.GetPosition("owner", holdSymbol).Size)
		require.True(t, d.ledger.Reserved("owner", models.Futures, "USDC").IsZero())
	}
	inherit := holdSubmit(t, d, holdOrder("owner", models.Buy, models.Market, 0, 1, 0))
	require.Equal(t, 5, inherit.Leverage)
	require.Equal(t, models.MarginCross, inherit.MarginMode)
	pos := d.futuresSettlement.GetPosition("owner", holdSymbol)
	require.Equal(t, n(2), pos.Size)
	require.Equal(t, n(40), pos.Margin)
	require.Equal(t, 5, pos.Leverage)
	require.Equal(t, models.MarginCross, pos.MarginMode)
}

func TestFuturesStaleRestingTermsDoNotChangePositionOrHalt(t *testing.T) {
	d := holdSetup(t)
	n := fixedpoint.FromInt64
	for _, a := range []string{"owner", "peer", "taker", "fallback"} {
		require.NoError(t, d.ledger.Deposit(a, models.Futures, "USDC", n(1000)))
	}
	stale := holdOrder("owner", models.Buy, models.Limit, 100, 1, 20)
	stale.MarginMode = models.MarginCross
	holdSubmit(t, d, stale)
	// A newer entry fills above the resting bid and opens a separate set
	// of terms. The old bid must not override the now-live position.
	holdSubmit(t, d, holdOrder("peer", models.Sell, models.Limit, 101, 1, 10))
	newEntry := holdOrder("owner", models.Buy, models.Market, 0, 1, 10)
	newEntry.MarginMode = models.MarginIsolated
	holdSubmit(t, d, newEntry)
	before := d.futuresSettlement.GetPosition("owner", holdSymbol)
	holdSubmit(t, d, holdOrder("fallback", models.Buy, models.Limit, 99, 1, 10))
	got := holdSubmit(t, d, holdOrder("taker", models.Sell, models.Market, 0, 1, 10))
	require.Equal(t, models.StatusFilled, got.Status)
	require.Equal(t, before, d.futuresSettlement.GetPosition("owner", holdSymbol))
	_, found, err := d.reg.OrderByID(holdSymbol, models.Futures, stale.ID)
	require.NoError(t, err)
	require.False(t, found)
	require.True(t, d.ledger.Reserved("owner", models.Futures, "USDC").IsZero())
}
