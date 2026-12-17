package matching

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestProtectionPairUsesOnlyCoverageLeftAfterImmediateTakeProfit(t *testing.T) {
	for _, sides := range []struct {
		open, close models.OrderSide
		tp, sl, bid int64
	}{{models.Buy, models.Sell, 110, 90, 115}, {models.Sell, models.Buy, 90, 110, 85}} {
		t.Run(string(sides.open), func(t *testing.T) {
			l := roLedger()
			f := settlement.NewFuturesSettlement(l, nil, nil, nil)
			roPositionFill(t, f, "open", sides.open, 2)
			e := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, f, nil, 0)
			defer e.Stop()
			_, _ = roSubmit(t, e, roOrder("opposing", "taker", sides.open, models.Limit, sides.bid, 1, false))
			tp := roOrder("tp", "position", sides.close, models.Limit, sides.tp, 2, true)
			sl := roOrder("sl", "position", sides.close, models.Stop, 0, 2, true)
			tp.GroupID, sl.GroupID, tp.AttachedParentID, sl.AttachedParentID = "group", "group", "entry", "entry"
			tp.GroupRole, sl.GroupRole = "TP", "SL"
			sl.StopPrice = fixedpoint.FromInt64(sides.sl)
			results := e.PlaceProtection([]*models.Order{tp, sl})
			require.Len(t, results, 2)
			require.NoError(t, results[0].Err)
			require.NoError(t, results[1].Err)
			require.Equal(t, fixedpoint.FromInt64(1), results[0].Order.Filled)
			require.Equal(t, fixedpoint.FromInt64(1), results[0].Order.RemainingQty())
			require.Equal(t, fixedpoint.FromInt64(1), results[1].Order.RemainingQty())
			require.Equal(t, fixedpoint.FromInt64(1), f.GetPosition("position", reduceOnlySymbol).Size)
			require.False(t, e.IsHalted())
		})
	}
}

func TestNativeProtectionRestoresItsOCOFromOrders(t *testing.T) {
	l := roLedger()
	f := settlement.NewFuturesSettlement(l, nil, nil, nil)
	roPositionFill(t, f, "open", models.Buy, 2)
	e := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, f, nil, 0)
	defer e.Stop()
	tp := roOrder("tp", "position", models.Sell, models.Limit, 110, 2, true)
	sl := roOrder("sl", "position", models.Sell, models.Stop, 0, 2, true)
	tp.GroupID, sl.GroupID, tp.AttachedParentID, sl.AttachedParentID = "group", "group", "entry", "entry"
	tp.GroupRole, sl.GroupRole, sl.StopPrice = "TP", "SL", fixedpoint.FromInt64(90)
	for _, result := range e.PlaceProtection([]*models.Order{tp, sl}) {
		require.NoError(t, result.Err)
	}
	before := e.AllOrders()
	e.Stop()

	r := settlement.NewFuturesSettlement(l, nil, nil, nil)
	r.RestorePositions(f.DrainPositions())
	e2 := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, r, nil, 10)
	defer e2.Stop()
	require.NoError(t, e2.Restore(before))
	trades, _ := roSubmit(t, e2, roOrder("one-tp", "taker", models.Buy, models.Limit, 110, 1, false))
	require.Len(t, trades, 1)
	still, ok := e2.OrderByID("sl")
	require.True(t, ok)
	require.Equal(t, fixedpoint.FromInt64(1), still.RemainingQty())
	trades, _ = roSubmit(t, e2, roOrder("final-tp", "taker", models.Buy, models.Limit, 110, 1, false))
	require.Len(t, trades, 1)
	_, ok = e2.OrderByID("sl")
	require.False(t, ok)
	require.Nil(t, r.GetPosition("position", reduceOnlySymbol))
}
