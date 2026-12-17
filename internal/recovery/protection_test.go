package recovery

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func restoredProtection(market models.MarketType) (*models.Order, *models.Order) {
	n := fixedpoint.FromInt64
	tp := &models.Order{ID: "tp", AccountID: "account", Symbol: "BTC-USDC", Market: market, Type: models.Limit,
		Price: n(110), Quantity: n(2), Filled: n(1), Status: models.StatusPartiallyFilled, ReduceOnly: true,
		Side: models.Sell, GroupID: "group", GroupRole: "TP", AttachedParentID: "entry", ReduceOnlyGeneration: "valid"}
	sl := tp.Copy()
	sl.ID, sl.GroupRole, sl.Type, sl.Status = "sl", "SL", models.Stop, models.StatusOpen
	sl.Price, sl.Quantity, sl.Filled, sl.StopPrice = 0, n(1), 0, n(90)
	return tp, sl
}

func TestRestoreNativeSpotProtectionHasOneVerifiedHold(t *testing.T) {
	tp, sl := restoredProtection(models.Spot)
	snap := snapshotOf(tp, sl)
	key := risk.ReservedKey{Account: "account", Market: models.Spot, Asset: "BTC"}
	n := fixedpoint.FromInt64(1)
	snap.Reservations[key] = n
	back := map[risk.ReservedKey]fixedpoint.Fixed{key: n}
	report := Reconcile(Input{Snapshot: snap, BackendLocks: back})
	require.True(t, report.Restorable["account"], "%+v", report.AccountIssues)
	require.Equal(t, n, report.RestoreLocks[key])
	back[key] = n.Add(n)
	require.False(t, Reconcile(Input{Snapshot: snap, BackendLocks: back}).Restorable["account"])
	back[key] = n
	delete(snap.Reservations, key)
	require.False(t, Reconcile(Input{Snapshot: snap, BackendLocks: back}).Restorable["account"])
	snap.Reservations[key] = n
	sl.Quantity = n.Add(n)
	require.False(t, Reconcile(Input{Snapshot: snap, BackendLocks: back}).Restorable["account"])
}

func TestRestoreNativeFuturesProtectionRequiresSamePosition(t *testing.T) {
	tp, sl := restoredProtection(models.Futures)
	snap := snapshotOf(tp, sl)
	p := settlement.Position{AccountID: "account", Symbol: tp.Symbol, Side: models.Buy, Size: fixedpoint.FromInt64(1), Generation: "valid"}
	snap.Positions = []settlement.PositionSnapshot{{Key: "account:BTC-USDC", Position: p}}
	report := Reconcile(Input{Snapshot: snap})
	require.True(t, report.Restorable["account"], "%+v", report.AccountIssues)
	require.Empty(t, report.RestoreLocks, "futures protection uses existing position margin")
	snap.Positions[0].Position.Generation = "reopened"
	require.False(t, Reconcile(Input{Snapshot: snap}).Restorable["account"])
}
