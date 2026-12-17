package recovery

import (
	"encoding/json"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestSpotHoldsRecoverExactPartialAndStandaloneStop(t *testing.T) {
	n := fixedpoint.FromInt64
	f := fixedpoint.MustFromString
	buyer := &models.Order{ID: "b", AccountID: "buyer", Side: models.Buy, Symbol: "BTC-USDC", Market: models.Spot, Price: n(100), Quantity: n(2), Type: models.Limit, Status: models.StatusOpen, SpotHold: &models.SpotOrderHold{Price: n(100), FeeRate: f("0.0045"), Remaining: f("200.9")}}
	stop := &models.Order{ID: "s", AccountID: "seller", Side: models.Sell, Symbol: "BTC-USDC", Market: models.Spot, StopPrice: n(100), Quantity: n(2), Type: models.Stop, Status: models.StatusOpen, SpotHold: &models.SpotOrderHold{Remaining: n(2)}}
	snap := snapshotOf(buyer, stop)
	raw, err := json.Marshal(snap.Orders)
	require.NoError(t, err)
	snap.Orders = nil
	require.NoError(t, json.Unmarshal(raw, &snap.Orders))
	remaining := f("100.45")
	post := settlement.PostState{Orders: []settlement.PostOrder{{ID: "b", Filled: n(1), Status: models.StatusPartiallyFilled, SpotHoldRemaining: &remaining}}}
	payload, err := json.Marshal(map[string]any{"post": post, "trade_ids": []string{"trade"}})
	require.NoError(t, err)
	repaired := RepairFromJournal(snap, []string{"trade"}, []Effect{{ID: "spot:fixture", State: "applied", Payload: string(payload)}})
	require.Empty(t, repaired.Issues)
	require.Equal(t, f("200.9"), snap.Orders[0].SpotHold.Remaining)
	buyerKey := risk.ReservedKey{Account: "buyer", Asset: "USDC", Market: models.Spot}
	sellerKey := risk.ReservedKey{Account: "seller", Asset: "BTC", Market: models.Spot}
	locks := map[risk.ReservedKey]fixedpoint.Fixed{buyerKey: remaining, sellerKey: n(2)}
	verify := func() Report { return Reconcile(Input{Snapshot: repaired.Snapshot, BackendLocks: locks}) }
	require.True(t, verify().Restorable["buyer"])
	require.True(t, verify().Restorable["seller"])
	locks[buyerKey] = remaining.Sub(f("0.000001"))
	require.False(t, verify().Restorable["buyer"])
	locks[buyerKey] = remaining
	locks[sellerKey] = n(1)
	repaired.Snapshot.Orders[1].SpotHold.Remaining = n(1)
	require.False(t, verify().Restorable["seller"], "a short lock cannot be proven just because the saved amount agrees")
}
