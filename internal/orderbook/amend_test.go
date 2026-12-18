package orderbook

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestAmendPassivePrioritySurvivesRestore(t *testing.T) {
	n := fixedpoint.FromInt64
	b := New("BI2X-BI2XUSD", models.Spot)
	order := func(id string, created time.Time) *models.Order {
		return &models.Order{ID: id, AccountID: id, Symbol: "BI2X-BI2XUSD", Market: models.Spot, Side: models.Sell, Type: models.Limit,
			Price: n(13), Quantity: n(4), Status: models.StatusPending, CreatedAt: created, SpotHold: &models.SpotOrderHold{Price: n(13), Remaining: n(4)}}
	}
	now := time.Now().Add(-time.Minute)
	first, second := order("first", now), order("second", now.Add(time.Second))
	for _, o := range []*models.Order{first, second} {
		_, _, err := b.Submit(o)
		require.NoError(t, err)
	}
	reserve := func(old, next *models.Order) error { next.SpotHold.Remaining = next.RemainingQty(); return nil }
	reduced, changed, err := b.AmendPassive(PassiveAmend{Account: "first", OrderID: "first", Version: first.UpdatedAt, Price: n(13), Remaining: n(3)}, reserve)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "first", b.asks[n(13)].Front().ID)
	resized, changed, err := b.AmendPassive(PassiveAmend{Account: "first", OrderID: "first", Version: reduced.UpdatedAt, Price: n(13), Remaining: n(5)}, reserve)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, "second", b.asks[n(13)].Front().ID)
	require.Equal(t, now, resized.CreatedAt)
	require.False(t, resized.PriorityAt.IsZero())
	// Round-trip precisely what durable order state stores before restoring.
	payload, err := json.Marshal(b.AllOrders())
	require.NoError(t, err)
	var snapshot []*models.Order
	require.NoError(t, json.Unmarshal(payload, &snapshot))
	restored := New("BI2X-BI2XUSD", models.Spot)
	require.NoError(t, restored.Restore(snapshot))
	require.Equal(t, "second", restored.asks[n(13)].Front().ID)
	o, ok := restored.OrderByID("first")
	require.True(t, ok)
	require.Equal(t, n(5), o.Quantity)
	require.True(t, now.Equal(o.CreatedAt))
}
