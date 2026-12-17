package recovery

import (
	"encoding/json"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
	"github.com/stretchr/testify/require"
)

func TestReduceOnlyJournalRepairDoesNotRestoreCancelledSurplus(t *testing.T) {
	liveBeforeFill := &models.Order{ID: "close", Market: models.Futures, ReduceOnly: true,
		Quantity: fixedpoint.FromInt64(2), Status: models.StatusOpen}
	payload, err := json.Marshal(struct {
		TradeIDs []string              `json:"trade_ids"`
		Post     *settlement.PostState `json:"post"`
	}{TradeIDs: []string{"close-fill"}, Post: &settlement.PostState{Orders: []settlement.PostOrder{
		{ID: "close", Filled: fixedpoint.FromInt64(1), Status: models.StatusCancelled},
	}}})
	require.NoError(t, err)
	report := RepairFromJournal(statestore.Snapshot{Orders: []*models.Order{liveBeforeFill}}, []string{"close-fill"}, []Effect{
		{ID: "effect", State: "applied", Payload: string(payload)},
	})
	require.Empty(t, report.Issues)
	require.Empty(t, report.Snapshot.Orders)
	require.Equal(t, []orderbook.OrderState{{ID: "close"}}, report.Orders)
	require.Equal(t, []string{"close-fill"}, report.TradeIDs)
	require.Equal(t, models.StatusOpen, liveBeforeFill.Status, "the raw input snapshot is unchanged")
}
