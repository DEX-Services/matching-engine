package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestAttachedResponseOmitsUnconfirmedLeg(t *testing.T) {
	entry := &models.Order{ID: "parent", Status: models.StatusFilled}
	group := &attached.Group{ID: "group", TakeProfit: &attached.Leg{ID: "active", Active: true}, StopLoss: &attached.Leg{ID: "unplaced"}}
	status, body := attachedRender(entry, entry, nil, group, http.StatusOK, nil, nil)
	require.Equal(t, http.StatusOK, status)
	var response AttachedOrderResponse
	require.NoError(t, json.Unmarshal(body, &response))
	require.Equal(t, "parent", response.OrderID)
	require.Equal(t, "active", response.TakeProfitID)
	require.Empty(t, response.StopLossID)
	require.NotContains(t, string(body), "unplaced")
}
