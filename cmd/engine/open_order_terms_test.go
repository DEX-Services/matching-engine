package main

import (
	"encoding/json"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func TestOpenOrderCarriesActualEditTerms(t *testing.T) {
	n := fixedpoint.FromInt64
	o := &models.Order{ID: "fixture", AccountID: "owner", Market: models.Futures, Symbol: "BTC-USDC", Side: models.Sell,
		Type: models.Stop, Price: n(92), StopPrice: n(95), Quantity: n(4), Filled: n(1), Status: models.StatusOpen,
		ReduceOnly: true, ReduceOnlyGeneration: "internal", Leverage: 7, MarginMode: models.MarginCross}
	raw, err := json.Marshal(openOrderDTO(o))
	require.NoError(t, err)
	require.JSONEq(t, `{"id":"fixture","symbol":"BTC-USDC","market":"FUTURES","side":"SELL",
 "type":"STOP","price":"92","stopPrice":"95","qty":"4","filled":"1","status":"OPEN",
 "reduceOnly":true,"leverage":7,"marginMode":"CROSS","hasProtection":false}`, string(raw))
	o.Type = models.Limit
	o.ProtectionPlan = &models.ProtectionPlan{StopLoss: n(110)}
	dto := openOrderDTO(o)
	require.Empty(t, dto.StopPrice, "an activated stop must not become another stop")
	require.True(t, dto.HasProtection)
	o.ProtectionPlan = nil
	o.AttachedParentID = "parent"
	require.True(t, openOrderDTO(o).HasProtection)
}
