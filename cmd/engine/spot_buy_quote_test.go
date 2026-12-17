package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestSpotBuyQuoteCalculatedFromAskFullBalance(t *testing.T) {
	f := fixedpoint.MustFromString
	cfg := &config.SymbolConfig{TickSize: f("0.001"), LotSize: f("0.00001"), MaxQuantity: f("1000000"), MinNotional: f("1")}
	q, err := buildSpotBuyQuote(f("22.284"), f("1299.424366"), f("50"), cfg, f("0"), f("0.0015"))
	require.NoError(t, err)
	require.Equal(t, "22.284", q.BestAsk)
	require.Equal(t, "22.395", q.MaxPrice)
	require.Equal(t, "57.93606", q.Qty)
	require.Equal(t, "1299.42428", q.Reserved)
	require.Equal(t, "1.93657", q.Fee)
	require.LessOrEqual(t, f(q.Reserved), f(q.MaxSpend))
	o := &models.Order{Market: models.Spot, Side: models.Buy, Type: models.IOC, Price: f(q.MaxPrice),
		Quantity: f(q.Qty).Add(cfg.LotSize), SpotHold: &models.SpotOrderHold{FeeRate: f("0.0015")}}
	next, ok := guardedSpotBuyHold(o)
	require.True(t, ok)
	require.Greater(t, next, f(q.MaxSpend))
	require.Less(t, f(q.Qty), f("57.99744"), "old mark-price quantity must not be accepted at the ask cap")
}

func TestSpotGuardRejectsMovedAskAndReplaysWithoutResizing(t *testing.T) {
	d, eng := spotHoldFixture(t)
	d.reservations = clientorder.NewMemoryStore()
	f := fixedpoint.MustFromString
	d.spotFeeSnapshot = func() (settlement.SpotFeeRates, error) {
		return func(string) (fixedpoint.Fixed, fixedpoint.Fixed) { return 0, f("0.0045") }, nil
	}
	submitHeld(t, d, heldSpotOrder("seller-high", models.Sell, models.Limit, 101, 10, 0))
	makeBuy := func() *models.Order {
		o := heldSpotOrder("protected", models.Buy, models.Market, 0, 9, 0)
		o.ClientOrderID = "spot-cap-existing"
		o.SpotMaxPrice = "100.5"
		o.SpotMaxSpend = "1000"
		return o
	}
	o := makeBuy()
	actual, b := submitOrderReplayable(context.Background(), d, o, "50", orderRenderer(o))
	require.Equal(t, http.StatusBadRequest, actual, string(b))
	require.JSONEq(t, `{"code":"order_rejected","error":"The best ask moved above your Spot price limit. Review the new quote."}`, string(b))
	require.Equal(t, f("1000"), d.ledger.Available("buyer", models.Spot, "BI2XUSD"))
	require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Zero(t, d.ledger.Balance("buyer", models.Spot, "BI2X"))
	for _, resting := range eng.AllOrders() {
		require.NotEqual(t, "buyer", resting.AccountID)
	}
	require.False(t, eng.IsHalted())
	status, _ := cancelHTTP(t, d, "seller-high", "seller")
	require.Equal(t, http.StatusOK, status)
	submitHeld(t, d, heldSpotOrder("seller-low", models.Sell, models.Limit, 100, 10, 0))
	retry := makeBuy()
	actual, replayed := submitOrderReplayable(context.Background(), d, retry, "50", orderRenderer(retry))
	require.Equal(t, http.StatusBadRequest, actual)
	require.Equal(t, b, replayed, "an identical retry must not newly price the order")
	modified := makeBuy()
	modified.SpotMaxSpend = "999"
	actual, replayed = submitOrderReplayable(context.Background(), d, modified, "50", orderRenderer(modified))
	require.Equal(t, http.StatusConflict, actual)
	require.Contains(t, string(replayed), CodeClientOrderConflict)
	tooSmall := makeBuy()
	tooSmall.ClientOrderID = "new-capped"
	tooSmall.SpotMaxSpend = "800"
	actual, replayed = submitOrderReplayable(context.Background(), d, tooSmall, "50", orderRenderer(tooSmall))
	require.Equal(t, http.StatusBadRequest, actual)
	require.Contains(t, string(replayed), CodeOrderRejected)
	require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	var parsed map[string]string
	require.NoError(t, json.Unmarshal(replayed, &parsed))
	require.Contains(t, parsed["error"], "exceeds your maximum Spot spend")
}
