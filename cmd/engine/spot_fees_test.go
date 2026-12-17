package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestSpotFeeQuoteAndExecutionWithAdminChanges(t *testing.T) {
	n, f := fixedpoint.FromInt64, fixedpoint.MustFromString
	var maker, taker fixedpoint.Fixed
	unavailable := false
	snap := func() (settlement.SpotFeeRates, error) {
		if unavailable {
			return nil, settlement.ErrSpotFeesUnavailable
		}
		m, k := maker, taker
		return func(account string) (fixedpoint.Fixed, fixedpoint.Fixed) {
			if account == "buyer" {
				return m.Mul(f("0.8")), k.Mul(f("0.8"))
			}
			return m, k
		}, nil
	}
	d := newTestSubmitDeps(events.NewBus())
	d.spotFeeSnapshot = snap
	spot := settlement.NewSpotSettlement(d.ledger, d.backend, nil)
	spot.SetFeeSnapshot(snap)
	d.reg = matching.NewRegistry(d.bus, func(string, models.MarketType) matching.SettlementHandler { return spot }, d.checker.Release, nil)
	eng, err := d.reg.Register(realFillSymbol, models.Spot)
	require.NoError(t, err)
	t.Cleanup(d.reg.StopAll)
	require.NoError(t, d.ledger.Deposit("buyer", models.Spot, "BI2XUSD", n(1000)))
	require.NoError(t, d.ledger.Deposit("seller", models.Spot, "BI2X", n(10)))
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "spot-fee-quote-test")
	handler := requireEngineServiceAuth(spotFeesHandler(snap))
	quote := func(account, secret string) (*httptest.ResponseRecorder, map[string]string) {
		req := httptest.NewRequest(http.MethodGet, "/spot-fees?account="+account, nil)
		req.Header.Set("X-Engine-Secret", secret)
		rec := httptest.NewRecorder()
		handler(rec, req)
		var result map[string]string
		if rec.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &result))
		}
		return rec, result
	}
	w, _ := quote("buyer", "")
	require.NotEqual(t, http.StatusOK, w.Code)
	w, rates := quote("buyer", "spot-fee-quote-test")
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "private, no-store", w.Header().Get("Cache-Control"))
	require.Equal(t, map[string]string{"makerRate": "0", "takerRate": "0"}, rates)
	// Two resting buys initially only need principal at configured zero fees.
	submitHeld(t, d, heldSpotOrder("neighbor", models.Buy, models.Limit, 50, 1, 0))
	submitHeld(t, d, heldSpotOrder("old", models.Buy, models.Limit, 100, 1, 0))
	require.Equal(t, n(150), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	// A higher current maker fee cannot consume more than the old order held.
	maker, taker = f("0.002"), f("0.004")
	w, rates = quote("buyer", "spot-fee-quote-test")
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, map[string]string{"makerRate": "0.0016", "takerRate": "0.0032"}, rates)
	_, rates = quote("seller", "spot-fee-quote-test")
	require.Equal(t, map[string]string{"makerRate": "0.002", "takerRate": "0.004"}, rates)
	ask := submitHeld(t, d, heldSpotOrder("ask", models.Sell, models.Limit, 100, 1, 0))
	require.Zero(t, ask.Filled)
	require.Equal(t, n(50), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, n(1000), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, n(10), d.ledger.Balance("seller", models.Spot, "BI2X"))
	require.False(t, eng.IsHalted())
	// A new matching buy pays the exact taker rate returned by the private quote.
	_, fills, status, err := submitOrderPipeline(context.Background(), d, heldSpotOrder("current", models.Buy, models.Limit, 100, 1, 0), "")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)
	require.Len(t, fills, 1)
	require.Equal(t, f("0.32"), fills[0].TakerFeePaid)
	require.Equal(t, f("0.20"), fills[0].MakerFeePaid)
	require.Equal(t, f("899.68"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, f("99.80"), d.ledger.Balance("seller", models.Spot, "BI2XUSD"))
	require.Equal(t, n(50), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	unavailable = true
	w, _ = quote("buyer", "spot-fee-quote-test")
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	_, _, status, err = submitOrderPipeline(context.Background(), d, heldSpotOrder("no-rate", models.Buy, models.Limit, 100, 1, 0), "")
	require.ErrorIs(t, err, settlement.ErrSpotFeesUnavailable)
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, n(50), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
}
