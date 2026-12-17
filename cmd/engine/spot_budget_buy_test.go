package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func spotBudgetFixture(t *testing.T, rate string) (submitDeps, *matching.Engine) {
	t.Helper()
	d, e := spotHoldFixture(t)
	f := fixedpoint.MustFromString
	d.symbolRegistry = config.NewInMemoryRegistry(&config.SymbolConfig{Symbol: realFillSymbol, Market: models.Spot,
		TickSize: f("0.01"), LotSize: f("0.01"), MaxQuantity: f("100"), MinNotional: f("1")})
	d.reservations = clientorder.NewMemoryStore()
	// The in-flight fee snapshot for settlement proposes the original
	// fixture's 0.45%; the budget must use the pinned account's taker rate.
	d.spotFeeSnapshot = func() (settlement.SpotFeeRates, error) {
		return func(account string) (fixedpoint.Fixed, fixedpoint.Fixed) {
			if account == "buyer" {
				return 0, f(rate)
			}
			return 0, f("0.009")
		}, nil
	}
	return d, e
}

func quoteBudgetHTTP(t *testing.T, d submitDeps, budget string) (int, map[string]string) {
	t.Helper()
	q := url.Values{"symbol": {realFillSymbol}, "account": {"buyer"}, "maxSpend": {budget}}
	r := httptest.NewRequest(http.MethodGet, "/spot-budget-buy-quote?"+q.Encode(), nil)
	w := httptest.NewRecorder()
	spotBudgetQuoteHandler(d)(w, r)
	var resp map[string]string
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	}
	return w.Code, resp
}

func buyBudgetHTTP(t *testing.T, d submitDeps, id, budget string) (int, string) {
	t.Helper()
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture-only")
	q := url.Values{"symbol": {realFillSymbol}, "account": {"buyer"}, "spotQuoteBudget": {budget}, "clientOrderId": {id}}
	r := httptest.NewRequest(http.MethodPost, "/spot-budget-buy?"+q.Encode(), nil)
	r.Header.Set("X-Engine-Secret", "fixture-only")
	w := httptest.NewRecorder()
	requireEngineServiceAuth(spotBudgetOrderHandler(d))(w, r)
	return w.Code, w.Body.String()
}

func TestSpotBudgetBuyUpwardRepriceAndWalletMath(t *testing.T) {
	d, eng := spotBudgetFixture(t, "0.0015")
	f := fixedpoint.MustFromString
	submitHeld(t, d, heldSpotOrder("preserve-buyer-bid", models.Buy, models.Limit, 10, 1, 0))
	hold := d.ledger.Reserved("buyer", models.Spot, "BI2XUSD")
	budget := (f("1000") - hold).String()
	require.NoError(t, d.ledger.Deposit("seller", models.Spot, "BI2X", f("15")))
	submitHeld(t, d, heldSpotOrder("cheap-quote", models.Sell, models.Limit, 20, 25, 0))
	code, estimate := quoteBudgetHTTP(t, d, budget)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "budget", estimate["mode"])
	require.Equal(t, "25", estimate["qty"])
	require.Equal(t, "500.75", estimate["reserved"])
	require.NotContains(t, estimate, "maxPrice")
	code, _ = cancelHTTP(t, d, "cheap-quote", "seller")
	require.Equal(t, http.StatusOK, code)
	submitHeld(t, d, heldSpotOrder("ask-a", models.Sell, models.Limit, 30, 3, 0))
	submitHeld(t, d, heldSpotOrder("ask-b", models.Sell, models.Limit, 100, 22, 0))

	code, body := buyBudgetHTTP(t, d, "budget-rises", budget)
	require.Equal(t, http.StatusOK, code, body)
	var response OrderResponse
	require.NoError(t, json.Unmarshal([]byte(body), &response))
	// 3 @ 30 + 8.98 @ 100 is 988 principal, 1.482 discounted fee.
	require.Equal(t, "11.98", response.Filled)
	require.Equal(t, string(models.StatusFilled), response.Status)
	require.Equal(t, 2, response.Trades)
	require.Equal(t, f("10.518"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, hold, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, f("11.98"), d.ledger.Balance("buyer", models.Spot, "BI2X"))
	require.Equal(t, f("986.518"), d.ledger.Balance("seller", models.Spot, "BI2XUSD"))
	require.False(t, eng.IsHalted())
	code, replay := buyBudgetHTTP(t, d, "budget-rises", budget)
	require.Equal(t, http.StatusOK, code, replay)
	require.Equal(t, body, replay)
	code, conflict := buyBudgetHTTP(t, d, "budget-rises", "988")
	require.Equal(t, http.StatusConflict, code, conflict)
	require.Contains(t, conflict, CodeClientOrderConflict)
	require.Equal(t, f("11.98"), d.ledger.Balance("buyer", models.Spot, "BI2X"))
}

func TestSpotBudgetBuyZeroFeeLiquidityAndRejections(t *testing.T) {
	d, eng := spotBudgetFixture(t, "0")
	f := fixedpoint.MustFromString
	code, body := buyBudgetHTTP(t, d, "budget-empty", "1000")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Contains(t, body, CodeOrderRejected)
	submitHeld(t, d, heldSpotOrder("seller-cheap", models.Sell, models.Limit, 7, 3, 0))
	code, replay := buyBudgetHTTP(t, d, "budget-empty", "1000")
	require.Equal(t, http.StatusBadRequest, code, replay)
	require.Equal(t, body, replay)
	code, body = buyBudgetHTTP(t, d, "budget-insufficient", "1000.000001")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Contains(t, body, "Insufficient available")
	code, body = buyBudgetHTTP(t, d, "budget-minimum", "0.999999")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Contains(t, body, CodeOrderRejected)
	require.Zero(t, d.ledger.Balance("buyer", models.Spot, "BI2X"))
	code, estimate := quoteBudgetHTTP(t, d, "1000.00000001")
	require.Equal(t, http.StatusBadRequest, code, estimate)
	code, estimate = quoteBudgetHTTP(t, d, "1000")
	require.Equal(t, http.StatusOK, code, estimate)
	require.Equal(t, "0", estimate["fee"])
	require.Equal(t, "21", estimate["reserved"])
	code, body = buyBudgetHTTP(t, d, "budget-partial-liquidity", "1000")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"filled":"3"`)
	require.Equal(t, f("979"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Empty(t, eng.AllOrders())
}

func TestSpotBudgetBuyOldFixedRouteCannotInterpretBudget(t *testing.T) {
	d, _ := spotBudgetFixture(t, "0")
	submitHeld(t, d, heldSpotOrder("seller", models.Sell, models.Limit, 50, 3, 0))
	code, body := orderHTTP(t, d, url.Values{
		"account": {"buyer"}, "symbol": {realFillSymbol}, "market": {"SPOT"}, "side": {"BUY"}, "type": {"MARKET"},
		"qty": {"0"}, "spotQuoteBudget": {"1000"}, "clientOrderId": {"legacy-fails-closed"},
	})
	require.Equal(t, http.StatusBadRequest, code, string(body))
	require.Zero(t, d.ledger.Balance("buyer", models.Spot, "BI2X"))
}

func TestSpotBudgetBuyFallingPriceBuysMoreWithoutResting(t *testing.T) {
	d, eng := spotBudgetFixture(t, "0")
	f := fixedpoint.MustFromString
	submitHeld(t, d, heldSpotOrder("high", models.Sell, models.Limit, 100, 10, 0))
	code, q := quoteBudgetHTTP(t, d, "200")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "2", q["qty"])
	code, _ = cancelHTTP(t, d, "high", "seller")
	require.Equal(t, http.StatusOK, code)
	submitHeld(t, d, heldSpotOrder("better", models.Sell, models.Limit, 49, 10, 0))
	code, body := buyBudgetHTTP(t, d, "budget-falls", "200")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"filled":"4.08"`)
	require.Equal(t, f("800.08"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Zero(t, d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Len(t, eng.AllOrders(), 1)
}
