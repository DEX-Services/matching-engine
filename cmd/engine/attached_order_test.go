package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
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

func TestAttachedTargetsAreCheckedBeforeMatching(t *testing.T) {
	d, token := fundedSpotBook(t, clientorder.NewMemoryStore(), 3, 100, 1000)
	defer d.reg.StopAll()
	taker := "taker-" + token
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture")
	h := attachedOrderHandler(d, attached.NewRegistry())
	for _, item := range []struct{ key, value, message string }{
		{"tpPrice", "99", "above"},
		{"tpPrice", "100", "above"},
		{"slStopPrice", "101", "below"},
		{"slStopPrice", "invalid", "positive"},
		{"tpPrice", "", "positive"},
	} {
		q := takerQuery(taker, "test-"+item.key+"-"+item.value, "1", "MARKET")
		q.Set(item.key, item.value)
		req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
		req.Header.Set("X-Engine-Secret", "fixture")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), item.message)
	}
	require.Equal(t, fixedpoint.Zero, d.ledger.Balance(taker, models.Spot, "BI2X"))
	require.Equal(t, fixedpoint.FromInt64(1000), d.ledger.Balance(taker, models.Spot, "BI2XUSD"))
	require.True(t, d.ledger.Reserved(taker, models.Spot, "BI2XUSD").IsZero())
}

func TestAttachedMarketRetryReplaysEvenWhenTheEntryQuoteIsGone(t *testing.T) {
	d, token := fundedSpotBook(t, clientorder.NewMemoryStore(), 1, 100, 1000)
	defer d.reg.StopAll()
	taker := "taker-" + token
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture")
	groupRegistry := attached.NewRegistry()
	h := attachedOrderHandler(d, groupRegistry)
	q := takerQuery(taker, "stable-protected-id", "1", "MARKET")
	q.Set("slStopPrice", "90")
	send := func(q url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
		req.Header.Set("X-Engine-Secret", "fixture")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	first, second := send(q), send(q)
	require.Equal(t, http.StatusOK, first.Code, first.Body.String())
	require.Equal(t, first.Code, second.Code)
	require.Equal(t, first.Body.String(), second.Body.String())
	require.Len(t, groupRegistry.GroupsFor(taker, realFillSymbol), 1)
	require.Equal(t, fixedpoint.FromInt64(1), d.ledger.Balance(taker, models.Spot, "BI2X"))

	q.Set("slStopPrice", "80")
	conflicting := send(q)
	require.Equal(t, http.StatusConflict, conflicting.Code)
	require.Contains(t, conflicting.Body.String(), CodeClientOrderConflict)
}

func TestAttachedShortProtectionTargetDirections(t *testing.T) {
	n := fixedpoint.FromInt64
	require.NoError(t, validateProtectionTargets(models.Sell, n(100), n(90), n(110)))
	require.ErrorContains(t, validateProtectionTargets(models.Sell, n(100), n(110), n(120)), "below")
	require.ErrorContains(t, validateProtectionTargets(models.Sell, n(100), n(90), n(90)), "above")
}
