package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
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

func TestAttachedSpotPartialTakeProfitKeepsStopForRemainder(t *testing.T) {
	d, token := fundedSpotBook(t, clientorder.NewMemoryStore(), 2, 100, 1000)
	defer d.reg.StopAll()
	taker := "taker-" + token
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture")
	h := attachedOrderHandler(d, attached.NewRegistry())
	q := takerQuery(taker, "partial-protection", "2", "MARKET")
	q.Set("tpPrice", "110")
	q.Set("slStopPrice", "90")
	req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", "fixture")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var res AttachedOrderResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	require.NotEmpty(t, res.TakeProfitID)
	require.NotEmpty(t, res.StopLossID)

	n := fixedpoint.FromInt64
	for _, bidder := range []string{"tp-buyer", "sl-buyer"} {
		require.NoError(t, d.ledger.Deposit(bidder, models.Spot, "BI2XUSD", n(1000)))
	}
	placeBid := func(user string, price int64) {
		t.Helper()
		_, _, _, err := submitOrderPipeline(context.Background(), d, &models.Order{
			ID: user, AccountID: user, Symbol: realFillSymbol, Market: models.Spot, Side: models.Buy,
			Price: n(price), Quantity: n(1), Type: models.Limit,
		}, "")
		require.NoError(t, err)
	}

	placeBid("tp-buyer", 110)
	stop, open, err := d.reg.OrderByID(realFillSymbol, models.Spot, res.StopLossID)
	require.NoError(t, err)
	require.True(t, open)
	require.Equal(t, n(1), stop.RemainingQty())
	require.Equal(t, n(1), d.ledger.Reserved(taker, models.Spot, "BI2X"))
	placeBid("sl-buyer", 90)
	eng, err := d.reg.Get(realFillSymbol, models.Spot)
	require.NoError(t, err)
	trades := eng.CheckMarkPriceTriggers(n(90))
	require.Len(t, trades, 1)
	require.Equal(t, n(1), trades[0].Quantity)
	_, exists := eng.OrderByID(res.TakeProfitID)
	require.False(t, exists)
	require.True(t, d.ledger.Balance(taker, models.Spot, "BI2X").IsZero())
	require.True(t, d.ledger.Reserved(taker, models.Spot, "BI2X").IsZero())
	require.False(t, eng.IsHalted())
}

func TestNativeSpotProtectionFinalCancelReleasesSharedLockOnce(t *testing.T) {
	d, token := fundedSpotBook(t, clientorder.NewMemoryStore(), 2, 100, 1000)
	defer d.reg.StopAll()
	taker := "taker-" + token
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture")
	q := takerQuery(taker, "cancel-protection", "2", "MARKET")
	q.Set("tpPrice", "110")
	q.Set("slStopPrice", "90")
	req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", "fixture")
	rec := httptest.NewRecorder()
	attachedOrderHandler(d, attached.NewRegistry()).ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var res AttachedOrderResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	n := fixedpoint.FromInt64
	// Retain another independent reservation to detect over-release.
	require.NoError(t, d.ledger.Deposit(taker, models.Spot, "BI2X", n(3)))
	require.NoError(t, d.ledger.Reserve(taker, models.Spot, "BI2X", n(3)))
	tp, err := d.reg.Cancel(realFillSymbol, models.Spot, res.TakeProfitID)
	require.NoError(t, err)
	require.True(t, tp.SharedProtectionRelease.IsZero())
	require.Equal(t, n(5), d.ledger.Reserved(taker, models.Spot, "BI2X"))
	sl, err := d.reg.Cancel(realFillSymbol, models.Spot, res.StopLossID)
	require.NoError(t, err)
	require.Equal(t, n(2), sl.SharedProtectionRelease)
	require.Equal(t, n(3), d.ledger.Reserved(taker, models.Spot, "BI2X"))
	_, err = d.reg.Cancel(realFillSymbol, models.Spot, res.StopLossID)
	require.Error(t, err)
	require.Equal(t, n(3), d.ledger.Reserved(taker, models.Spot, "BI2X"))
}

func TestAttachedRestingParentArmsEachLaterFillAfterRestore(t *testing.T) {
	d, token := fundedSpotBook(t, clientorder.NewMemoryStore(), 1, 120, 1000)
	defer d.bus.Close()
	taker := "taker-" + token
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture")
	groups := attached.NewRegistry()
	q := takerQuery(taker, "resting-protection", "3", "LIMIT")
	q.Set("price", "100")
	q.Set("tpPrice", "110")
	q.Set("slStopPrice", "90")
	req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", "fixture")
	rec := httptest.NewRecorder()
	attachedOrderHandler(d, groups).ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var res AttachedOrderResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
	require.Equal(t, "0", res.Filled)
	require.Empty(t, res.TakeProfitID)
	require.Empty(t, res.StopLossID)
	require.True(t, res.ProtectionPending)
	require.Empty(t, groups.GroupsFor(taker, realFillSymbol))

	// Reload the exact resting orders through the saved JSON shape, then
	// keep the listener wired while transactions arrive on the new engine.
	old, err := d.reg.Get(realFillSymbol, models.Spot)
	require.NoError(t, err)
	data, err := json.Marshal(old.AllOrders())
	require.NoError(t, err)
	d.reg.StopAll()
	var saved []*models.Order
	require.NoError(t, json.Unmarshal(data, &saved))
	spot := settlement.NewSpotSettlement(d.ledger, d.backend, nil)
	d.reg = matching.NewRegistry(d.bus, func(string, models.MarketType) matching.SettlementHandler { return spot }, d.checker.Release, nil)
	defer d.reg.StopAll()
	restored, err := d.reg.Register(realFillSymbol, models.Spot)
	require.NoError(t, err)
	require.NoError(t, restored.Restore(saved))
	listener := attached.NewListener(groups, d.reg, d.reg, d.futuresSettlement, &spotPositionSizer{ledger: d.ledger})
	listener.ParentFill = lateAttachedParentFill(d, groups)
	ch := d.bus.Subscribe(100)
	go listener.Run(ch)
	n := fixedpoint.FromInt64
	require.NoError(t, d.ledger.Deposit("later-seller", models.Spot, "BI2X", n(3)))
	for i, size := range []int64{1, 2} {
		_, trades, _, err := submitOrderPipeline(context.Background(), d, &models.Order{
			ID: "late-" + n(int64(i)).String(), AccountID: "later-seller", Symbol: realFillSymbol,
			Market: models.Spot, Side: models.Sell, Type: models.Market, Quantity: n(size),
		}, "")
		require.NoError(t, err)
		require.Len(t, trades, 1)
		require.Eventually(t, func() bool {
			linked := 0
			for _, o := range restored.AllOrders() {
				if o.AttachedParentID == res.OrderID {
					linked++
				}
			}
			return linked == (i+1)*2
		}, 2*time.Second, 10*time.Millisecond)
	}
	require.Equal(t, n(3), d.ledger.Reserved(taker, models.Spot, "BI2X"))
	var tpTotal, slTotal fixedpoint.Fixed
	for _, o := range restored.AllOrders() {
		if o.AttachedParentID != res.OrderID {
			continue
		}
		if o.GroupRole == "TP" {
			tpTotal = tpTotal.Add(o.RemainingQty())
		} else {
			slTotal = slTotal.Add(o.RemainingQty())
		}
	}
	require.Equal(t, n(3), tpTotal)
	require.Equal(t, n(3), slTotal)
}
