package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type heldBookReservationTrap struct {
	clientorder.Store
	calls int
}

func (s *heldBookReservationTrap) Reserve(context.Context, string, string, string) (bool, clientorder.Record, error) {
	s.calls++
	return false, clientorder.Record{}, errors.New("held scope touched legacy reservation")
}

func TestFuturesV2HeldScopeLegacyHandlersStopBeforeReservation(t *testing.T) {
	const symbol = "BTC-BI2XUSD"
	const secret = "scope-boundary-fixture"
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", secret)
	scope, err := matching.NewHeldFuturesContracts([]string{symbol})
	if err != nil {
		t.Fatal(err)
	}
	reg := matching.NewRegistryWithHeldFutures(nil, nil, nil, nil, scope)
	defer reg.StopAll()
	trap := &heldBookReservationTrap{}
	d := submitDeps{reg: reg, reservations: trap}
	groups := attached.NewRegistry()
	q := url.Values{
		"account": {"lab-account"}, "market": {"FUTURES"}, "symbol": {symbol},
		"side": {"BUY"}, "type": {"LIMIT"}, "price": {"100"}, "qty": {"1"},
		"leverage": {"10"}, "marginMode": {"isolated"}, "tpPrice": {"110"},
		"clientOrderId": {"not-a-legacy-order"}, "order_id": {"already-owned"},
	}

	for _, tc := range []struct {
		path    string
		handler http.HandlerFunc
		want    int
		body    string
	}{
		{"/order", requireEngineServiceAuth(orderHandler(d)), http.StatusServiceUnavailable, matching.ErrFuturesBookHeld.Error()},
		{"/attached-order", attachedOrderHandler(d, groups), http.StatusServiceUnavailable, matching.ErrFuturesBookHeld.Error()},
		{"/cancel", requireEngineServiceAuth(cancelHandler(d)), http.StatusNotFound, "order not found"},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path+"?"+q.Encode(), nil)
		req.Header.Set("X-Engine-Secret", secret)
		rec := httptest.NewRecorder()
		tc.handler(rec, req)
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.body) {
			t.Fatalf("%s status=%d body=%s", tc.path, rec.Code, rec.Body)
		}
	}
	o := &models.Order{Market: models.Futures, Symbol: symbol, ClientOrderID: "internal-held"}
	if _, _, status, err := submitOrderPipeline(context.Background(), d, o, ""); status != http.StatusServiceUnavailable || !errors.Is(err, matching.ErrFuturesBookHeld) {
		t.Fatalf("legacy internal path status=%d err=%v", status, err)
	}
	if _, _, status, err := submitOrderPipelineUnchecked(context.Background(), d, o, ""); status != http.StatusServiceUnavailable || !errors.Is(err, matching.ErrFuturesBookHeld) {
		t.Fatalf("legacy direct path status=%d err=%v", status, err)
	}
	botReq := httptest.NewRequest(http.MethodPost, "/market-maker/replace", strings.NewReader(`{"account":"lab-desk","market":"FUTURES","symbol":"BTC-BI2XUSD"}`))
	botReq.Header.Set("X-Engine-Secret", secret)
	botRec := httptest.NewRecorder()
	requireEngineServiceAuth(marketMakerReplaceHandler(d))(botRec, botReq)
	if botRec.Code != http.StatusBadRequest || !strings.Contains(botRec.Body.String(), matching.ErrFuturesBookHeld.Error()) {
		t.Fatalf("legacy bot replacement reached held scope: status=%d body=%s", botRec.Code, botRec.Body)
	}
	if trap.calls != 0 || len(groups.GroupsFor("lab-account", symbol)) != 0 || len(reg.Engines()) != 0 {
		t.Fatalf("held scope reached legacy state: reservations=%d groups=%v engines=%v", trap.calls, groups.GroupsFor("lab-account", symbol), reg.Engines())
	}
}
