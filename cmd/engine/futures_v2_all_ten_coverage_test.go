package main

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

func TestNormalMatcherAllTenPublicRoutesRemainHeld(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	stocks := []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	scope, err := matching.NewHeldFuturesContracts(stocks)
	if err != nil {
		t.Fatal(err)
	}
	reg := matching.NewRegistryWithHeldFutures(events.NewBus(), nil, nil, nil, scope.WithBI2XReadOnlyHold())
	t.Cleanup(reg.StopAll)
	runtime, err := registerStandardFuturesV2Runtime(t.Context(), reg, standardV2CandidateConfig{}, nil, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	legacy := 0
	for _, symbol := range append(stocks, standardV2BI2XContract) {
		t.Run(symbol, func(t *testing.T) {
			q := dispatchParams("synthetic-account", "synthetic-order")
			q.Set("symbol", symbol)
			for _, op := range []futuresV2Operation{futuresV2Place, futuresV2Cancel, futuresV2Status} {
				rec := dispatchHTTP(runtime.dispatch, op, q.Encode(), true, &legacy)
				if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("route %d returned %d (%s), not the unavailable held state", op, rec.Code, rec.Body.String())
				}
			}
		})
	}
	if legacy != 0 {
		t.Fatalf("a held Futures route reached legacy: %d calls", legacy)
	}
	for _, op := range []futuresV2Operation{futuresV2Place, futuresV2Cancel, futuresV2Status} {
		q := url.Values{"symbol": {standardV2BI2XContract}, "market": {string(models.Spot)}}
		rec := dispatchHTTP(runtime.dispatch, op, q.Encode(), true, &legacy)
		if rec.Code != http.StatusTeapot {
			t.Fatalf("ordinary Spot did not reach the legacy handler: %d", rec.Code)
		}
	}
	if legacy != 3 {
		t.Fatalf("expected only the three Spot operations; got %d legacy calls", legacy)
	}
}

func TestStandardFuturesParserRejectsUnsupportedTradingFeatures(t *testing.T) {
	for _, tc := range []struct{ name, field, value string }{
		{"Market", "type", "MARKET"}, {"Cross", "marginMode", "cross"},
		{"IOC", "type", "IOC"}, {"FOK", "type", "FOK"},
		{"PostOnly", "postOnly", "true"}, {"TakeProfit", "tpPrice", "110"}, {"StopLoss", "slPrice", "90"},
		{"ExplicitTIF", "timeInForce", "GTC"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := dispatchParams("synthetic-account", "synthetic-order")
			if _, ok := parseFuturesV2Request(futuresV2Place, q); !ok {
				t.Fatal("control Limit Isolated order did not parse")
			}
			q.Set(tc.field, tc.value)
			if _, ok := parseFuturesV2Request(futuresV2Place, q); ok {
				t.Fatal("unsupported product terms parsed")
			}
		})
	}
}
