package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/require"
)

func TestE2E_FuturesOpenInterestRESTWebSocketAndRecovery(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	for _, id := range []string{"u-a", "u-b", "u-c"} {
		s.addUser(id, "100000000000")
	}
	s.migrateClientOrders()
	require.True(t, s.startEngineVerified().Verified)
	const symbol = "BTC-BI2XUSD"
	rest := func(market, symbol string) TickerResponse {
		t.Helper()
		code, body := s.engineDo(http.MethodGet, "/ticker?symbol="+symbol+"&market="+market)
		mustOK(t, "ticker", code, body)
		var resp TickerResponse
		require.NoError(t, json.Unmarshal([]byte(body), &resp))
		return resp
	}
	checkREST := func(want string) {
		t.Helper()
		s.waitFor(t, "REST open interest "+want, 8*time.Second, func() bool {
			return rest("FUTURES", symbol).OpenInterestQuantity == want
		})
	}
	place := func(acct, side, kind, qty, id string) {
		t.Helper()
		q := tradeFixtureQuery(acct, symbol, "FUTURES", side, kind, "50000", qty, id)
		q.Set("leverage", "10")
		code, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
		mustOK(t, id, code, body)
	}
	checkWS := func(want string) {
		t.Helper()
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(s.engineURL("/ws"), "http"), nil)
		require.NoError(t, err)
		defer conn.Close()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(8*time.Second)))
		for {
			var frame TickerUpdate
			require.NoError(t, conn.ReadJSON(&frame))
			if frame.Type != "TICKER" {
				continue
			}
			for _, row := range frame.Tickers {
				if row.Symbol == symbol && row.Market == "FUTURES" && row.OpenInterestQuantity == want {
					return
				}
			}
		}
	}
	checkREST("0")
	require.Empty(t, rest("SPOT", "BI2X-BI2XUSD").OpenInterestQuantity)
	place("u-a", "SELL", "LIMIT", "1.25", "oi-open-maker")
	checkREST("0") // resting order is not exposure
	place("u-b", "BUY", "IOC", "1.25", "oi-open-taker")
	s.waitJournalApplied(t, 1)
	checkREST("1.25")
	checkWS("1.25")
	place("u-c", "BUY", "LIMIT", "0.25", "oi-transfer-maker")
	place("u-b", "SELL", "IOC", "0.25", "oi-transfer-taker")
	s.waitJournalApplied(t, 2)
	checkREST("1.25")
	place("u-a", "BUY", "LIMIT", "1", "oi-reduce-maker")
	place("u-b", "SELL", "IOC", "1", "oi-reduce-taker")
	s.waitJournalApplied(t, 3)
	checkREST("0.25")
	s.killEngine()
	require.True(t, s.startEngineVerified().Verified)
	checkREST("0.25")
	place("u-a", "BUY", "LIMIT", "0.25", "oi-close-maker")
	place("u-c", "SELL", "IOC", "0.25", "oi-close-taker")
	s.waitJournalApplied(t, 4)
	checkREST("0")
	checkWS("0")
}
