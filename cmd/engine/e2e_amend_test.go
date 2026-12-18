package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestE2E_AmendSpotSameIDSurvivesEngineRestart(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	require.True(t, s.startEngineVerified().Verified)
	place := func(account, side, kind, price, qty, client string) {
		t.Helper()
		q := tradeFixtureQuery(account, e2eSpotSymbol, "SPOT", side, kind, price, qty, client)
		status, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
		mustOK(t, "fixture order", status, body)
	}
	place("u-a", "SELL", "LIMIT", "12.48", "4", "amend-e2e-seller")
	place("u-b", "BUY", "IOC", "12.48", "1", "amend-e2e-partial-fill")
	s.waitJournalApplied(t, 1)
	orders := func() []OpenOrderDTO {
		t.Helper()
		status, body := s.engineDo(http.MethodGet, "/orders?account=u-a")
		mustOK(t, "open orders", status, body)
		var out OrdersResponse
		require.NoError(t, json.Unmarshal([]byte(body), &out))
		return out.Orders
	}
	amend := func(order OpenOrderDTO, price, size string) (int, []byte) {
		t.Helper()
		payload, err := json.Marshal(map[string]string{"symbol": order.Symbol, "market": order.Market, "orderId": order.ID,
			"version": order.AmendVersion, "price": price, "remaining": size})
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, "http://"+s.beAddr+"/trade/amend", bytes.NewReader(payload))
		require.NoError(t, err)
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"uid": "u-a", "addr": "0xu-a", "exp": time.Now().Add(time.Minute).Unix()})
		signed, err := token.SignedString([]byte("e2e-jwt"))
		require.NoError(t, err)
		req.AddCookie(&http.Cookie{Name: "dex_session", Value: signed})
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, body
	}
	before := orders()
	require.Len(t, before, 1)
	require.NotEmpty(t, before[0].AmendVersion)
	require.Equal(t, "1", before[0].Filled)
	require.Equal(t, "3000000", s.spotRow("u-a")[3])
	status, body := amend(before[0], "12.47", "5")
	require.Equal(t, 200, status, string(body))
	var changed OpenOrderDTO
	require.NoError(t, json.Unmarshal(body, &changed))
	require.Equal(t, before[0].ID, changed.ID)
	require.Equal(t, "12.47", changed.Price)
	require.Equal(t, "6", changed.Qty)
	require.Equal(t, "1", changed.Filled)
	require.Equal(t, "PARTIALLY_FILLED", changed.Status)
	require.Equal(t, "5000000", s.spotRow("u-a")[3])
	status, body = amend(before[0], "12.46", "6")
	require.Equal(t, 409, status, string(body))

	s.killEngine()
	state := s.startEngineVerified()
	require.True(t, state.Verified, "%+v", state.Detail)
	require.Equal(t, []OpenOrderDTO{changed}, orders())
	require.Equal(t, "5000000", s.spotRow("u-a")[3])
	status, body = amend(changed, "12.46", "2")
	require.Equal(t, 200, status, string(body))
	current := orders()
	require.Len(t, current, 1)
	require.Equal(t, changed.ID, current[0].ID)
	require.Equal(t, "12.46", current[0].Price)
	require.Equal(t, "3", current[0].Qty)
	require.Equal(t, "1", current[0].Filled)
	require.Equal(t, "2000000", s.spotRow("u-a")[3])
	var effects int
	require.NoError(t, s.direct.QueryRow(context.Background(), `SELECT count(*) FROM internal_idempotency_keys WHERE endpoint='/internal/balance/amend-reservation'`).Scan(&effects))
	require.Equal(t, 2, effects)

	// Simulate process loss precisely after the real wallet commits an
	// increase and before the engine receives its acknowledgement. The
	// fault proxy returns neither the initial reply nor its retry.
	var killOnce sync.Once
	killed := make(chan struct{})
	s.fault.dropAck = func(path string) bool { return path == "/internal/balance/amend-reservation" }
	s.fault.afterDrop = func() { killOnce.Do(func() { s.killEngine(); close(killed) }) }
	status, body = amend(current[0], "12.45", "3")
	require.NotEqual(t, 200, status, string(body))
	select {
	case <-killed:
	case <-time.After(10 * time.Second):
		t.Fatal("wallet did not commit and lose its acknowledgement in the fixture")
	}
	// The existing durable order is not cancelled or duplicated. Startup
	// keeps the account fenced until an operator reconciles the mismatch.
	require.Equal(t, "3000000", s.spotRow("u-a")[3])
	restarted := s.startEngineVerified()
	require.Contains(t, restarted.Detail.HeldAccounts, "u-a")
	require.Empty(t, orders(), "an unproven order/hold must not become executable")
	status, body = amend(current[0], "12.45", "3")
	require.Equal(t, 409, status, string(body))
	var price, quantity string
	require.NoError(t, s.direct.QueryRow(context.Background(),
		`SELECT order_json->>'price', order_json->>'quantity' FROM engine_state_orders WHERE order_id=$1 AND open`,
		current[0].ID).Scan(&price, &quantity))
	require.Equal(t, "12.46", price)
	require.Equal(t, "3", quantity)
	require.NoError(t, s.direct.QueryRow(context.Background(), `SELECT count(*) FROM internal_idempotency_keys WHERE endpoint='/internal/balance/amend-reservation'`).Scan(&effects))
	require.Equal(t, 3, effects, "the unacknowledged delta is applied at most once")
}
