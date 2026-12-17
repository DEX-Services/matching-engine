package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

// TestE2E_SpotBudgetGatewayWallet uses real local processes, disposable
// PostgreSQL and synthetic accounts. It intentionally does not inject any
// crash: a graceful restart also exercises durable exact-ID replay.
func TestE2E_SpotBudgetGatewayWallet(t *testing.T) {
	u, err := url.Parse(os.Getenv("DEX_TEMP_PG_URL"))
	require.NoError(t, err)
	if os.Getenv("DEX_E2E") == "1" {
		require.Equal(t, "127.0.0.1", u.Hostname(), "test PostgreSQL must be on loopback")
	}
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	s.migrateClientOrders()
	ctx := context.Background()
	sql := func(q string) { _, err := s.direct.Exec(ctx, q); require.NoError(t, err) }
	sql(`UPDATE user_balances SET "BI2X"=25000000 WHERE user_id='u-a' AND market_type='SPOT'`)
	sql(`INSERT INTO fee_tiers(tier,bi2xusd_value,discount_pct,active) VALUES (97,1,20,true)`)
	sql(`INSERT INTO user_fee_subscriptions(user_id,tier,bi2x_price_snapshot,bi2x_amount_paid,expires_at)
	     VALUES('u-b',97,1,1,now()+interval '1 hour')`)
	sql(`INSERT INTO fee_config(key,rate) VALUES('spot.maker',0),('spot.taker',0.001875)
	     ON CONFLICT(key) DO UPDATE SET rate=excluded.rate`)
	require.True(t, s.startEngineVerified().Verified)
	call := func(method, path, account, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+s.beAddr+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if account != "" {
			token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
				"uid": account, "addr": "0x" + account, "exp": time.Now().Add(time.Hour).Unix(),
			})
			value, err := token.SignedString([]byte("e2e-jwt"))
			require.NoError(t, err)
			req.AddCookie(&http.Cookie{Name: "dex_session", Value: value})
		}
		res, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, string(b)
	}
	postOrder := func(acct, body string) string {
		t.Helper()
		code, raw := call(http.MethodPost, "/trade/order", acct, body)
		require.Equal(t, 200, code, raw)
		var res OrderResponse
		require.NoError(t, json.Unmarshal([]byte(raw), &res))
		require.NotEmpty(t, res.OrderID)
		return res.OrderID
	}
	postOrder("u-b", `{"symbol":"BI2X-BI2XUSD","market":"SPOT","side":"BUY","type":"LIMIT","price":"10","qty":"1","clientOrderId":"spot-budget-existing-bid"}`)
	before := s.spotRow("u-b")
	require.Equal(t, "10015000", before[1])
	sell := func(px, qty, id string) string {
		t.Helper()
		return postOrder("u-a", `{"symbol":"BI2X-BI2XUSD","market":"SPOT","side":"SELL","type":"LIMIT","price":"`+px+`","qty":"`+qty+`","clientOrderId":"`+id+`"}`)
	}
	cheap := sell("20", "25", "spot-budget-cheap")
	const qpath = "/trade/spot-buy-quote?mode=budget&symbol=BI2X-BI2XUSD&maxSpend=989.985&account=u-a"
	code, _ := call(http.MethodGet, qpath, "", "")
	require.Equal(t, http.StatusUnauthorized, code)
	code, quote := call(http.MethodGet, qpath, "u-b", "")
	require.Equal(t, http.StatusOK, code, quote)
	var q map[string]string
	require.NoError(t, json.Unmarshal([]byte(quote), &q))
	require.Equal(t, "budget", q["mode"])
	require.Equal(t, "u-b", q["accountId"])
	require.Equal(t, "0.75", q["fee"])
	require.Equal(t, "25", q["qty"])
	require.Empty(t, q["maxPrice"])
	code, result := call(http.MethodPost, "/trade/cancel", "u-a", `{"symbol":"BI2X-BI2XUSD","market":"SPOT","orderId":"`+cheap+`"}`)
	require.Equal(t, 200, code, result)
	s.waitFor(t, "cancelled cheap maker unlock", 10*time.Second, func() bool { return s.spotRow("u-a")[3] == "0" })
	sell("30", "3", "spot-budget-deep-1")
	sell("100", "22", "spot-budget-deep-2")
	const buy = `{"symbol":"BI2X-BI2XUSD","market":"SPOT","side":"BUY","type":"MARKET","qty":"0","spotQuoteBudget":"989.985","clientOrderId":"spot-budget-e2e"}`
	code, first := call(http.MethodPost, "/trade/order", "u-b", buy)
	require.Equal(t, 200, code, first)
	var filled OrderResponse
	require.NoError(t, json.Unmarshal([]byte(first), &filled))
	require.Equal(t, 2, filled.Trades)
	require.Equal(t, "11.98502", filled.Filled)
	s.waitJournalApplied(t, 1)
	require.Equal(t, [4]string{"10015247", "10015000", "21985020", "0"}, s.spotRow("u-b"))
	require.Equal(t, 1, s.spotFillKeyCount(), "both fills are one wallet effect")
	require.NoError(t, s.engCmd.Process.Signal(os.Interrupt))
	require.Eventually(t, func() bool {
		client := http.Client{Timeout: 300 * time.Millisecond}
		res, err := client.Get(s.engineURL("/markets"))
		if err != nil {
			return true
		}
		res.Body.Close()
		return false
	}, 20*time.Second, 100*time.Millisecond)
	require.True(t, s.startEngineVerified().Verified)
	code, replay := call(http.MethodPost, "/trade/order", "u-b", buy)
	require.Equal(t, 200, code, replay)
	require.JSONEq(t, first, replay)
	require.Equal(t, [4]string{"10015247", "10015000", "21985020", "0"}, s.spotRow("u-b"))
	require.Equal(t, 1, s.spotFillKeyCount(), "restart replay may not spend twice")
}
