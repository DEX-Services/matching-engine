package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestE2E_OfficialMarketMakerFeeReservesSettlementAndRestart(t *testing.T) {
	const spotBot = "mm:BI2X:spot"
	const futBot = "mm:BTC:futures"
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	s.addUser(spotBot, "0")
	s.addUser(futBot, "5000000000")
	otherFuturesBases := []string{"BI2X", "ETH", "AVAX", "LINK", "SOL", "DOGE", "TAO", "ADA", "XRP"}
	for _, base := range otherFuturesBases {
		s.addUser("mm:"+base+":futures", "100000000")
	}
	_, err := s.direct.Exec(context.Background(), `INSERT INTO user_balances
        (user_id, market_type, "BI2XUSD", "BI2X") VALUES ($1, 'SPOT', 485000000, 5000000)`, spotBot)
	require.NoError(t, err)
	require.True(t, s.startEngineVerified().Verified, "fresh engine start")

	ladder := MMReplaceRequest{Account: spotBot, Symbol: e2eSpotSymbol, Market: "SPOT",
		ReferencePrice: "100", ReferenceTimestampMs: time.Now().UnixMilli()}
	for i := 1; i <= 5; i++ {
		ladder.Orders = append(ladder.Orders, MMQuoteDTO{Side: "BUY", Price: fmt.Sprint(100 - i), Qty: "1"},
			MMQuoteDTO{Side: "SELL", Price: fmt.Sprint(100 + i), Qty: "1"})
	}
	replace := func(request MMReplaceRequest, secret string) (int, string) {
		t.Helper()
		payload, err := json.Marshal(request)
		require.NoError(t, err)
		r, err := http.NewRequest(http.MethodPost, s.engineURL("/market-maker/replace"), bytes.NewReader(payload))
		require.NoError(t, err)
		r.Header.Set("Content-Type", "application/json")
		if secret != "" {
			r.Header.Set("X-Engine-Secret", secret)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(r)
		require.NoError(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(raw)
	}
	code, _ := replace(ladder, "")
	require.Equal(t, http.StatusForbidden, code, "official submission must require service authentication")
	code, body := replace(ladder, e2eSecret)
	mustOK(t, "official Spot ladder with exact principal", code, body)
	require.Equal(t, [4]string{"485000000", "485000000", "5000000", "5000000"}, s.spotRow(spotBot))

	// Exercise the real replacement path for all ten Futures desks while
	// the Spot ladder is also live inside this isolated engine; no bot or
	// order touches any external service. Five bids and five asks have
	// total notional 1,000 or exactly 100 margin at the desk's 10x terms.
	var futuresLadders []MMReplaceRequest
	for _, base := range append([]string{"BTC"}, otherFuturesBases...) {
		req := ladder
		req.Account, req.Symbol, req.Market = "mm:"+base+":futures", base+"-BI2XUSD", "FUTURES"
		req.ReferenceTimestampMs = time.Now().UnixMilli()
		code, body := replace(req, e2eSecret)
		mustOK(t, "official "+base+" Futures ladder", code, body)
		futuresLadders = append(futuresLadders, req)
	}
	for _, req := range futuresLadders {
		require.Len(t, s.engineOrders(req.Account), 10, req.Account)
		_, locked := s.backendRow(req.Account)
		require.Equal(t, "100000000", locked, "initial margin only for %s", req.Account)
	}
	require.Len(t, s.engineOrders(spotBot), 10)
	for _, req := range futuresLadders {
		req.Orders = nil
		code, body := replace(req, e2eSecret)
		mustOK(t, "cancel "+req.Account+" Futures ladder", code, body)
		_, locked := s.backendRow(req.Account)
		require.Zero(t, len(s.engineOrders(req.Account)), req.Account)
		require.Equal(t, "0", locked, "unused margin released for %s", req.Account)
	}

	feeCount := func(category, payer, amount string) int {
		t.Helper()
		var n int
		err := s.direct.QueryRow(context.Background(), `SELECT count(*) FROM platform_treasury_entries
		    WHERE category = $1 AND kind = 'trading_fee' AND account_id = $2 AND amount_raw = $3::numeric`,
			category, payer, amount).Scan(&n)
		require.NoError(t, err)
		return n
	}
	deskFees := func() int {
		var n int
		err := s.direct.QueryRow(context.Background(), `SELECT count(*) FROM platform_treasury_entries
		    WHERE kind = 'trading_fee' AND account_id IN ($1,$2)`, spotBot, futBot).Scan(&n)
		require.NoError(t, err)
		return n
	}

	// Spot bot is the resting buyer. The ordinary taker's configured 0.45%
	// fee on 99 is 0.4455 and only the ordinary wallet pays it.
	q := tradeFixtureQuery("u-a", e2eSpotSymbol, "SPOT", "SELL", "IOC", "99", "1", "")
	code, body = s.engineDo(http.MethodPost, "/order?"+q.Encode())
	mustOK(t, "Spot regular taker", code, body)
	var spotFill OrderResponse
	require.NoError(t, json.Unmarshal([]byte(body), &spotFill))
	require.Equal(t, 1, spotFill.Trades, "Spot regular sell response: %s", body)
	s.waitFor(t, "Spot staged trade and fee", 25*time.Second, func() bool { return feeCount("spot", "u-a", "445500") == 1 })
	require.Equal(t, [4]string{"386000000", "386000000", "6000000", "5000000"}, s.spotRow(spotBot))
	require.Equal(t, [4]string{"1098554500", "0", "9000000", "0"}, s.spotRow("u-a"))

	// Futures bot is the incoming taker with exact margin and no room for a
	// fee reserve. Ordinary maker's configured 0.1% symbol fee on 50,000 is 50.
	code, body = s.place("u-b", "SELL", "LIMIT", "50000", "1", "")
	mustOK(t, "Futures regular maker", code, body)
	s.dropFillAckThenKill()
	code, body = s.place(futBot, "BUY", "IOC", "50000", "1", "")
	t.Logf("Futures response while the wallet acknowledgement is lost: %d %s", code, body)
	s.waitFor(t, "Futures fill committed before injected crash", 30*time.Second, func() bool {
		return s.fault.drops.Load() == 1
	})
	time.Sleep(time.Second)
	s.clearFaults()
	require.Equal(t, 1, s.journalCount("pending"), "committed Futures fill awaiting replay")
	s.waitFor(t, "Futures staged trade and fee", 25*time.Second, func() bool { return feeCount("futures", "u-b", "50000000") == 1 })
	spotBotBefore, spotUserBefore := s.spotRow(spotBot), s.spotRow("u-a")
	futBotBefore, futBotLock := s.backendRow(futBot)
	futUserBefore, futUserLock := s.backendRow("u-b")
	require.Equal(t, "0", futBotBefore, "the official bot spends only its exact initial margin")
	require.Equal(t, "0", futBotLock, "no open-order lock remains after the full fill")
	require.Equal(t, "4950000000", futUserBefore, "ordinary maker pays 5,000 margin plus 50 fee")
	require.Equal(t, 1, s.fillKeyCount())
	require.Equal(t, 1, s.spotFillKeyCount())

	require.Zero(t, deskFees())
	state := s.startEngineVerified()
	require.True(t, state.Verified, "recovery after Spot and Futures fills: %+v", state.Detail)
	s.waitJournalApplied(t, 2)
	positions := s.enginePositions(futBot)
	require.Len(t, positions, 1)
	require.Equal(t, "5000", positions[0].Margin)
	require.Zero(t, deskFees())
	require.Equal(t, spotBotBefore, s.spotRow(spotBot))
	require.Equal(t, spotUserBefore, s.spotRow("u-a"))
	quote, locked := s.backendRow(futBot)
	require.Equal(t, [2]string{futBotBefore, futBotLock}, [2]string{quote, locked})
	quote, locked = s.backendRow("u-b")
	require.Equal(t, [2]string{futUserBefore, futUserLock}, [2]string{quote, locked})
	require.Equal(t, 1, feeCount("spot", "u-a", "445500"))
	require.Equal(t, 1, feeCount("futures", "u-b", "50000000"))
	require.Equal(t, 1, s.fillKeyCount())
	require.Equal(t, 1, s.spotFillKeyCount())
	ladder.Orders = nil
	code, body = replace(ladder, e2eSecret)
	mustOK(t, "cancel restored official Spot ladder", code, body)
	require.Equal(t, [4]string{"386000000", "0", "6000000", "0"}, s.spotRow(spotBot))
}
