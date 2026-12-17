package main

// These end-to-end tests require the same disposable PostgreSQL cluster as
// e2e_harness_test.go. All orders and funding history are synthetic.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const e2eSpotSymbol = "BI2X-BI2XUSD"

func tradeFixtureQuery(acct, symbol, market, side, kind, price, qty, id string) url.Values {
	q := url.Values{
		"account": {acct}, "symbol": {symbol}, "market": {market}, "side": {side},
		"type": {kind}, "price": {price}, "qty": {qty}, "clientOrderId": {id},
	}
	if market == "FUTURES" {
		q.Set("leverage", "10")
		q.Set("marginMode", "isolated")
	}
	return q
}

func (s *e2eStack) addSpotFixtures() {
	s.t.Helper()
	s.twoUsers()
	for _, id := range []string{"u-a", "u-b"} {
		// Deterministic disposable wallet funding, no account or wallet from
		// the host. Raw quote/base scale is 10^6.
		if _, err := s.direct.Exec(context.Background(),
			`INSERT INTO user_balances (user_id, market_type, "BI2XUSD", "BI2X") VALUES ($1, 'SPOT', 1000000000, 10000000)`, id); err != nil {
			s.t.Fatal(err)
		}
	}
}

func (s *e2eStack) spotRow(acct string) [4]string {
	s.t.Helper()
	var row [4]string
	if err := s.direct.QueryRow(context.Background(),
		`SELECT "BI2XUSD"::text, "BI2XUSD_locked"::text, "BI2X"::text, "BI2X_locked"::text
		  FROM user_balances WHERE user_id = $1 AND market_type = 'SPOT'`, acct).
		Scan(&row[0], &row[1], &row[2], &row[3]); err != nil {
		s.t.Fatal(err)
	}
	return row
}

func (s *e2eStack) authenticatedHistoryGet(path, acct string) (int, []byte) {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+s.beAddr+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	if acct != "" {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"uid": acct, "addr": "0x" + acct, "exp": time.Now().Add(time.Minute).Unix(),
		})
		signed, err := token.SignedString([]byte("e2e-jwt"))
		if err != nil {
			s.t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: "dex_session", Value: signed})
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return resp.StatusCode, body
}

func TestE2E_TradeSpotFOKAndRestartDoNotLeavePartialWalletEffects(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	buy := func(qty, id string) (int, string) {
		q := tradeFixtureQuery("u-b", e2eSpotSymbol, "SPOT", "BUY", "FOK", "102", qty, id)
		return s.engineDo(http.MethodPost, "/order?"+q.Encode())
	}
	for i, price := range []string{"100", "101", "102"} {
		q := tradeFixtureQuery("u-a", e2eSpotSymbol, "SPOT", "SELL", "LIMIT", price, "1", "spot-maker-"+string(rune('1'+i)))
		code, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
		mustOK(t, "Spot maker", code, body)
	}
	s.waitFor(t, "all Spot maker holds", 30*time.Second, func() bool { return s.spotRow("u-a")[3] == "3000000" })
	// Keep an unrelated reservation on the same account and quote asset.
	// No rejection or restart may consume it by unlocking a generic amount.
	resting := tradeFixtureQuery("u-b", e2eSpotSymbol, "SPOT", "BUY", "LIMIT", "90", "1", "spot-unrelated-hold")
	code, body := s.engineDo(http.MethodPost, "/order?"+resting.Encode())
	mustOK(t, "unrelated Spot bid", code, body)
	s.waitFor(t, "unrelated Spot quote hold", 15*time.Second, func() bool { return s.spotRow("u-b")[1] != "0" })
	beforeA, beforeB := s.spotRow("u-a"), s.spotRow("u-b")
	code, body = buy("4", "spot-no-liquidity")
	t.Logf("insufficient Spot FOK: %d %s", code, body)
	if code != http.StatusBadRequest {
		t.Fatalf("unfillable Spot FOK was not rejected: %d %s", code, body)
	}
	// The rejection can precede the backend's asynchronous unlock of
	// the taker's reservation. No wallet assets may have settled, and
	// the temporary lock must clear before we submit the next order.
	if maker, taker, keys := s.spotRow("u-a"), s.spotRow("u-b"), s.spotFillKeyCount(); maker != beforeA ||
		taker[0] != beforeB[0] || taker[2] != beforeB[2] || taker[3] != beforeB[3] || keys != 0 {
		t.Fatalf("unfillable Spot FOK changed assets: maker=%v (was %v), taker=%v (was %v), fill keys=%d",
			maker, beforeA, taker, beforeB, keys)
	}
	s.waitFor(t, "unfilled Spot FOK to release its temporary wallet hold", 20*time.Second, func() bool {
		return s.spotRow("u-b") == beforeB && s.spotRejectUnlockCount() == 1
	})

	// Also lose the response to a second rejection's asynchronous unlock
	// after it commits. The kill must not strand or double-release the hold.
	s.fault.dropAck = nil
	s.fault.dropAckPayload = func(path string, body []byte) bool {
		return path == "/internal/settlement/fill" && bytes.Contains(body, []byte(`"op":"unlock"`))
	}
	s.fault.afterDrop = s.killEngine
	code, body = buy("4", "spot-rejection-unlock-crash")
	t.Logf("unfillable Spot FOK followed by a lost unlock acknowledgement: %d %s", code, body)
	s.waitFor(t, "Spot rejection unlock committed before crash", 20*time.Second, func() bool {
		return s.fault.drops.Load() == 1
	})
	time.Sleep(time.Second)
	s.clearFaults()
	s.fault.dropAckPayload = nil
	if s.spotRejectUnlockCount() != 2 || s.spotRow("u-a") != beforeA || s.spotRow("u-b") != beforeB {
		t.Fatal("the second rejected FOK did not release exactly its own temporary hold")
	}
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("Spot rejection unlock recovery: %+v", st.Detail)
	}
	if s.spotRejectUnlockCount() != 2 || s.spotFillKeyCount() != 0 || s.spotRow("u-b") != beforeB {
		t.Fatal("restarting after a rejection unlock changed wallet funds or unrelated reserves")
	}
	s.fault.drops.Store(0)
	s.dropFillAckThenKill()
	code, body = buy("3", "spot-atomic")
	t.Logf("Spot FOK with lost acknowledgement: %d %s", code, body)
	s.waitFor(t, "Spot settlement acknowledgement to be dropped", 45*time.Second, func() bool { return s.fault.drops.Load() == 1 })
	time.Sleep(time.Second)
	s.clearFaults()
	s.waitFor(t, "all three Spot fills credited", 15*time.Second, func() bool {
		return s.spotRow("u-a")[2] == "7000000" && s.spotRow("u-b")[2] == "13000000"
	})
	appliedA, appliedB := s.spotRow("u-a"), s.spotRow("u-b")
	if keys, pending := s.spotFillKeyCount(), s.journalCount("pending"); keys != 1 || pending != 1 {
		t.Fatalf("Spot FOK wallet transaction keys=%d, pending=%d; expected one of each", keys, pending)
	}
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("Spot lost-ack recovery: %+v", st.Detail)
	}
	s.waitFor(t, "Spot effect applied in journal", 30*time.Second, func() bool { return s.journalCount("pending") == 0 })
	code, body = buy("3", "spot-atomic")
	t.Logf("repeat Spot FOK client ID: %d %s", code, body)
	if s.spotFillKeyCount() != 1 || s.spotRow("u-a") != appliedA || s.spotRow("u-b") != appliedB {
		t.Fatal("Spot replay repeated a debit or credit")
	}
	if appliedA[3] != "0" || appliedB[1] != beforeB[1] {
		t.Fatalf("Spot FOK retained its own excess or consumed unrelated holds: maker=%v taker=%v (before: %v)",
			appliedA, appliedB, beforeB)
	}
}

func TestE2E_TradeReduceOnlyFillAndAuthenticatedTerms(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	for _, id := range []string{"u-a", "u-b", "u-c"} {
		s.addUser(id, "100000000000")
	}
	s.migrateClientOrders()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	place := func(acct, side, kind, price, qty, id string, reduce bool) {
		q := tradeFixtureQuery(acct, "BTC-BI2XUSD", "FUTURES", side, kind, price, qty, id)
		if reduce {
			q.Set("reduceOnly", "true")
		}
		code, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
		mustOK(t, id, code, body)
	}
	place("u-a", "SELL", "LIMIT", "50000", "2", "short-maker", false)
	place("u-b", "BUY", "IOC", "50000", "2", "long-taker", false)
	s.waitJournalApplied(t, 1)
	place("u-b", "SELL", "LIMIT", "50050", "2", "reduce-resting", true)
	code, body := s.authenticatedHistoryGet("/trade/orders?account=u-a", "u-b")
	var res struct {
		Orders []struct {
			Type, MarginMode string
			Leverage         int
			ReduceOnly       bool
		}
	}
	if code != http.StatusOK || json.Unmarshal(body, &res) != nil || len(res.Orders) != 1 {
		t.Fatalf("authenticated open order view: %d %s", code, body)
	}
	o := res.Orders[0]
	if o.Type != "LIMIT" || o.MarginMode != "ISOLATED" || o.Leverage != 10 || !o.ReduceOnly {
		t.Fatalf("open order omitted actual order terms: %+v", o)
	}
	place("u-c", "BUY", "LIMIT", "50000", "1", "lower-bid", false)
	place("u-b", "SELL", "IOC", "50000", "1", "reduce-immediate", true)
	s.waitJournalApplied(t, 2)
	place("u-c", "BUY", "IOC", "50050", "2", "take-stale-reducer", false)
	s.waitJournalApplied(t, 3)
	if pos := s.enginePositions("u-b"); len(pos) != 0 {
		t.Fatalf("resting reduce-only order reversed its owner: %+v", pos)
	}
	if pos := s.enginePositions("u-c"); len(pos) != 1 || pos[0].Size != "2" {
		t.Fatalf("crossing order filled more than the remaining long: %+v", pos)
	}
	s.requireConsistent("u-b")
}

func TestE2E_TradeFundingHistoryIsSessionScoped(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.twoUsers()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	if _, err := s.direct.Exec(context.Background(), `INSERT INTO funding_payments (account_id, symbol, rate, amount)
		VALUES ('u-a', 'BTC-BI2XUSD', 0.01, 1.25), ('u-b', 'BTC-BI2XUSD', 0.01, -1.25)`); err != nil {
		t.Fatal(err)
	}
	const path = "/trade/funding-history?account=u-b"
	if code, _ := s.authenticatedHistoryGet(path, ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous funding history status %d; expected 401", code)
	}
	for acct, expected := range map[string]string{"u-a": "1.25", "u-b": "-1.25"} {
		code, body := s.authenticatedHistoryGet(path, acct)
		var history struct {
			AccountID string
			Payments  []struct{ Amount string }
		}
		if code != http.StatusOK || json.Unmarshal(body, &history) != nil ||
			history.AccountID != acct || len(history.Payments) != 1 || history.Payments[0].Amount != expected {
			t.Fatalf("wrong history for authenticated synthetic owner %s: %d %s", acct, code, body)
		}
	}
}

func TestE2E_TradeAttachedStopRecoversAfterEntryCommitBeforeReply(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	maker := tradeFixtureQuery("u-a", e2eSpotSymbol, "SPOT", "SELL", "LIMIT", "100", "2", "protect-maker")
	code, body := s.engineDo(http.MethodPost, "/order?"+maker.Encode())
	mustOK(t, "Spot maker", code, body)
	q := tradeFixtureQuery("u-b", e2eSpotSymbol, "SPOT", "BUY", "MARKET", "", "2", "protect-entry")
	q.Set("tpPrice", "110")
	q.Set("slStopPrice", "90")
	s.dropFillAckThenKill()
	code, body = s.engineDo(http.MethodPost, "/attached-order?"+q.Encode())
	t.Logf("protected entry with lost settlement acknowledgement: %d %s", code, body)
	s.waitFor(t, "attached entry acknowledgement to be dropped", 45*time.Second, func() bool { return s.fault.drops.Load() == 1 })
	time.Sleep(time.Second)
	s.clearFaults()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("attached crash recovery did not reconcile the committed entry: %+v", st.Detail)
	}
	s.waitFor(t, "protected parents' two verified exits", 30*time.Second, func() bool {
		return len(s.engineOrders("u-b")) == 2
	})
	before := s.spotRow("u-b")
	code, body = s.engineDo(http.MethodPost, "/attached-order?"+q.Encode())
	t.Logf("protected entry retry uses the same client ID: %d %s", code, body)
	if code != http.StatusOK && code != http.StatusConflict {
		t.Fatalf("protected entry retry unexpectedly returned %d: %s", code, body)
	}
	if keys, exits, after := s.spotFillKeyCount(), len(s.engineOrders("u-b")), s.spotRow("u-b"); keys != 1 || exits != 2 || after != before {
		t.Fatalf("protected replay keys=%d exits=%d wallet=%v, before=%v", keys, exits, after, before)
	}
}

func (s *e2eStack) spotRejectUnlockCount() int {
	s.t.Helper()
	var n int
	if err := s.direct.QueryRow(context.Background(),
		`SELECT count(*) FROM internal_idempotency_keys WHERE key LIKE '%:reject-unlock'`).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func (s *e2eStack) spotFillKeyCount() int {
	s.t.Helper()
	var n int
	// Spot batches share the atomic backend endpoint but the wallet
	// idempotency keys are prefixed with "spot:" rather than "settle-batch:".
	if err := s.direct.QueryRow(context.Background(),
		`SELECT count(*) FROM internal_idempotency_keys WHERE key LIKE 'spot:settle-batch:%'`).Scan(&n); err != nil {
		s.t.Fatal(err)
	}
	return n
}

func TestE2E_TradeLiquidationLostAcknowledgementDoesNotChargeTwice(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	for _, id := range []string{"u-a", "u-b", "u-c", "u-d"} {
		s.addUser(id, "100000000000")
	}
	s.migrateClientOrders()
	// A synthetic fee rate that fits within this isolated position's
	// remaining margin makes this a successful liquidation fixture.
	if _, err := s.direct.Exec(context.Background(),
		`INSERT INTO fee_config (key, rate) VALUES ('liquidation', 0.001)
		 ON CONFLICT (key) DO UPDATE SET rate = EXCLUDED.rate`); err != nil {
		t.Fatal(err)
	}
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	place := func(acct, side, kind, price, qty, id string) {
		q := tradeFixtureQuery(acct, "BTC-BI2XUSD", "FUTURES", side, kind, price, qty, id)
		code, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
		mustOK(t, id, code, body)
	}
	place("u-a", "SELL", "LIMIT", "50000", "1", "liq-entry-maker")
	place("u-b", "BUY", "IOC", "50000", "1", "liq-entry-owner")
	s.waitJournalApplied(t, 1)
	place("u-c", "BUY", "LIMIT", "45125", "2", "liq-lower-bid")
	s.fault.dropAckPayload = func(path string, body []byte) bool {
		return path == "/internal/settlement/fill" && bytes.Contains(body, []byte(`"category":"liquidation"`))
	}
	s.fault.afterDrop = s.killEngine
	// A small confirmed trade provides a fresh lower mark and leaves a
	// resting bid that can execute the genuinely scheduled liquidation IOC.
	place("u-d", "SELL", "IOC", "45125", "0.1", "liq-fresh-mark")
	s.waitFor(t, "scheduled liquidation wallet acknowledgement to be lost", 35*time.Second, func() bool {
		return s.fault.drops.Load() == 1
	})
	time.Sleep(time.Second)
	s.fault.dropAckPayload = nil
	s.clearFaults()
	if keys := s.fillKeyCount(); keys != 3 {
		t.Fatalf("expected exactly 3 wallet effects (entry, new mark trade, liquidation), got %d", keys)
	}
	total, locked := s.backendRow("u-b")
	if locked != "0" {
		t.Fatalf("liquidated owner's wallet retained lock %s", locked)
	}
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("liquidation lost-ack restart: %+v", st.Detail)
	}
	s.waitJournalApplied(t, 3)
	if pos := s.enginePositions("u-b"); len(pos) != 0 {
		t.Fatalf("proven liquidation was not restored: %+v", pos)
	}
	if afterTotal, afterLocked := s.backendRow("u-b"); afterTotal != total || afterLocked != locked || s.fillKeyCount() != 3 {
		t.Fatalf("liquidation replay charged again: before %s/%s; after %s/%s", total, locked, afterTotal, afterLocked)
	}
	s.requireConsistent("u-b")
}

func TestE2E_TradeSpotRejectedFOKCrashBeforeWalletUnlockCommits(t *testing.T) {
	s := newE2EStack(t)
	s.startBackend()
	s.addSpotFixtures()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("fresh start: %+v", st.Detail)
	}
	place := func(acct, side, kind, price, qty, id string) (int, string) {
		q := tradeFixtureQuery(acct, e2eSpotSymbol, "SPOT", side, kind, price, qty, id)
		return s.engineDo(http.MethodPost, "/order?"+q.Encode())
	}
	code, body := place("u-a", "SELL", "LIMIT", "100", "1", "precommit-maker")
	mustOK(t, "Spot maker", code, body)
	code, body = place("u-b", "BUY", "LIMIT", "90", "1", "precommit-unrelated-hold")
	mustOK(t, "unrelated Spot reserve", code, body)
	beforeA, beforeB := s.spotRow("u-a"), s.spotRow("u-b")
	if beforeA[3] == "0" || beforeB[1] == "0" {
		t.Fatalf("fixture did not establish independent holds: %v %v", beforeA, beforeB)
	}

	arrived := make(chan struct{})
	var intercepted atomic.Bool
	s.fault.stopBeforeForward = func(r *http.Request) bool {
		if (r.URL.Path != "/internal/balance/unlock" && r.URL.Path != "/internal/settlement/fill") ||
			!strings.HasSuffix(r.Header.Get("Idempotency-Key"), ":reject-unlock") ||
			!intercepted.CompareAndSwap(false, true) {
			return false
		}
		close(arrived)
		// The engine dies while this exact request is still waiting before
		// the wallet. The proxy never sends the stalled request upstream.
		<-r.Context().Done()
		return true
	}
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		_, _ = place("u-b", "BUY", "FOK", "100", "2", "precommit-unfillable")
	}()
	select {
	case <-arrived:
	case <-time.After(20 * time.Second):
		t.Fatal("unfillable FOK never attempted its wallet unlock")
	}

	stalled := s.spotRow("u-b")
	if s.spotFillKeyCount() != 0 || s.spotRejectUnlockCount() != 0 || s.spotRow("u-a") != beforeA ||
		stalled[0] != beforeB[0] || stalled[1] == beforeB[1] || stalled[2] != beforeB[2] || stalled[3] != beforeB[3] {
		t.Fatalf("not a genuine pre-commit cleanup crash: before %v, stalled %v, fill and unlock receipts %d/%d",
			beforeB, stalled, s.spotFillKeyCount(), s.spotRejectUnlockCount())
	}
	s.killEngine()
	<-requestDone
	if committed := s.spotRejectUnlockCount(); committed != 0 {
		t.Fatalf("a wallet unlock committed before restart: %d", committed)
	}

	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("restart left a proven rejected-order cleanup unrecovered: %+v", st.Detail)
	}
	if maker, taker, unlocks, fills := s.spotRow("u-a"), s.spotRow("u-b"), s.spotRejectUnlockCount(), s.spotFillKeyCount(); maker != beforeA || taker != beforeB || unlocks != 1 || fills != 0 {
		t.Fatalf("cleanup changed assets or unrelated holds: maker %v (expected %v), taker %v (expected %v), unlocks=%d fills=%d",
			maker, beforeA, taker, beforeB, unlocks, fills)
	}
	s.killEngine()
	if st := s.startEngineVerified(); !st.Verified {
		t.Fatalf("second restart verification: %+v", st.Detail)
	}
	if s.spotRow("u-a") != beforeA || s.spotRow("u-b") != beforeB || s.spotRejectUnlockCount() != 1 || s.spotFillKeyCount() != 0 {
		t.Fatal("second restart repeated a wallet change")
	}
}
