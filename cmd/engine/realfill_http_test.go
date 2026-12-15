package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const realFillSymbol = "BI2X-BI2XUSD"

// realFillStores runs each scenario against the in-memory store and, when
// CLIENTORDER_PG_TEST=1, against a real PostgreSQL cluster (pg_virtualenv).
func realFillStores(t *testing.T, fn func(t *testing.T, store clientorder.Store, pool *pgxpool.Pool)) {
	t.Helper()
	t.Run("memory", func(t *testing.T) { fn(t, clientorder.NewMemoryStore(), nil) })
	t.Run("postgres", func(t *testing.T) {
		if os.Getenv("CLIENTORDER_PG_TEST") != "1" {
			t.Skip("set CLIENTORDER_PG_TEST=1 with PG* env vars for a disposable cluster")
		}
		ctx := context.Background()
		pool, err := pgxpool.New(ctx, "")
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		t.Cleanup(pool.Close)
		if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS orders (
			id TEXT PRIMARY KEY, account_id TEXT NOT NULL, client_order_id TEXT NOT NULL DEFAULT '')`); err != nil {
			t.Fatalf("stub orders table: %v", err)
		}
		if _, err := pool.Exec(ctx, clientorder.Schema); err != nil {
			t.Fatalf("apply schema: %v", err)
		}
		if err := clientorder.VerifySchema(ctx, pool); err != nil {
			t.Fatalf("VerifySchema: %v", err)
		}
		fn(t, clientorder.NewPostgresStore(pool), pool)
	})
}

// fundedSpotBook registers the spot market, seeds a maker who sells `supply`
// BI2X at `price`, and a taker with `quote` BI2XUSD. Returns deps and a
// per-run unique account suffix so PostgreSQL reservations never collide.
func fundedSpotBook(t *testing.T, store clientorder.Store, supply, price, quote int64) (submitDeps, string) {
	t.Helper()
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	d.reservations = store
	// Production wires the spot settlement handler into the registry; without
	// it fills never reach the ledger. The backend client is disabled here, so
	// no network call is made.
	spot := settlement.NewSpotSettlement(d.ledger, d.backend, nil)
	d.reg = matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return spot }, d.checker.Release, nil)
	if _, err := d.reg.Register(realFillSymbol, models.Spot); err != nil {
		t.Fatalf("register: %v", err)
	}
	sfx := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	maker, taker := "maker-"+sfx, "taker-"+sfx
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("deposit: %v", err)
		}
	}
	must(d.ledger.Deposit(maker, models.Spot, "BI2X", fixedpoint.FromInt64(supply)))
	if quote > 0 {
		must(d.ledger.Deposit(taker, models.Spot, "BI2XUSD", fixedpoint.FromInt64(quote)))
	}
	if supply > 0 {
		mo := &models.Order{
			ID: uuid.NewString(), AccountID: maker, Symbol: realFillSymbol, Market: models.Spot,
			Side: models.Sell, Type: models.Limit, Price: fixedpoint.FromInt64(price),
			Quantity: fixedpoint.FromInt64(supply), TimeInForce: models.GTC,
			Status: models.StatusPending, CreatedAt: time.Now(),
		}
		if _, _, status, err := submitOrderPipeline(context.Background(), d, mo, ""); err != nil {
			t.Fatalf("maker rest failed: status=%d err=%v", status, err)
		}
	}
	return d, sfx
}

// orderHTTP posts to the real /order route, wrapped by the engine auth guard.
func orderHTTP(t *testing.T, d submitDeps, q url.Values) (int, []byte) {
	t.Helper()
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "test-secret")
	h := requireEngineServiceAuth(orderHandler(d))
	req := httptest.NewRequest(http.MethodPost, "/order?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", "test-secret")
	rec := httptest.NewRecorder()
	h(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, body
}

func takerQuery(account, cid, qty, typ string) url.Values {
	return url.Values{
		"symbol": {realFillSymbol}, "market": {"SPOT"}, "side": {"BUY"},
		"type": {typ}, "account": {account}, "qty": {qty}, "clientOrderId": {cid},
	}
}

func decodeOrder(t *testing.T, body []byte) OrderResponse {
	t.Helper()
	var r OrderResponse
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("decode %q: %v", body, err)
	}
	return r
}

// A filled market order goes through the real handler, the book, settlement
// and reservation store. An identical retry returns the stored bytes, moves no
// balances and matches nothing new.
func TestRealFillHTTP_FilledThenIdenticalRetryReplays(t *testing.T) {
	realFillStores(t, func(t *testing.T, store clientorder.Store, _ *pgxpool.Pool) {
		d, sfx := fundedSpotBook(t, store, 2, 100, 1000)
		taker := "taker-" + sfx
		cid := "cid-fill-" + sfx
		q := takerQuery(taker, cid, "1", "MARKET")

		code, body := orderHTTP(t, d, q)
		if code != http.StatusOK {
			t.Fatalf("first submit status=%d body=%s", code, body)
		}
		first := decodeOrder(t, body)
		if first.Filled != "1" || first.Trades != 1 {
			t.Fatalf("first fill = filled %q trades %d, want 1 and 1 (%s)", first.Filled, first.Trades, body)
		}
		baseAfter := d.ledger.Balance(taker, models.Spot, "BI2X")
		quoteAfter := d.ledger.Balance(taker, models.Spot, "BI2XUSD")
		if !baseAfter.Equal(fixedpoint.FromInt64(1)) {
			t.Fatalf("taker BI2X = %s, want 1", baseAfter)
		}
		if quoteAfter.GreaterThan(fixedpoint.FromInt64(1000 - 100)) {
			t.Fatalf("taker BI2XUSD = %s, expected a debit of at least 100", quoteAfter)
		}

		code2, body2 := orderHTTP(t, d, q)
		if code2 != code || string(body2) != string(body) {
			t.Fatalf("retry = %d %s, want the original %d %s", code2, body2, code, body)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(baseAfter) {
			t.Fatalf("retry changed taker BI2X: %s -> %s (second fill)", baseAfter, got)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2XUSD"); !got.Equal(quoteAfter) {
			t.Fatalf("retry changed taker BI2XUSD: %s -> %s (second debit)", quoteAfter, got)
		}
	})
}

// The same clientOrderId with a different quantity is a conflicting payload.
// It must be rejected and must not match or move balances.
func TestRealFillHTTP_ConflictingPayloadRejectedWithoutFill(t *testing.T) {
	realFillStores(t, func(t *testing.T, store clientorder.Store, _ *pgxpool.Pool) {
		d, sfx := fundedSpotBook(t, store, 2, 100, 1000)
		taker := "taker-" + sfx
		cid := "cid-conf-" + sfx

		code, body := orderHTTP(t, d, takerQuery(taker, cid, "1", "MARKET"))
		if code != http.StatusOK {
			t.Fatalf("first submit status=%d body=%s", code, body)
		}
		before := d.ledger.Balance(taker, models.Spot, "BI2X")

		code2, body2 := orderHTTP(t, d, takerQuery(taker, cid, "2", "MARKET"))
		if code2 == http.StatusOK {
			t.Fatalf("conflicting payload accepted: %s", body2)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(before) {
			t.Fatalf("conflicting payload moved balances: %s -> %s", before, got)
		}
	})
}

// A taker that asks for more than the resting liquidity fills what exists and
// the reply reports the partial fill. A retry replays the same partial result.
func TestRealFillHTTP_PartialFillReplays(t *testing.T) {
	realFillStores(t, func(t *testing.T, store clientorder.Store, _ *pgxpool.Pool) {
		d, sfx := fundedSpotBook(t, store, 1, 100, 1000)
		taker := "taker-" + sfx
		q := takerQuery(taker, "cid-part-"+sfx, "3", "MARKET")

		code, body := orderHTTP(t, d, q)
		if code != http.StatusOK {
			t.Fatalf("partial submit status=%d body=%s", code, body)
		}
		first := decodeOrder(t, body)
		if first.Filled != "1" {
			t.Fatalf("partial filled = %q, want 1 (%s)", first.Filled, body)
		}
		base := d.ledger.Balance(taker, models.Spot, "BI2X")

		code2, body2 := orderHTTP(t, d, q)
		if code2 != code || string(body2) != string(body) {
			t.Fatalf("partial retry = %d %s, want %d %s", code2, body2, code, body)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(base) {
			t.Fatalf("partial retry filled again: %s -> %s", base, got)
		}
	})
}

// A taker with no funds is rejected. The rejection is recorded, so an
// identical retry returns the same rejection and creates no order.
func TestRealFillHTTP_RejectedOrderReplaysRejection(t *testing.T) {
	realFillStores(t, func(t *testing.T, store clientorder.Store, _ *pgxpool.Pool) {
		d, sfx := fundedSpotBook(t, store, 2, 100, 0)
		taker := "taker-" + sfx
		q := takerQuery(taker, "cid-rej-"+sfx, "1", "MARKET")

		code, body := orderHTTP(t, d, q)
		if code == http.StatusOK {
			t.Fatalf("unfunded taker was filled: %s", body)
		}
		code2, body2 := orderHTTP(t, d, q)
		if code2 != code || string(body2) != string(body) {
			t.Fatalf("rejection retry = %d %s, want %d %s", code2, body2, code, body)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(fixedpoint.Zero) {
			t.Fatalf("rejected order changed taker BI2X to %s", got)
		}
	})
}

// Guard: the helper must use the real route, so an unauthenticated call is
// refused before any matching.
func TestRealFillHTTP_RequiresEngineSecret(t *testing.T) {
	d, sfx := fundedSpotBook(t, clientorder.NewMemoryStore(), 1, 100, 1000)
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "test-secret")
	h := requireEngineServiceAuth(orderHandler(d))
	req := httptest.NewRequest(http.MethodPost, "/order?"+takerQuery("taker-"+sfx, "cid-auth-"+sfx, "1", "MARKET").Encode(), nil)
	rec := httptest.NewRecorder()
	h(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if got := d.ledger.Balance("taker-"+sfx, models.Spot, "BI2X"); !got.Equal(fixedpoint.Zero) {
		t.Fatalf("unauthenticated call filled: %s", got)
	}
}

// A marketable spot BUY with a take-profit leg, through the real attached
// handler. The entry fills against the resting maker and registers one TP
// group. An identical retry must replay the stored response and must not
// register the TP leg a second time.
func TestRealFillHTTP_AttachedEntryFillsOnceAndReplays(t *testing.T) {
	realFillStores(t, func(t *testing.T, store clientorder.Store, _ *pgxpool.Pool) {
		d, sfx := fundedSpotBook(t, store, 2, 100, 1000)
		taker := "taker-" + sfx
		areg := attached.NewRegistry()
		h := attachedOrderHandler(d, areg)
		t.Setenv("DEX_BACKEND_ENGINE_SECRET", "test-secret")

		q := url.Values{
			"account": {taker}, "symbol": {realFillSymbol}, "market": {"SPOT"},
			"side": {"BUY"}, "type": {"LIMIT"}, "price": {"100"}, "qty": {"1"},
			"tpPrice": {"150"}, "clientOrderId": {"cid-att-" + sfx},
		}
		send := func() (int, string) {
			req := httptest.NewRequest(http.MethodPost, "/attached-order?"+q.Encode(), nil)
			req.Header.Set("X-Engine-Secret", "test-secret")
			rec := httptest.NewRecorder()
			h(rec, req)
			return rec.Code, rec.Body.String()
		}

		code, body := send()
		if code != http.StatusOK {
			t.Fatalf("attached submit status=%d body=%s", code, body)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(fixedpoint.FromInt64(1)) {
			t.Fatalf("entry did not fill: taker BI2X = %s", got)
		}
		if n := len(areg.GroupsFor(taker, realFillSymbol)); n != 1 {
			t.Fatalf("TP groups after first submit = %d, want 1", n)
		}
		baseAfter := d.ledger.Balance(taker, models.Spot, "BI2X")

		code2, body2 := send()
		if code2 != code || body2 != body {
			t.Fatalf("attached retry = %d %s, want %d %s", code2, body2, code, body)
		}
		if n := len(areg.GroupsFor(taker, realFillSymbol)); n != 1 {
			t.Fatalf("retry registered TP leg again: groups = %d", n)
		}
		if got := d.ledger.Balance(taker, models.Spot, "BI2X"); !got.Equal(baseAfter) {
			t.Fatalf("attached retry filled again: %s -> %s", baseAfter, got)
		}
	})
}
