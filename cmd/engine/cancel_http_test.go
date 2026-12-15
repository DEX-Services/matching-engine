package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/google/uuid"
)

// cancelBook registers the spot market, deposits a maker with 100 BI2X and a
// taker with quote BI2XUSD, and rests the maker's sell at 50000. It runs
// through the real submit pipeline, so the order carries a real reservation.
func cancelBook(t *testing.T) (d submitDeps, maker, taker, orderID string) {
	t.Helper()
	bus := events.NewBus()
	d = newTestSubmitDeps(bus)
	d.reservations = clientorder.NewMemoryStore()
	spot := settlement.NewSpotSettlement(d.ledger, d.backend, nil)
	d.reg = matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return spot }, d.checker.Release, nil)
	if _, err := d.reg.Register(realFillSymbol, models.Spot); err != nil {
		t.Fatalf("register: %v", err)
	}
	sfx := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	maker, taker = "maker-"+sfx, "taker-"+sfx
	if err := d.ledger.Deposit(maker, models.Spot, "BI2X", fixedpoint.FromInt64(100)); err != nil {
		t.Fatalf("deposit maker: %v", err)
	}
	if err := d.ledger.Deposit(taker, models.Spot, "BI2XUSD", fixedpoint.FromInt64(10_000_000)); err != nil {
		t.Fatalf("deposit taker: %v", err)
	}
	orderID = uuid.NewString()
	mo := &models.Order{
		ID: orderID, AccountID: maker, Symbol: realFillSymbol, Market: models.Spot,
		Side: models.Sell, Type: models.Limit, Price: fixedpoint.FromInt64(50000),
		Quantity: fixedpoint.FromInt64(100), TimeInForce: models.GTC,
		Status: models.StatusPending, CreatedAt: time.Now(),
	}
	if _, _, status, err := submitOrderPipeline(context.Background(), d, mo, ""); err != nil {
		t.Fatalf("maker rest failed: status=%d err=%v", status, err)
	}
	return d, maker, taker, orderID
}

// cancelHTTP posts to the real /cancel route through the engine auth guard.
func cancelHTTP(t *testing.T, d submitDeps, orderID, account string) (int, string) {
	t.Helper()
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "test-secret")
	h := requireEngineServiceAuth(cancelHandler(d))
	q := url.Values{"symbol": {realFillSymbol}, "market": {"SPOT"}, "order_id": {orderID}, "account": {account}}
	req := httptest.NewRequest(http.MethodPost, "/cancel?"+q.Encode(), nil)
	req.Header.Set("X-Engine-Secret", "test-secret")
	rec := httptest.NewRecorder()
	h(rec, req)
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body)
}

func TestCancelHTTP_RestingOrderCancelsOnceAndReleasesReservation(t *testing.T) {
	d, maker, _, orderID := cancelBook(t)
	if got := d.ledger.Reserved(maker, models.Spot, "BI2X"); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Fatalf("maker reserved before cancel = %s, want 100", got)
	}
	code, body := cancelHTTP(t, d, orderID, maker)
	if code != http.StatusOK {
		t.Fatalf("cancel status = %d body=%q, want 200", code, body)
	}
	if got := d.ledger.Reserved(maker, models.Spot, "BI2X"); !got.IsZero() {
		t.Fatalf("reservation after cancel = %s, want 0", got)
	}
	if got := d.ledger.Balance(maker, models.Spot, "BI2X"); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Fatalf("balance changed by cancel: %s, want 100", got)
	}

	// A repeated cancel finds no resting order and must not release anything again.
	code, _ = cancelHTTP(t, d, orderID, maker)
	if code != http.StatusNotFound {
		t.Fatalf("repeat cancel status = %d, want 404", code)
	}
	if got := d.ledger.Available(maker, models.Spot, "BI2X"); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Fatalf("available after repeat cancel = %s, want 100", got)
	}
}

func TestCancelHTTP_ForeignAccountIsRefusedWithoutChange(t *testing.T) {
	d, maker, taker, orderID := cancelBook(t)
	code, _ := cancelHTTP(t, d, orderID, taker)
	if code != http.StatusForbidden {
		t.Fatalf("foreign cancel status = %d, want 403", code)
	}
	if got := d.ledger.Reserved(maker, models.Spot, "BI2X"); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Fatalf("reservation changed by refused cancel: %s", got)
	}
}

func TestCancelHTTP_AlreadyFilledOrderReturnsNotFoundAndMovesNothing(t *testing.T) {
	d, maker, taker, orderID := cancelBook(t)
	buy := &models.Order{
		ID: uuid.NewString(), AccountID: taker, Symbol: realFillSymbol, Market: models.Spot,
		Side: models.Buy, Type: models.Market, Quantity: fixedpoint.FromInt64(100),
		TimeInForce: models.GTC, Status: models.StatusPending, CreatedAt: time.Now(),
	}
	if _, trades, status, err := submitOrderPipeline(context.Background(), d, buy, ""); err != nil || len(trades) == 0 {
		t.Fatalf("taker fill failed: status=%d trades=%d err=%v", status, len(trades), err)
	}
	makerBase := d.ledger.Balance(maker, models.Spot, "BI2X")
	makerQuote := d.ledger.Balance(maker, models.Spot, "BI2XUSD")

	code, _ := cancelHTTP(t, d, orderID, maker)
	if code != http.StatusNotFound {
		t.Fatalf("cancel of filled order status = %d, want 404", code)
	}
	if got := d.ledger.Balance(maker, models.Spot, "BI2X"); !got.Equal(makerBase) {
		t.Fatalf("maker base changed by refused cancel: %s, want %s", got, makerBase)
	}
	if got := d.ledger.Balance(maker, models.Spot, "BI2XUSD"); !got.Equal(makerQuote) {
		t.Fatalf("maker quote changed by refused cancel: %s, want %s", got, makerQuote)
	}
}
