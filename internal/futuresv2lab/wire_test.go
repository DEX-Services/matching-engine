//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

const testSymbol = "BI2X-BI2XUSD"
const testKey = "synthetic-local-test-engine-authentication-key-no-production"

type bookEvidence struct {
	mu sync.Mutex
	id string
	x  MatchEvidence
}

func (b *bookEvidence) RecordMatch(_ context.Context, id string, x MatchEvidence) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.id, b.x = id, x
	return nil
}

func order(id, acct string, side models.OrderSide, qty string, rest, reduce bool) *models.Order {
	typ, tif := models.IOC, models.IOCInForce
	if rest {
		typ, tif = models.Limit, models.GTC
	}
	return &models.Order{ID: id, AccountID: acct, Symbol: testSymbol, Market: models.Futures, Side: side, Type: typ, TimeInForce: tif, Status: models.StatusPending,
		Price: fixedpoint.MustFromString("100"), Quantity: fixedpoint.MustFromString(qty), CreatedAt: time.Now(), Leverage: 10, MarginMode: models.MarginIsolated, ReduceOnly: reduce}
}

func TestRealBookDerivesProofAndRepeatsSameEffectOnMissingResponse(t *testing.T) {
	var mu sync.Mutex
	var commands []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		commands = append(commands, string(b))
		if r.URL.Path != SettlementPath || r.Header.Get("X-Engine-Secret") != testKey {
			w.WriteHeader(403)
			return
		}
		if len(commands) == 1 {
			w.WriteHeader(503)
			return
		}
		var c Command
		if json.Unmarshal(b, &c) != nil {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(Result{EffectID: c.EffectID, Kind: c.Kind, Symbol: c.Symbol, EvidenceID: c.EvidenceID, IncidentID: c.IncidentID, Version: 2, Status: "applied", Replayed: true})
	}))
	defer srv.Close()
	c, e := NewClient(srv.URL, testKey)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	writer := &bookEvidence{}
	s, e := NewSettlement(context.Background(), testSymbol, writer, c)
	if e != nil {
		t.Fatal(e)
	}
	book := s.NewBook()
	defer book.Stop()
	for _, b := range []Binding{
		{"ask", "seller", "ask-lot", models.Sell, 1, fixedpoint.MustFromString("8.302"), false},
		{"bid", "buyer", "bid-lot", models.Buy, 1, fixedpoint.MustFromString("8.302"), false},
	} {
		if e = s.Bind(b); e != nil {
			t.Fatal(e)
		}
	}
	if _, o, e := book.SubmitSnapshot(order("ask", "seller", models.Sell, "8.302", true, false)); e != nil || o == nil || o.Status != models.StatusOpen {
		t.Fatalf("rested=%+v %v", o, e)
	}
	got, o, e := book.SubmitSnapshot(order("bid", "buyer", models.Buy, "8.302", false, false))
	if e != nil || len(got) != 1 || o == nil || o.Status != models.StatusFilled {
		t.Fatalf("native crossing failed: %v fills=%d", e, len(got))
	}
	writer.mu.Lock()
	x, i := writer.x, writer.id
	writer.mu.Unlock()
	if i != got[0].ID || x.QtyRaw != 830_200_000 || x.PriceRaw != 10_000_000_000 || x.BuyLotID != allocatedLot("bid-lot", i) || x.SellLotID != allocatedLot("ask-lot", i) ||
		x.BuyOrderID != "bid" || x.SellOrderID != "ask" || x.MakerSide != "SELL" || x.BuyVersion != 1 || x.SellVersion != 1 {
		t.Fatalf("evidence not derived from matching snapshot: %+v", x)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(commands) != 2 || commands[0] != commands[1] || !strings.Contains(commands[0], i) || strings.Contains(commands[0], "riskRaw") {
		t.Fatal("retry did not use identical effect or sent caller-supplied financial legs")
	}
}

func TestClientRefusesExternalAddressRedirectAndDefiniteRejectionDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if strings.Contains(r.URL.RawPath, "unexpected") {
			t.Error("redirect followed")
		}
		w.Header().Set("Location", "http://127.0.0.1:1/unexpected")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	for _, x := range []string{"http://example.com:80", "https://127.0.0.1:80", srv.URL + "/resource", srv.URL + "?redirect=x", "http://127.0.0.1"} {
		if _, e := NewClient(x, testKey); e == nil {
			t.Errorf("accepted unsafe endpoint %s", x)
		}
	}
	c, e := NewClient(srv.URL, testKey)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	_, e = c.Execute(context.Background(), Command{Version: 2, Kind: "execute", EffectID: "fake-effect", Symbol: testSymbol})
	h, ok := e.(*HTTPError)
	if !ok || h.Status != 307 || calls.Load() != 1 {
		t.Fatalf("client unexpectedly followed redirect or retried: err=%v count=%d", e, calls.Load())
	}
}

type expiredMarkedEvidence struct {
	id       string
	match    MatchEvidence
	deadline time.Time
	calls    int
	until    time.Time
}

func (w *expiredMarkedEvidence) RecordMatch(ctx context.Context, id string, x MatchEvidence) error {
	w.id, w.match, w.calls = id, x, w.calls+1
	w.deadline, _ = ctx.Deadline()
	// Synthetic durable evidence acknowledgement arrives only after its
	// pre-existing fixed marked authority expires.
	wait := time.Until(w.until)
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		<-timer.C
	}
	return nil
}

func TestMarkedGapEvidenceAckAfterExpiryRefusesExecute(t *testing.T) {
	writer := &expiredMarkedEvidence{}
	// Deliberately no HTTP client: wrong dispatch would return ErrWriterLease,
	// never connect to a wallet or exercise an external system.
	s, e := NewSettlement(context.Background(), testSymbol, writer, &Client{})
	if e != nil {
		t.Fatal(e)
	}
	buy, sell := order("buyer-visible", "buyer", models.Buy, "1", true, true), order("seller-visible", "seller", models.Sell, "1", false, true)
	buy.ReduceOnlyGeneration, sell.ReduceOnlyGeneration = "buy-lot", "sell-lot"
	for _, b := range []Binding{{buy.ID, buy.AccountID, buy.ReduceOnlyGeneration, models.Buy, 1, buy.Quantity, true},
		{sell.ID, sell.AccountID, sell.ReduceOnlyGeneration, models.Sell, 1, sell.Quantity, true}} {
		if e = s.Bind(b); e != nil {
			t.Fatal(e)
		}
	}
	start := time.Now()
	expire := start.Add(300 * time.Millisecond)
	writer.until = expire
	s.markIntent = &markedGapIntent{maker: buy.ID, taker: sell.ID, forcedLot: sell.ReduceOnlyGeneration,
		oppositeLot: buy.ReduceOnlyGeneration, mode: "bankruptcy-gap", incident: "fixture-incident", side: models.Sell,
		actualPrice: buy.Price, quantity: buy.Quantity, expires: expire, markPrice: buy.Price,
		observed: start, policy: "fixture-policy"}
	trade := &models.Trade{ID: "fixture-trade", Symbol: testSymbol, Market: models.Futures,
		MakerOrderID: buy.ID, TakerOrderID: sell.ID, MakerSide: models.Buy, Price: buy.Price, Quantity: buy.Quantity,
		ExecutedAt: start, BuyOrder: buy, SellOrder: sell}
	if e = s.Settle(trade); !errors.Is(e, ErrMarkedGapDenied) {
		t.Fatal("late marked proof dispatched or wrong refusal", e)
	}
	if writer.calls != 1 || writer.id != trade.ID || writer.deadline.IsZero() || writer.deadline.After(expire) ||
		writer.match.IncidentID != "fixture-incident" || writer.match.Mode != "bankruptcy-gap" ||
		writer.match.MarkPriceRaw != int64(buy.Price) || writer.match.ObservedAtUnixNano != start.UnixNano() ||
		writer.match.PolicyID != "fixture-policy" || writer.match.ForcedSide != "SELL" {
		t.Fatal("original immutable mark evidence or exact deadline not retained")
	}
	for _, o := range []*models.Order{buy, sell} {
		b := s.bound[o.ID]
		if b.Version != 1 || b.Remaining != o.Quantity {
			t.Fatal("denied marked effect changed binding")
		}
	}
}
