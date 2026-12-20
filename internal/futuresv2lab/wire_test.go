//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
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
