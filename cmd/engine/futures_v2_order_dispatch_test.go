package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const dispatchSymbol = "BTC-BI2XUSD"
const dispatchService = "local-dispatch-test"

type dispatchFixtureSnapshot struct {
	Resting []*models.Order
	Latest  map[string]*models.Order
	Placed  map[string]futuresV2Outcome
	Next    int
}

// This is a local synthetic adapter, not a wallet authority. The real matching
// Book handles placement/fill/cancel/restore; a private test file simulates
// exact receipts and checkpoint recovery. No fees or custody are moved.
type dispatchFixtureLane struct {
	path  string
	book  *matching.Engine
	scope futuresV2Scope
	state dispatchFixtureSnapshot
	epoch *atomic.Int64
	after func()
	calls int
}

func (l *dispatchFixtureLane) Recover(_ context.Context, _ string) (futuresV2Scope, error) {
	b, err := os.ReadFile(l.path)
	if err == nil {
		if err := json.Unmarshal(b, &l.state); err != nil {
			return futuresV2Scope{}, err
		}
		if err := l.book.Restore(l.state.Resting); err != nil {
			return futuresV2Scope{}, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return futuresV2Scope{}, err
	} else {
		l.state.Latest = make(map[string]*models.Order)
		l.state.Placed = make(map[string]futuresV2Outcome)
	}
	return l.scope, nil
}

func (l *dispatchFixtureLane) AuthorizeGateway(_ context.Context, scope futuresV2Scope, in futuresV2Request, proof string) error {
	if scope != l.scope || proof != "local-account:"+in.Account {
		return errV2LaneAuthority
	}
	return nil
}

func (l *dispatchFixtureLane) AssertCurrent(_ context.Context, scope futuresV2Scope) error {
	if l.scope != scope || l.epoch.Load() != scope.Epoch {
		return errV2LaneAuthority
	}
	return nil
}

func (l *dispatchFixtureLane) Dispatch(ctx context.Context, scope futuresV2Scope, in futuresV2Request) (futuresV2Outcome, error) {
	l.calls++
	out := futuresV2Outcome{Scope: scope, Request: in, OrderID: in.ID}
	if err := l.AssertCurrent(ctx, scope); err != nil {
		return out, err
	}
	if l.after != nil {
		defer l.after()
	}
	var row *models.Order
	switch in.Operation {
	case futuresV2Place:
		k := in.Account + "/" + in.ClientID
		if previous, ok := l.state.Placed[k]; ok {
			if previous.Request != in {
				return out, errV2Conflict
			}
			previous.Scope = scope
			return previous, nil
		}
		if in.ReduceOnly || in.QuoteBudget != 0 {
			return out, errV2Conflict // fixture provides no funds for either
		}
		l.state.Next++
		orderID := "fixture-order-" + in.ClientID
		trades, got, err := l.book.SubmitSnapshot(&models.Order{
			ID: orderID, AccountID: in.Account, Symbol: in.Symbol, Market: models.Futures,
			Status: models.StatusPending, Type: models.Limit, TimeInForce: models.GTC, Side: in.Side,
			Price: in.Price, Quantity: in.Qty, CreatedAt: time.Now().UTC(),
		})
		if err != nil || got == nil {
			return out, errV2Conflict
		}
		row = got
		for _, trade := range trades {
			out.TradeIDs = append(out.TradeIDs, trade.ID)
		}
		l.put(row, &out)
		l.state.Placed[k] = out
	case futuresV2Cancel, futuresV2Status:
		prev := l.state.Latest[in.ID]
		if prev == nil || prev.AccountID != in.Account {
			if in.Operation == futuresV2Status {
				return out, nil
			}
			return out, errV2NotFound
		}
		row = prev
		if in.Operation == futuresV2Cancel && prev.Status != models.StatusCancelled {
			got, err := l.book.Cancel(in.ID)
			if err != nil || got == nil {
				return out, errV2Conflict
			}
			row = got
		}
		l.put(row, &out)
	default:
		return out, errV2Conflict
	}
	l.state.Resting = l.book.AllOrders()
	for _, open := range l.state.Resting {
		l.state.Latest[open.ID] = open
	}
	b, err := json.Marshal(l.state)
	if err != nil {
		return out, err
	}
	if err := os.WriteFile(l.path+".next", b, 0600); err != nil {
		return out, err
	}
	return out, os.Rename(l.path+".next", l.path)
}

func (l *dispatchFixtureLane) put(row *models.Order, out *futuresV2Outcome) {
	l.state.Latest[row.ID] = row
	out.OrderID, out.Status, out.Found = row.ID, row.Status, true
	out.Quantity, out.Filled = row.Quantity, row.Filled
}

func dispatchRegistry(t *testing.T) *matching.Registry {
	t.Helper()
	held, err := matching.NewHeldFuturesContracts([]string{dispatchSymbol})
	if err != nil {
		t.Fatal(err)
	}
	legacy := matching.NewRegistryWithHeldFutures(events.NewBus(), nil, nil, nil, held)
	t.Cleanup(legacy.StopAll)
	return legacy
}

func dispatchTestLane(t *testing.T, path string, epoch *atomic.Int64, drain bool) *dispatchFixtureLane {
	t.Helper()
	b := matching.NewEngine(dispatchSymbol, models.Futures, events.NewBus(), nil, nil, 0)
	t.Cleanup(b.Stop)
	return &dispatchFixtureLane{
		path: path, book: b, epoch: epoch,
		scope: futuresV2Scope{Symbol: dispatchSymbol, Release: "fixture-release", Writer: "fixture-writer",
			Checkpoint: "fixture-book", Epoch: epoch.Load(), DrainOnly: drain},
	}
}

func dispatchHTTP(d *futuresV2OrderDispatch, op futuresV2Operation, query string, auth bool, legacyCalls *int) *httptest.ResponseRecorder {
	path, method := "/order", http.MethodPost
	if op == futuresV2Cancel {
		path = "/cancel"
	} else if op == futuresV2Status {
		path, method = "/order/status", http.MethodGet
	}
	h := requireEngineServiceAuth(d.wrap(op, func(w http.ResponseWriter, _ *http.Request) {
		*legacyCalls++
		w.WriteHeader(http.StatusTeapot)
	}))
	req := httptest.NewRequest(method, path+"?"+query, nil)
	if auth {
		req.Header.Set("X-Engine-Secret", dispatchService)
		if account := req.URL.Query().Get("account"); req.URL.Query().Get("symbol") == dispatchSymbol && account != "" {
			req.Header.Set(futuresV2GatewayProofHeader, "local-account:"+account)
		}
	}
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

func dispatchParams(account, id string) url.Values {
	return url.Values{"account": {account}, "symbol": {dispatchSymbol}, "market": {"FUTURES"}, "clientOrderId": {id},
		"type": {"LIMIT"}, "marginMode": {"isolated"}, "side": {"BUY"}, "qty": {"1"}, "price": {"100"}, "leverage": {"10"}}
}

func TestFuturesV2DispatchNativeBookRecoveryAndOwnedCancel(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	path := filepath.Join(t.TempDir(), "fixture.json")
	epoch := &atomic.Int64{}
	epoch.Store(1)
	legacy := dispatchRegistry(t)
	lane := dispatchTestLane(t, path, epoch, false)
	makeDispatch := func(l *dispatchFixtureLane) *futuresV2OrderDispatch {
		t.Helper()
		d, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, map[string]futuresV2OrderLane{dispatchSymbol: l})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := makeDispatch(lane)
	legacyCalls := 0
	send := func(d *futuresV2OrderDispatch, op futuresV2Operation, q url.Values, code int) *httptest.ResponseRecorder {
		t.Helper()
		rec := dispatchHTTP(d, op, q.Encode(), true, &legacyCalls)
		if rec.Code != code {
			t.Fatalf("op=%d got status=%d body=%s want status=%d", op, rec.Code, rec.Body, code)
		}
		return rec
	}
	bookOwner := dispatchParams("buyer", "bid")
	var opened OrderResponse
	if err := json.Unmarshal(send(d, futuresV2Place, bookOwner, 200).Body.Bytes(), &opened); err != nil || opened.Status != "OPEN" {
		t.Fatalf("open=%+v err=%v", opened, err)
	}
	short := dispatchParams("seller", "ask")
	short.Set("side", "SELL")
	short.Set("qty", "0.25")
	send(d, futuresV2Place, short, 200)
	lane.book.Stop()
	epoch.Store(2)
	restored := dispatchTestLane(t, path, epoch, true)
	d2 := makeDispatch(restored)
	if old := dispatchHTTP(d, futuresV2Place, bookOwner.Encode(), true, &legacyCalls); old.Code != 503 {
		t.Fatalf("stale former lane status=%d", old.Code)
	}
	if restored.state.Next != 2 || len(restored.book.AllOrders()) != 1 {
		t.Fatal("fixture did not restore only the unmatched partial")
	}
	status := url.Values{"account": {"buyer"}, "symbol": {dispatchSymbol}, "market": {"FUTURES"}, "id": {opened.OrderID}}
	var st OrderStatusResponse
	if err := json.Unmarshal(send(d2, futuresV2Status, status, 200).Body.Bytes(), &st); err != nil ||
		!st.Found || !st.Resting || st.Status != "PARTIALLY_FILLED" || st.Filled != "0.25" {
		t.Fatalf("recovered partial status=%+v err=%v", st, err)
	}
	send(d2, futuresV2Place, bookOwner, 409) // recovery in drain, no risk expansion
	cancel := url.Values{"account": {"seller"}, "symbol": {dispatchSymbol}, "market": {"FUTURES"}, "order_id": {opened.OrderID}}
	send(d2, futuresV2Cancel, cancel, 404)
	cancel.Set("account", "buyer")
	first := send(d2, futuresV2Cancel, cancel, 200)
	repeat := send(d2, futuresV2Cancel, cancel, 200)
	if first.Body.String() != repeat.Body.String() || len(restored.book.AllOrders()) != 0 ||
		legacyCalls != 0 || len(legacy.Engines()) != 0 {
		t.Fatal("scope spilled, cancel replay diverged, or native order survived")
	}
}

func TestFuturesV2DispatchStrictScopeAndLostAuthority(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	epoch := &atomic.Int64{}
	epoch.Store(1)
	legacy := dispatchRegistry(t)
	lane := dispatchTestLane(t, filepath.Join(t.TempDir(), "fixture.json"), epoch, false)
	d, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, map[string]futuresV2OrderLane{dispatchSymbol: lane})
	if err != nil {
		t.Fatal(err)
	}
	if bad, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, map[string]futuresV2OrderLane{"BI2X-BI2XUSD": lane}); bad != nil || err == nil {
		t.Fatal("BI2X attached to the dispatcher")
	}
	if bad, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, map[string]futuresV2OrderLane{"ETH-BI2XUSD": lane}); bad != nil || err == nil {
		t.Fatal("unheld ETH attached to the dispatcher")
	}
	calls := 0
	q := dispatchParams("buyer", "bid")
	if m := dispatchHTTP(d, futuresV2Place, q.Encode(), false, &calls); m.Code != 403 {
		t.Fatalf("missing gateway authentication returned %d", m.Code)
	}
	for _, proof := range []string{"", "local-account:other"} {
		req := httptest.NewRequest(http.MethodPost, "/order?"+q.Encode(), nil)
		req.Header.Set("X-Engine-Secret", dispatchService)
		if proof != "" {
			req.Header.Set(futuresV2GatewayProofHeader, proof)
		}
		w := httptest.NewRecorder()
		requireEngineServiceAuth(d.wrap(futuresV2Place, func(http.ResponseWriter, *http.Request) {
			t.Fatal("missing or incorrect proof entered legacy matcher")
		}))(w, req)
		if w.Code != 403 {
			t.Fatalf("legacy service credential without independent account proof returned %d", w.Code)
		}
	}
	for key, value := range map[string]string{"type": "MARKET", "marginMode": "CROSS", "side": "BOGUS",
		"price": "100.000000001", "qty": "1e-3", "leverage": "0", "clientOrderId": "", "reduceOnly": "maybe",
		"version": "1", "budget": "99", "market": "futures", "symbol": "btc-bi2xusd"} {
		bad := dispatchParams("buyer", "bid")
		bad.Set(key, value)
		if rec := dispatchHTTP(d, futuresV2Place, bad.Encode(), true, &calls); rec.Code != 400 {
			t.Fatalf("invalid %s=%q returned %d: %s", key, value, rec.Code, rec.Body)
		}
	}
	for _, alias := range []string{"BTC-PERP", "BTC-USDT", " BTC-BI2XUSD", "BTC-BI2XUSD "} {
		bad := dispatchParams("buyer", "bid")
		bad.Set("symbol", alias)
		if rec := dispatchHTTP(d, futuresV2Place, bad.Encode(), true, &calls); rec.Code != 400 {
			t.Fatalf("symbol alias %q returned %d: %s", alias, rec.Code, rec.Body)
		}
	}
	for _, extra := range []string{"&symbol=ETH-BI2XUSD", "&account=other", "&invalid=%zz"} {
		if rec := dispatchHTTP(d, futuresV2Place, q.Encode()+extra, true, &calls); rec.Code != 400 {
			t.Fatalf("ambiguous query returned %d: %s", rec.Code, rec.Body)
		}
	}
	if rec := dispatchHTTP(d, futuresV2Status, "id=ambiguous", true, &calls); rec.Code != 400 {
		t.Fatalf("status without held scope was allowed to read legacy: %d", rec.Code)
	}
	empty, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := dispatchHTTP(empty, futuresV2Place, q.Encode(), true, &calls); rec.Code != 503 || calls != 0 || lane.calls != 0 {
		t.Fatal("missing lane or rejected input could dispatch")
	}
	q.Set("symbol", "BI2X-BI2XUSD")
	if rec := dispatchHTTP(d, futuresV2Place, q.Encode(), true, &calls); rec.Code != 418 || calls != 1 {
		t.Fatal("unrelated BI2X legacy path was not preserved")
	}
	explicitV2 := httptest.NewRequest(http.MethodPost, "/order?"+q.Encode(), nil)
	explicitV2.Header.Set("X-Engine-Secret", dispatchService)
	explicitV2.Header.Set(futuresV2GatewayProofHeader, "local-account:buyer")
	denied := httptest.NewRecorder()
	requireEngineServiceAuth(d.wrap(futuresV2Place, func(http.ResponseWriter, *http.Request) {
		t.Fatal("explicit V2 request fell back to the BI2X V1 matcher")
	}))(denied, explicitV2)
	if denied.Code != 503 {
		t.Fatalf("explicit V2 request on BI2X returned %d", denied.Code)
	}
	q.Set("symbol", dispatchSymbol)
	lane.after = func() { epoch.Store(2) }
	if rec := dispatchHTTP(d, futuresV2Place, q.Encode(), true, &calls); rec.Code != 503 ||
		lane.calls != 1 || lane.state.Next != 1 || calls != 1 {
		t.Fatal("late ACK became success, failed to persist fixture original, or entered V1")
	}
	next := dispatchTestLane(t, lane.path, epoch, false)
	d2, err := recoverFuturesV2OrderDispatch(context.Background(), legacy, map[string]futuresV2OrderLane{dispatchSymbol: next})
	if err != nil {
		t.Fatal(err)
	}
	if rec := dispatchHTTP(d2, futuresV2Place, q.Encode(), true, &calls); rec.Code != 200 || next.state.Next != 1 {
		t.Fatalf("recovery replay not exact: status=%d count=%d", rec.Code, next.state.Next)
	}
	q.Set("price", "101")
	if rec := dispatchHTTP(d2, futuresV2Place, q.Encode(), true, &calls); rec.Code != 409 || next.state.Next != 1 {
		t.Fatalf("changed retry accepted: status=%d count=%d", rec.Code, next.state.Next)
	}
}

func TestVerifiedFuturesGatewayProofCannotEscapeExactOrderOrFence(t *testing.T) {
	ctx := context.Background()
	r, ok := parseFuturesV2Request(futuresV2Place, dispatchParams("trader-a", "client-a"))
	s := futuresV2Scope{Symbol: dispatchSymbol, Release: "approved-release", Writer: "current-writer", Checkpoint: "pinned-book", Epoch: 14}
	const opaque = "fixture-approved-one-request-capability"
	having := context.WithValue(ctx, futuresV2VerifiedGatewayKey{}, futuresV2VerifiedGateway{s, r, opaque})
	if got, yes := v2RequestGatewayProof(having, s, r); !ok || !yes || got != opaque {
		t.Fatal("the same already authorized request lost its exact gateway binding")
	}
	if _, yes := v2RequestGatewayProof(ctx, s, r); yes {
		t.Fatal("no authorized request context appeared to carry a gateway capability")
	}
	changed := r
	changed.Account = "trader-b"
	if _, yes := v2RequestGatewayProof(having, s, changed); yes {
		t.Fatal("changing the owned account reused a verified gateway capability")
	}
	changed = r
	changed.Qty++
	if _, yes := v2RequestGatewayProof(having, s, changed); yes {
		t.Fatal("changing order quantity reused a verified gateway capability")
	}
	s.Epoch++
	if _, yes := v2RequestGatewayProof(having, s, r); yes {
		t.Fatal("different writer generation reused a verified gateway capability")
	}
}
