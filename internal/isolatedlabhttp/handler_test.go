package isolatedlabhttp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	lab "github.com/dex/matching-engine/internal/isolatedlab"
	admin "github.com/dex/matching-engine/internal/isolatedlabadmin"
	"github.com/dex/matching-engine/internal/isolatedlabflow"
	j "github.com/dex/matching-engine/internal/isolatedlabstore"
	"github.com/jackc/pgx/v5/pgxpool"
)

const symbol = "BI2X-BI2XUSD"
const actor = "wallet-1"
const adminActor = "admin"

func setup(t *testing.T) (context.Context, *j.Store, *pgxpool.Pool, string, http.Handler) {
	t.Helper()
	dsn := os.Getenv("DEX_ISOLATED_LAB_PG_URL")
	if dsn == "" {
		t.Skip("requires lab disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	t.Cleanup(cancel)
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(pool.Close)
	store, e := j.Open(ctx, pool)
	if e != nil {
		t.Fatal(e)
	}
	schedules := map[string]AccountSpec{}
	for i, a := range []string{actor, "wallet-2"} {
		id := fmt.Sprintf("quoted-%d-%d", time.Now().UnixNano(), i)
		e := isolatedlabflow.Seed(ctx, store, id, isolatedlabflow.Scenario{Contract: symbol}, map[string]int64{isolatedlabflow.Wallet(a): 100 * lab.Scale})
		if e != nil {
			t.Fatal(e)
		}
		s, e := lab.MakeSchedule("isolated-lab-v1", 45000, 45000, 2_000_000, 2_000_000, 2_000_000, 500_000, int64(i)*50_000_000, lab.EntryNotional)
		if e != nil {
			t.Fatal(e)
		}
		schedules[a] = AccountSpec{Stream: id, Markets: map[string]MarketSpec{symbol: {
			Schedule: s, MaxLeverage: 50, QtyStep: 100_000, MaxQty: 1000 * lab.Scale, Tick: 100_000, MaxShortCeilingTicks: 100,
		}}}
	}
	raw := make([]byte, 32)
	if _, e = rand.Read(raw); e != nil {
		t.Fatal(e)
	}
	token := hex.EncodeToString(raw)
	h, e := NewHandler(store, token, schedules)
	if e != nil {
		t.Fatal(e)
	}
	return ctx, store, pool, token, h
}

func quoteRequest(h http.Handler, token, account, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Lab-Service "+token)
	}
	if account != "" {
		r.Header.Set("X-BitDx-Lab-Actor", account)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestNativeExactReadOnlyPreview(t *testing.T) {
	_, _, _, token, h := setup(t)
	f := FeesPath + "?symbol=" + symbol
	p := PreviewPath + "?symbol=" + symbol + "&side=LONG&leverage=10&limitPrice=100&ceilingPrice=100"
	for _, tc := range []struct {
		who, credential, path string
		want                  int
	}{
		{actor, "", f, 401}, {actor, "bad", p, 401}, {"unknown", token, p, 404}, {actor, token, f + "&accountId=wallet-2", 400},
		{actor, token, f + "&symbol=" + symbol, 400}, {actor, token, strings.Replace(p, "leverage=10", "leverage=100", 1), 400},
		{actor, token, strings.Replace(p, "side=LONG", "side=CROSS", 1), 400},
		{actor, token, strings.Replace(p, "ceilingPrice=100", "ceilingPrice=100.001", 1), 400},
		{actor, token, strings.Replace(strings.Replace(p, "side=LONG", "side=SHORT", 1), "ceilingPrice=100", "ceilingPrice=101", 1), 400},
	} {
		if w := quoteRequest(h, tc.credential, tc.who, tc.path); w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	for i, a := range []string{actor, "wallet-2"} {
		w := quoteRequest(h, token, a, f)
		var x feesDTO
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		wantFee, wantReserve := "0.00045", "0.02"
		if i == 1 {
			wantFee, wantReserve = "0.000225", "0.01"
		}
		if w.Code != 200 || x.AccountID != a || x.Symbol != symbol || x.TakerRate != wantFee || x.FeeLockPolicy.ReserveRate != wantReserve ||
			x.FeeLockPolicy.ReservationMode != "preview-only" || x.IsolatedTriggerPolicy != "maintenance-only" || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("bad protected fee quote %d %+v", w.Code, x)
		}
	}
	w := quoteRequest(h, token, actor, p)
	var y previewDTO
	_ = json.Unmarshal(w.Body.Bytes(), &y)
	if w.Code != 200 || y.AccountID != actor || y.Scope != "isolated-lab-preview" || y.Quantity != "8.302" || y.Notional != "830.2" ||
		y.RiskMargin != "83.02" || y.OpeningFeeHold != "0.37359" || y.ForcedCloseReserve != "16.604" || y.AvailableAfterHold != "0.00241" || y.BankruptcyPrice != "90" {
		t.Fatalf("native exact decimal quote %d %+v", w.Code, y)
	}
	short := strings.Replace(p, "side=LONG", "side=SHORT", 1)
	w = quoteRequest(h, token, actor, short)
	_ = json.Unmarshal(w.Body.Bytes(), &y)
	if w.Code != 200 || y.Side != lab.Short || y.BankruptcyPrice != "110" {
		t.Fatalf("short quote %d %+v", w.Code, y)
	}
	w = quoteRequest(h, token, actor, p)
	_ = json.Unmarshal(w.Body.Bytes(), &y)
	if w.Code != 200 || y.AvailableAfterHold != "0.00241" {
		t.Fatal("quote accidentally changed wallet")
	}
}

func TestNativeExternalGatewayQuoteBridge(t *testing.T) {
	backend := os.Getenv("BITDX_LAB_BACKEND_CHECKOUT")
	if backend == "" {
		t.Skip("requires local tagged gateway checkout")
	}
	ctx, store, pool, token, quotes := setup(t)
	adminPolicy, e := admin.Open(ctx, store, "browser-preview", true)
	if e != nil {
		t.Fatal(e)
	}
	adminHandler, e := adminPolicy.BridgeHandler(token)
	if e != nil {
		t.Fatal(e)
	}
	d := pool.Config().ConnConfig.Host
	socket := filepath.Join(d, "profit-cap.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(socket, 0600); e != nil {
		_ = l.Close()
		t.Fatal(e)
	}
	mux := http.NewServeMux()
	mux.Handle(admin.Route, adminHandler)
	mux.Handle(FeesPath, quotes)
	mux.Handle(PreviewPath, quotes)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 6 * time.Second}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	name := "^TestIsolatedLabFuturesExternalNativeFixture$"
	if os.Getenv("BITDX_LAB_BROWSER_RUN") == "1" {
		name = "^TestIsolatedLabBrowserBridgeFixture$"
		t.Log("Synthetic browser fixture will appear in", filepath.Join(d, "browser-fixture.json"))
	}
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-tags", "bitdx_isolated_lab", "./internal/api", "-run", name, "-v")
	cmd.Dir = backend
	cmd.Env = append(os.Environ(), "BITDX_BRIDGE_TEST_SOCKET="+socket, "BITDX_BRIDGE_TEST_TOKEN="+token, "BITDX_FUTURES_TEST_ACTOR="+actor, "BITDX_FUTURES_TEST_SYMBOL="+symbol, "BITDX_FUTURES_NATIVE_RUN=1")
	b, e := cmd.CombinedOutput()
	if e != nil || strings.Contains(string(b), "[no tests to run]") || strings.Contains(string(b), "--- SKIP") {
		t.Fatalf("tagged local gateway test failed: %v %s", e, b)
	}
	t.Log(strings.TrimSpace(string(b)))
}

func TestNativeStandardGatewaySyntheticLimitBothWallets(t *testing.T) {
	backend := os.Getenv("BITDX_LAB_BACKEND_CHECKOUT")
	if backend == "" {
		t.Skip("requires tagged native gateway checkout")
	}
	ctx, store, _, secret, _ := setup(t)
	stream := fmt.Sprintf("paired-%d", time.Now().UnixNano())
	s, e := lab.MakeSchedule("pair-fixture-v1", 45000, 45000, 2_000_000, 2_000_000, 2_000_000, 500_000, 0, lab.EntryNotional)
	if e != nil {
		t.Fatal(e)
	}
	slots := []NativeSlot{
		{Account: actor, ClientID: "take-lab", OrderID: "take-" + stream, Quote: lab.Ticket{Side: lab.Long, Leverage: 10, Qty: 830_200_000, QtyStep: 100_000, Limit: 100 * lab.Scale, Ceiling: 100 * lab.Scale, Isolated: true, Enabled: true}, Fees: s},
		{Account: "wallet-2", ClientID: "rest-lab", OrderID: "rest-" + stream, Quote: lab.Ticket{Side: lab.Short, Leverage: 10, Qty: 830_200_000, QtyStep: 100_000, Limit: 100 * lab.Scale, Ceiling: 100 * lab.Scale, Isolated: true, Enabled: true}, Fees: s, PassiveFixture: true},
	}
	originalLot := isolatedlabflow.NativeLot(slots[0].OrderID, 1)
	for i, q := range []int64{330_200_000, 500_000_000} {
		phase, actor := "part", "wallet-3"
		if i == 1 {
			phase, actor = "full", "wallet-4"
		}
		limit := lab.Ticket{Side: lab.Long, Leverage: 10, Qty: q, QtyStep: 100_000, Limit: 100 * lab.Scale, Ceiling: 100 * lab.Scale, Isolated: true, Enabled: true}
		slots = append(slots, NativeSlot{Account: actor, ClientID: "bid-" + phase, OrderID: "b-" + phase + "-" + stream, Quote: limit, Fees: s, PassiveFixture: true})
		limit.Side = lab.Short
		slots = append(slots, NativeSlot{Account: "wallet-1", ClientID: "close-" + phase, OrderID: "c-" + phase + "-" + stream, Quote: limit, Fees: s, ReduceLot: originalLot})
	}
	b := map[string]int64{"fee-treasury": 0, "funded-clearing": 0}
	for _, o := range slots {
		b[isolatedlabflow.Wallet(o.Account)] = 100 * lab.Scale
		b[isolatedlabflow.Lock(o.OrderID)] = 0
		lot := isolatedlabflow.NativeLot(o.OrderID, 1)
		b[isolatedlabflow.Risk(lot)] = 0
		b[isolatedlabflow.Reserve(lot)] = 0
	}
	if e = isolatedlabflow.Seed(ctx, store, stream, isolatedlabflow.Scenario{Contract: symbol}, b); e != nil {
		t.Fatal(e)
	}
	venue, e := NewNativeVenue(ctx, store, stream, symbol, secret, slots)
	if e != nil {
		t.Fatal(e)
	}
	defer venue.Close()
	server := httptest.NewServer(venue)
	defer server.Close()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-tags", "bitdx_isolated_lab", "./internal/api", "-run", "^TestIsolatedLabStandardTradeOrderEndpoint$", "-v")
	cmd.Dir = backend
	cmd.Env = append(os.Environ(), "BITDX_LAB_NATIVE_ORDER_RUN=1", "BITDX_LAB_NATIVE_ORDER_ENGINE="+server.URL, "BITDX_LAB_NATIVE_ORDER_SECRET="+secret)
	out, e := cmd.CombinedOutput()
	if e != nil || strings.Contains(string(out), "[no tests to run]") || strings.Contains(string(out), "--- SKIP") {
		t.Fatalf("standard isolated trade entry: %v %s", e, out)
	}
	t.Log(strings.TrimSpace(string(out)))
	snap, e := store.Load(ctx, stream)
	if e != nil {
		t.Fatal(e)
	}
	if snap.Version != 3 || snap.Balances["fee-treasury"] != 74_718_000 {
		t.Fatalf("not exactly one paired fill plus two separate holds: version %d fees %d", snap.Version, snap.Balances["fee-treasury"])
	}
	for _, o := range slots[:2] {
		lot := isolatedlabflow.NativeLot(o.OrderID, 1)
		if snap.Balances[isolatedlabflow.Wallet(o.Account)] != 241_000 || snap.Balances[isolatedlabflow.Lock(o.OrderID)] != 0 ||
			snap.Balances[isolatedlabflow.Risk(lot)] != 8_302_000_000 || snap.Balances[isolatedlabflow.Reserve(lot)] != 1_660_400_000 {
			t.Fatalf("signed fixture ledger amounts differ for %s", o.Account)
		}
	}
	for i, phase := range []string{"partial", "full"} {
		cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-tags", "bitdx_isolated_lab", "./internal/api", "-run", "^TestIsolatedLabStandardTradeReductions$", "-v")
		cmd.Dir = backend
		cmd.Env = append(os.Environ(), "BITDX_LAB_NATIVE_ORDER_RUN=1", "BITDX_LAB_NATIVE_ORDER_ENGINE="+server.URL, "BITDX_LAB_NATIVE_ORDER_SECRET="+secret, "BITDX_LAB_REDUCE_PHASE="+phase)
		out, e := cmd.CombinedOutput()
		if e != nil || strings.Contains(string(out), "[no tests to run]") || strings.Contains(string(out), "--- SKIP") {
			t.Fatalf("standard isolated reduce-only entry: %v %s", e, out)
		}
		t.Log(strings.TrimSpace(string(out)))
		snap, e := store.Load(ctx, stream)
		if e != nil {
			t.Fatal(e)
		}
		w, r, f, fees, version := int64(3_947_782_000), int64(5_000_000_000), int64(1_000_000_000), int64(104_436_000), int64(7)
		if i == 1 {
			w, r, f, fees, version = 9_925_282_000, 0, 0, 149_436_000, 11
		}
		if snap.Version != version || snap.Balances["fee-treasury"] != fees || snap.Balances[isolatedlabflow.Wallet("wallet-1")] != w ||
			snap.Balances[isolatedlabflow.Risk(originalLot)] != r || snap.Balances[isolatedlabflow.Reserve(originalLot)] != f {
			t.Fatalf("%s reduction did not release exact custody: version %d", phase, snap.Version)
		}
	}

}
