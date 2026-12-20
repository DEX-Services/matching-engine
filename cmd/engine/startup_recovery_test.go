package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
	"github.com/dex/matching-engine/internal/testpg"
	"github.com/jackc/pgx/v5/pgxpool"
)

const recSymbol = "BTC-BI2XUSD"

func rfx(t *testing.T, s string) fixedpoint.Fixed {
	t.Helper()
	v, err := fixedpoint.FromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// fakeLocks stands in for the backend's locked balances.
type fakeLocks struct {
	mu       sync.Mutex
	locks    map[risk.ReservedKey]fixedpoint.Fixed
	released []risk.ReservedKey
	failRead bool
}

func (f *fakeLocks) LockedBalances(context.Context) ([]backendclient.Lock, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRead {
		return nil, context.DeadlineExceeded
	}
	var out []backendclient.Lock
	for k, v := range f.locks {
		out = append(out, backendclient.Lock{UserID: k.Account, Market: string(k.Market), Asset: k.Asset, Locked: v})
	}
	return out, nil
}

func (f *fakeLocks) ReleaseLocks(_ context.Context, user, market, asset string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := risk.ReservedKey{Account: user, Market: models.MarketType(market), Asset: asset}
	delete(f.locks, k)
	f.released = append(f.released, k)
	return nil
}

// recProc is one engine "process": all in-memory state is fresh each time.
type recProc struct {
	led   *risk.Ledger
	fut   *settlement.FuturesSettlement
	reg   *matching.Registry
	store *statestore.Store
	gate  *recoveryGate
	mgr   *recoveryManager
	meta  statestore.Meta
	locks *fakeLocks
	holds *accountHolds
}

func newRecProc(t *testing.T, pool *pgxpool.Pool, locks *fakeLocks) *recProc {
	t.Helper()
	bus := events.NewBus()
	sub := bus.Subscribe(1 << 14)
	go func() {
		for range sub {
		}
	}()
	led := risk.NewLedger()
	checker := risk.NewChecker(led)
	fut := settlement.NewFuturesSettlement(led, nil, bus, nil)
	fut.SetJournal(settlejournal.New(pool))
	reg := matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return fut }, checker.Release, nil)
	t.Cleanup(reg.StopAll)
	if _, err := reg.Register(recSymbol, models.Futures); err != nil {
		t.Fatal(err)
	}
	store := statestore.New(pool, led, fut)
	meta, err := store.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reg.SetStateCollector(store)
	gate := &recoveryGate{requireProof: true}
	gate.ready.Store(true)
	p := &recProc{led: led, fut: fut, reg: reg, store: store, gate: gate, meta: meta, locks: locks, holds: &accountHolds{m: map[string][]string{}}}
	p.mgr = &recoveryManager{
		store: store, backend: locks, led: led, fut: fut, gate: gate, holds: p.holds,
		restore: func(symbol string, market models.MarketType, orders []*models.Order) error {
			eng, err := reg.GetOrCreate(symbol, market)
			if err != nil {
				return err
			}
			return eng.Restore(orders)
		},
		onBook: func(symbol string, market models.MarketType, id string) bool {
			eng, gerr := reg.Get(symbol, market)
			if gerr != nil {
				return false
			}
			_, ok := eng.OrderByID(id)
			return ok
		},
	}
	return p
}

func recPool(t *testing.T) *pgxpool.Pool {
	return testpg.Open(t, settlejournal.Schema+statestore.Schema)
}

func (p *recProc) fund(t *testing.T, acct, amount string) {
	t.Helper()
	if err := p.led.Deposit(acct, models.Futures, "BI2XUSD", rfx(t, amount)); err != nil {
		t.Fatal(err)
	}
}

func (p *recProc) limit(t *testing.T, id, acct string, side models.OrderSide, price, qty string, typ models.OrderType) []*models.Trade {
	t.Helper()
	o := &models.Order{
		ID: id, ClientOrderID: "c-" + id, Symbol: recSymbol, Market: models.Futures, Side: side, Type: typ,
		TimeInForce: models.GTC, Price: rfx(t, price), Quantity: rfx(t, qty), AccountID: acct, Leverage: 10,
		MarginMode: models.MarginIsolated, CreatedAt: time.Now(), Status: models.StatusPending,
	}
	asset, amount := risk.RequiredFor(o)
	if err := p.led.Reserve(acct, models.Futures, asset, amount); err != nil {
		t.Fatalf("reserve %s: %v", id, err)
	}
	trades, err := p.reg.Submit(o)
	if err != nil {
		t.Fatalf("submit %s: %v", id, err)
	}
	return trades
}

type bookRow struct {
	ID        string
	Price     string
	Remaining string
}

func (p *recProc) book(t *testing.T) []bookRow {
	t.Helper()
	eng, err := p.reg.Get(recSymbol, models.Futures)
	if err != nil {
		t.Fatal(err)
	}
	var out []bookRow
	for _, o := range eng.AllOrders() {
		out = append(out, bookRow{o.ID, o.Price.String(), o.RemainingQty().String()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (p *recProc) positions() map[string]string {
	out := map[string]string{}
	for _, pos := range p.fut.AllPositions() {
		out[pos.AccountID] = string(pos.Side) + ":" + pos.Size.String() + ":" + pos.Margin.String() + ":" + pos.EntryPrice.String()
	}
	return out
}

func (p *recProc) acct(t *testing.T, a string) [3]string {
	return [3]string{
		p.led.Balance(a, models.Futures, "BI2XUSD").String(),
		p.led.Reserved(a, models.Futures, "BI2XUSD").String(),
		p.led.Available(a, models.Futures, "BI2XUSD").String(),
	}
}

// backfill mimics the startup balance backfill: the backend pushes available =
// total - locked.
func (p *recProc) backfill(t *testing.T, totals map[string]string) {
	t.Helper()
	for a, total := range totals {
		avail := rfx(t, total)
		if l, ok := p.locks.locks[risk.ReservedKey{Account: a, Market: models.Futures, Asset: "BI2XUSD"}]; ok {
			avail = avail.Sub(l)
		}
		p.fund(t, a, avail.String())
	}
}

// restingScenario leaves a partially filled maker order and a position pair.
// It returns the backend locks that match the engine's reservations.
func restingScenario(t *testing.T, p *recProc) *fakeLocks {
	t.Helper()
	p.fund(t, "mk", "10000")
	p.fund(t, "tk", "10000")
	p.limit(t, "ask1", "mk", models.Sell, "50000", "1", models.Limit)
	if trades := p.limit(t, "buy1", "tk", models.Buy, "50000", "0.4", models.IOC); len(trades) != 1 {
		t.Fatalf("trades = %d, want 1", len(trades))
	}
	if err := p.store.Flush(context.Background()); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return &fakeLocks{locks: map[risk.ReservedKey]fixedpoint.Fixed{
		{Account: "mk", Market: models.Futures, Asset: "BI2XUSD"}: p.led.Reserved("mk", models.Futures, "BI2XUSD"),
	}}
}

func TestStartupRestoresBookPositionsAndReservationsThenVerifies(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	p1.locks = restingScenario(t, p1)

	wantBook, wantPos := p1.book(t), p1.positions()
	wantMK, wantTK := p1.acct(t, "mk"), p1.acct(t, "tk")
	if len(wantBook) != 1 || wantBook[0].Remaining != "0.6" || len(wantPos) != 2 {
		t.Fatalf("scenario setup wrong: book=%v positions=%v", wantBook, wantPos)
	}

	// The engine process dies here. A new process starts with empty memory.
	p2 := newRecProc(t, pool, p1.locks)
	p2.backfill(t, map[string]string{"mk": wantMK[0], "tk": wantTK[0]})
	if p2.gate.tradingOpen() {
		t.Fatal("trading must be closed before reconciliation runs")
	}
	p2.mgr.Run(context.Background(), p2.meta)

	if !p2.gate.verified.Load() || !p2.gate.tradingOpen() {
		t.Fatalf("reconciliation did not verify: %+v", p2.gate.snapshot()["detail"])
	}
	if got := p2.book(t); len(got) != 1 || got[0] != wantBook[0] {
		t.Fatalf("book = %v, want %v", got, wantBook)
	}
	if got := p2.positions(); got["mk"] != wantPos["mk"] || got["tk"] != wantPos["tk"] {
		t.Fatalf("positions = %v, want %v", got, wantPos)
	}
	if got := p2.acct(t, "mk"); got != wantMK {
		t.Fatalf("maker ledger = %v, want %v", got, wantMK)
	}
	if got := p2.acct(t, "tk"); got != wantTK {
		t.Fatalf("taker ledger = %v, want %v", got, wantTK)
	}

	// The restored order is live: it fills against a new taker and settles.
	if trades := p2.limit(t, "buy2", "tk", models.Buy, "50000", "0.6", models.IOC); len(trades) != 1 {
		t.Fatalf("restored maker did not match: %d trades", len(trades))
	}
	if got := p2.book(t); len(got) != 0 {
		t.Fatalf("book after full fill = %v", got)
	}
	if got := p2.led.Reserved("mk", models.Futures, "BI2XUSD"); !got.IsZero() {
		t.Fatalf("maker reservation after full fill = %s, want 0", got)
	}
	if got := p2.positions()["tk"]; got != "BUY:1:5000:50000" {
		t.Fatalf("taker position = %q", got)
	}
}

func TestStartupHoldsOnlyAccountWithStaleBackendLock(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	locks := restingScenario(t, p1)
	wantMK := p1.acct(t, "mk")

	// The backend still holds an extra 700 for the maker that no order explains.
	mk := risk.ReservedKey{Account: "mk", Market: models.Futures, Asset: "BI2XUSD"}
	locks.locks[mk] = locks.locks[mk].Add(rfx(t, "700"))

	p2 := newRecProc(t, pool, locks)
	p2.backfill(t, map[string]string{"mk": wantMK[0], "tk": "8000"})
	p2.mgr.Run(context.Background(), p2.meta)

	if !p2.gate.verified.Load() {
		t.Fatalf("an account-level mismatch must not hold all trading: %+v", p2.gate.snapshot()["detail"])
	}
	if !p2.holds.Held("mk") || p2.holds.Held("tk") {
		t.Fatalf("held = %v, want only mk", p2.holds.List())
	}
	if got := p2.book(t); len(got) != 0 {
		t.Fatalf("a held account's orders must not be restored: %v", got)
	}

	// Operator resolution: cancel the account, never resubmit.
	if _, err := p2.mgr.CancelAccount(context.Background(), "mk", "ops-1", "stale lock after crash"); err != nil {
		t.Fatalf("CancelAccount: %v", err)
	}
	if p2.holds.Held("mk") || len(locks.released) != 1 || locks.released[0] != mk {
		t.Fatalf("held=%v released=%v", p2.holds.List(), locks.released)
	}
	// Backend lock is gone, so the whole balance is available again.
	if got := p2.led.Available("mk", models.Futures, "BI2XUSD"); got != rfx(t, wantMK[0]) {
		t.Fatalf("available after release = %s, want %s", got, wantMK[0])
	}
	if n, _ := p2.store.AuditCount(context.Background(), "cancel-account"); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}

	// The next restart finds nothing to hold for that account.
	p3 := newRecProc(t, pool, locks)
	p3.backfill(t, map[string]string{"mk": wantMK[0], "tk": "8000"})
	p3.mgr.Run(context.Background(), p3.meta)
	if !p3.gate.verified.Load() || len(p3.holds.List()) != 0 || len(p3.book(t)) != 0 {
		t.Fatalf("after cancel: verified=%v held=%v book=%v detail=%v",
			p3.gate.verified.Load(), p3.holds.List(), p3.book(t), p3.gate.snapshot()["detail"])
	}
}

func TestStartupStaysHeldWhenStateIsBehindSettlement(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	locks := restingScenario(t, p1)

	// A settled fill reached the journal but never reached the state store, as
	// after a crash between settlement and the durable flush.
	j := settlejournal.New(pool)
	if _, _, err := j.Begin(context.Background(), "settle-batch:lost", []string{"mk", "tk"}, "fp",
		`{"legs":[],"fees":[],"trade_ids":["trade-never-recorded"]}`); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkApplied(context.Background(), "settle-batch:lost"); err != nil {
		t.Fatal(err)
	}

	p2 := newRecProc(t, pool, locks)
	p2.backfill(t, map[string]string{"mk": "8000", "tk": "8000"})
	p2.mgr.Run(context.Background(), p2.meta)

	if p2.gate.verified.Load() || p2.gate.tradingOpen() {
		t.Fatal("trading must stay held when the store is behind settled fills")
	}
	snap := p2.gate.snapshot()
	if snap["state"] != "held" {
		t.Fatalf("state = %v", snap["state"])
	}
	if issues := snap["detail"].(gateStatus).GlobalIssues; len(issues) == 0 {
		t.Fatal("no issue reported")
	}
}

func TestStartupStaysHeldWhenBackendLocksUnavailable(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	locks := restingScenario(t, p1)
	locks.failRead = true

	p2 := newRecProc(t, pool, locks)
	p2.mgr.Run(context.Background(), p2.meta)
	if p2.gate.tradingOpen() || p2.gate.verified.Load() {
		t.Fatal("an unreadable backend must never be treated as 'no locks'")
	}
}

func TestOverrideDoesNotCountAsVerification(t *testing.T) {
	pool := recPool(t)
	p := newRecProc(t, pool, &fakeLocks{failRead: true})
	p.mgr.Run(context.Background(), p.meta)
	if p.gate.tradingOpen() {
		t.Fatal("must be held")
	}
	mux := http.NewServeMux()
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "s")
	registerRecoveryRoutes(mux, p.mgr, p.fut.BlockedAccounts)
	do := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("X-Engine-Secret", "s")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	if w := do("/admin/recovery/ack?operator=o&reason=r"); w.Code != http.StatusBadRequest || p.gate.tradingOpen() {
		t.Fatalf("override without the risk statement: %d", w.Code)
	}
	w := do("/admin/recovery/ack?operator=o&reason=r&accept_unverified_state=" + overrideAccept)
	if w.Code != http.StatusOK || !p.gate.tradingOpen() {
		t.Fatalf("override: %d %s", w.Code, w.Body.String())
	}
	if p.gate.verified.Load() {
		t.Fatal("override recorded as verified")
	}
	if n, _ := p.store.AuditCount(context.Background(), "override-trading"); n != 1 {
		t.Fatalf("override audit rows = %d, want 1", n)
	}
	if st := p.gate.snapshot()["state"]; st != "open_by_unverified_override" {
		t.Fatalf("state = %v", st)
	}
}

func TestFailedStateWriteHoldsTradingAndNeverReportsSuccess(t *testing.T) {
	pool := recPool(t)
	p := newRecProc(t, pool, &fakeLocks{})
	p.gate.verified.Store(true)

	// A store on a closed pool fails every write.
	deadPool := recPool(t)
	deadStore := statestore.New(deadPool, p.led, p.fut)
	deadPool.Close()
	good := p.mgr.store
	p.mgr.store = deadStore

	called := 0
	h := p.mgr.persistAfter(func(w http.ResponseWriter, r *http.Request) {
		called++
		_, _ = w.Write([]byte(`{"status":"filled"}`))
	})
	deadStore.Collect(recSymbol, models.Futures, nil, []string{"t-1"})
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, "/order", nil))
	if w.Code != http.StatusServiceUnavailable || called != 1 {
		t.Fatalf("response = %d (handler calls %d); a non-durable result must not be reported as success", w.Code, called)
	}
	if !p.gate.flushHold.Load() || p.gate.tradingOpen() {
		t.Fatal("trading must be held after a failed state write")
	}

	// When the store accepts writes again the hold releases.
	p.mgr.store = good
	w = httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodPost, "/order", nil))
	if w.Code != http.StatusOK || p.gate.flushHold.Load() || !p.gate.tradingOpen() {
		t.Fatalf("after recovery: code=%d flushHold=%v open=%v", w.Code, p.gate.flushHold.Load(), p.gate.tradingOpen())
	}
	if w.Body.String() != `{"status":"filled"}` {
		t.Fatalf("body = %q", w.Body.String())
	}
}

// The engine settles a fill, then dies before the next durable flush: the
// journal knows the fill, the state store does not. Recovery must bring the
// store forward from the journal and end with exactly the state the dead
// process held in memory.
func TestStartupRepairsStoreBehindSettlementFromJournal(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	p1.fund(t, "mk", "10000")
	p1.fund(t, "tk", "10000")
	p1.limit(t, "ask1", "mk", models.Sell, "50000", "1", models.Limit)
	if err := p1.store.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if trades := p1.limit(t, "buy1", "tk", models.Buy, "50000", "0.4", models.IOC); len(trades) != 1 {
		t.Fatalf("trades = %d", len(trades))
	}
	p1.fut.WaitFinalized() // journal row applied; the state store was NOT flushed

	wantBook, wantPos := p1.book(t), p1.positions()
	locks := &fakeLocks{locks: map[risk.ReservedKey]fixedpoint.Fixed{
		{Account: "mk", Market: models.Futures, Asset: "BI2XUSD"}: p1.led.Reserved("mk", models.Futures, "BI2XUSD"),
	}}
	wantMK := p1.acct(t, "mk")

	p2 := newRecProc(t, pool, locks)
	p2.backfill(t, map[string]string{"mk": wantMK[0], "tk": p1.acct(t, "tk")[0]})
	p2.mgr.Run(context.Background(), p2.meta)

	if !p2.gate.verified.Load() {
		t.Fatalf("a recoverable gap must not hold trading: %+v", p2.gate.snapshot()["detail"])
	}
	if got := p2.book(t); len(got) != 1 || got[0] != wantBook[0] || got[0].Remaining != "0.6" {
		t.Fatalf("book = %v, want %v", got, wantBook)
	}
	if got := p2.positions(); got["mk"] != wantPos["mk"] || got["tk"] != wantPos["tk"] {
		t.Fatalf("positions = %v, want %v", got, wantPos)
	}
	if missing, err := p2.store.MissingFills(context.Background(), 10); err != nil || len(missing) != 0 {
		t.Fatalf("repair was not made durable: missing=%v err=%v", missing, err)
	}

	// A second restart finds the repaired store complete and needs no repair.
	p3 := newRecProc(t, pool, locks)
	p3.backfill(t, map[string]string{"mk": wantMK[0], "tk": p1.acct(t, "tk")[0]})
	p3.mgr.Run(context.Background(), p3.meta)
	if !p3.gate.verified.Load() || len(p3.book(t)) != 1 || p3.positions()["tk"] != wantPos["tk"] {
		t.Fatalf("second restart: verified=%v book=%v positions=%v", p3.gate.verified.Load(), p3.book(t), p3.positions())
	}
}

func TestStartupHoldsWhenMissingEffectIsNotProvenApplied(t *testing.T) {
	pool := recPool(t)
	p1 := newRecProc(t, pool, &fakeLocks{})
	locks := restingScenario(t, p1)

	j := settlejournal.New(pool)
	payload := `{"legs":[],"fees":[],"trade_ids":["trade-unproven"],"post":{"orders":[],"positions":[]}}`
	if _, _, err := j.Begin(context.Background(), "settle-batch:unproven", []string{"mk", "tk"}, "fp", payload); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkBlocked(context.Background(), "settle-batch:unproven", "backend outcome unknown"); err != nil {
		t.Fatal(err)
	}

	p2 := newRecProc(t, pool, locks)
	p2.backfill(t, map[string]string{"mk": "8000", "tk": "8000"})
	p2.mgr.Run(context.Background(), p2.meta)
	if p2.gate.tradingOpen() {
		t.Fatal("an effect whose backend outcome is unproven must keep trading held")
	}
	issues := p2.gate.snapshot()["detail"].(gateStatus).GlobalIssues
	if len(issues) == 0 || !strings.Contains(strings.Join(issues, ";"), "unproven") {
		t.Fatalf("issues = %v", issues)
	}
}
