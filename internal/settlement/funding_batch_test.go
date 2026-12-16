package settlement

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/testpg"
)

type fundingBook struct{}

func (fundingBook) BestBid() fixedpoint.Fixed                                        { return 0 }
func (fundingBook) BestAsk() fixedpoint.Fixed                                        { return 0 }
func (fundingBook) Depth(int) ([]orderbook.LevelSnapshot, []orderbook.LevelSnapshot) { return nil, nil }

func TestFundingPrecisionAndDirection(t *testing.T) {
	val := fixedpoint.MustFromString
	cfg := &config.SymbolConfig{Symbol: "P", QuoteCurrency: "USD"}
	ps := []*Position{
		{AccountID: "c", Symbol: "P", Side: models.Buy, Size: val("0.0006")},
		{AccountID: "b", Symbol: "P", Side: models.Sell, Size: val("0.0012")},
		{AccountID: "a", Symbol: "P", Side: models.Buy, Size: val("0.0006")},
	}
	for _, rate := range []fixedpoint.Fixed{val("0.001"), val("-0.001")} {
		b, err := planFunding(cfg, ps, val("1"), rate)
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Payments) != 2 || b.Payments[0].AccountID != "b" || b.Payments[0].Payment.IsPositive() != rate.IsPositive() ||
			b.Payments[0].Payment.Abs() != val("0.000001") || b.Payments[0].Payment != -b.Payments[1].Payment {
			t.Fatalf("imbalanced dust: %+v", b)
		}
	}
	if _, err := planFunding(cfg, ps[:1], val("1"), val("0.001")); err == nil {
		t.Fatal("accepted one-sided funding")
	}
}

func fundingScenario(t *testing.T) (*FundingScheduler, *fakeFillBackend, <-chan *models.Event) {
	t.Helper()
	ctx := context.Background()
	pool := testpg.Open(t, settlejournal.Schema+`
        CREATE TABLE funding_payments(account_id text NOT NULL, symbol text NOT NULL, rate numeric NOT NULL,amount numeric NOT NULL, created_at timestamptz NOT NULL);`)
	if err := config.EnsureSchema(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO symbol_configs(symbol,market,base_currency,quote_currency,funding_interval_hours,underlying_symbol)
        VALUES ('P','FUTURES','B','USDC',8,'S')`); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewRegistry(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	backend := newFakeFillBackend(t)
	l := risk.NewLedger()
	f := NewFuturesSettlement(l, backendclient.New(), nil, nil)
	f.SetJournal(settlejournal.New(pool))
	v := fixedpoint.FromInt64
	for _, a := range []string{"long", "short"} {
		l.Credit(a, models.Futures, "USDC", v(10))
	}
	f.updatePosition("long", "P", models.Buy, v(1), v(101), v(3), 10, models.MarginCross)
	f.updatePosition("short", "P", models.Sell, v(1), v(101), v(3), 10, models.MarginIsolated)
	md := marketdata.NewService()
	md.Register("P", models.Futures, fundingBook{})
	md.Register("S", models.Spot, fundingBook{})
	md.RecordTrade("P", models.Futures, v(101), v(1), time.Now())
	md.RecordTrade("S", models.Spot, v(100), v(1), time.Now())
	bus := events.NewBus()
	return NewFundingScheduler(f, md, cfg, bus, pool), backend, bus.Subscribe(10)
}

func checkFundingHistory(t *testing.T, s *FundingScheduler, want int) {
	t.Helper()
	var n int
	var ok bool
	if err := s.pool.QueryRow(context.Background(), `SELECT count(*),COALESCE(sum(amount),0)=0 FROM funding_payments`).Scan(&n, &ok); err != nil || n != want || !ok {
		t.Fatalf("history: %d, balanced=%v, err=%v", n, ok, err)
	}
}

func TestFundingSchedulerAtomicRetryAndClose(t *testing.T) {
	s, fb, ch := fundingScenario(t)
	ctx := context.Background()
	last, err := s.loadLastRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	v := fixedpoint.MustFromString
	l := s.futures.ledger
	bal := func(a string) fixedpoint.Fixed { return l.Balance(a, models.Futures, "USDC") }
	if err := l.Reserve("long", models.Futures, "USDC", v("9.5")); err != nil {
		t.Fatal(err)
	}
	s.tick(ctx, last)
	if len(fb.snapshot()) != 0 || len(last) != 0 || len(ch) != 0 || bal("short") != v("10") {
		t.Fatal("partial settlement on insufficient cash")
	}
	l.Release("long", models.Futures, "USDC", v("0.5"))
	fb.loseAcks = 1
	s.tick(ctx, last)
	if len(last) != 0 || len(ch) != 0 || bal("long") != v("10") || bal("short") != v("10") {
		t.Fatal("unacknowledged payment exposed")
	}
	checkFundingHistory(t, s, 0)
	if l.Available("long", models.Futures, "USDC") != v("0.2425") {
		t.Fatal("pending debit not protected")
	}
	if l.TransferBetweenPools("long", models.Futures, models.Spot, "USDC", v("0.25")) == nil {
		t.Fatal("pending payment spent")
	}
	// Flip the rate: replay must still send the old amounts.
	s.marketdata.RecordTrade("P", models.Futures, v("98"), v("1"), time.Now())
	s.tick(ctx, last)
	s.tick(ctx, last)
	requests := fb.snapshot()
	if len(requests) != 2 || !reflect.DeepEqual(requests[0], requests[1]) || len(requests[0].Legs) != 2 || requests[0].Legs[0].Amount != "757500" || len(ch) != 2 {
		t.Fatalf("unexpected attempts/events %v/%d", requests, len(ch))
	}
	if bal("long") != v("9.2425") || bal("short") != v("10.7575") || l.Reserved("long", models.Futures, "USDC") != v("9") {
		t.Fatal("wallet or reservation mismatch")
	}
	for _, a := range []string{"long", "short"} {
		if s.futures.GetPosition(a, "P").Margin != v("3") {
			t.Fatal("margin also changed", a)
		}
	}
	checkFundingHistory(t, s, 2)
	if last["P"].IsZero() {
		t.Fatal("missing completed interval")
	}
	// Close at entry price locally. No network calls to the test endpoint.
	s.futures.backend = &backendclient.Client{}
	for _, a := range []string{"long", "short"} {
		s.futures.ClosePosition("close"+a, a, "P", "USDC", v("101"), 0)
	}
	if bal("long") != v("12.2425") || bal("short") != v("13.7575") {
		t.Fatal("funding counted again at close")
	}
}

func TestFundingRestartBeforeBackfill(t *testing.T) {
	s, fb, _ := fundingScenario(t)
	ctx := context.Background()
	fb.loseAcks = 1
	s.tick(ctx, map[string]time.Time{})
	checkFundingHistory(t, s, 0)
	fresh := NewFuturesSettlement(risk.NewLedger(), backendclient.New(), nil, nil)
	fresh.SetJournal(settlejournal.New(s.pool))
	for i := 0; i < 2; i++ {
		if err := fresh.Recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	checkFundingHistory(t, s, 2)
	if !fresh.ledger.Balance("short", models.Futures, "USDC").IsZero() {
		t.Fatal("recovery posted an extra wallet credit before backfill")
	}
	v := fixedpoint.MustFromString
	// Simulate the two durable balances returned by the backend.
	fresh.ledger.Credit("long", models.Futures, "USDC", v("9.2425"))
	fresh.ledger.Credit("short", models.Futures, "USDC", v("10.7575"))
	restarted := NewFundingScheduler(fresh, s.marketdata, s.symbols, nil, s.pool)
	last, err := restarted.loadLastRun(ctx)
	if err != nil || last["P"].IsZero() {
		t.Fatal(last, err)
	}
	restarted.tick(ctx, last)
	req := fb.snapshot()
	if len(req) != 2 || !reflect.DeepEqual(req[0], req[1]) || fresh.ledger.Balance("short", models.Futures, "USDC") != v("10.7575") {
		t.Fatal("replay mismatch", req)
	}
}

func TestFundingSchedulerStaleAndZero(t *testing.T) {
	s, fb, ch := fundingScenario(t)
	ctx := context.Background()
	v := fixedpoint.FromInt64
	last := map[string]time.Time{}
	s.marketdata.RecordTrade("S", models.Spot, v(101), v(1), time.Now().Add(-time.Hour))
	s.tick(ctx, last)
	if len(last) != 0 {
		t.Fatal("stale tick advanced clock")
	}
	s.marketdata.RecordTrade("S", models.Spot, v(101), v(1), time.Now())
	s.tick(ctx, last)
	after, err := s.loadLastRun(ctx)
	if err != nil || after["P"].IsZero() || !after["P"].Equal(last["P"]) || len(fb.snapshot()) != 0 || len(ch) != 0 {
		t.Fatal(after, last, err)
	}
	checkFundingHistory(t, s, 0)
}

func TestFundingDuplicateClockAndHistoryFailure(t *testing.T) {
	s, fb, ch := fundingScenario(t)
	ctx := context.Background()
	last := map[string]time.Time{}
	// Simulate a durable wallet commit followed by a failing history insert.
	if _, err := s.pool.Exec(ctx, `ALTER TABLE funding_payments ADD CONSTRAINT fail_write CHECK(false)`); err != nil {
		t.Fatal(err)
	}
	s.tick(ctx, last)
	if len(last) != 0 || len(ch) != 0 || len(s.pending) != 1 {
		t.Fatal("advanced clock on history failure")
	}
	checkFundingHistory(t, s, 0)
	if _, err := s.pool.Exec(ctx, `ALTER TABLE funding_payments DROP CONSTRAINT fail_write`); err != nil {
		t.Fatal(err)
	}
	s.tick(ctx, last)
	checkFundingHistory(t, s, 2)
	// Force an old due clock in the same process. No new hold or event.
	stale := map[string]time.Time{}
	s.tick(ctx, stale)
	if len(s.pending) != 0 || len(ch) != 2 || !stale["P"].Equal(last["P"]) || len(fb.snapshot()) != 2 {
		t.Fatal(stale, last, len(s.pending), len(ch))
	}
	if got := s.futures.ledger.Available("long", models.Futures, "USDC"); got != fixedpoint.MustFromString("9.2425") {
		t.Fatal("duplicate charge or stale hold", got)
	}
	checkFundingHistory(t, s, 2)
}
