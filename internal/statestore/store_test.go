package statestore

import (
	"context"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/testpg"
)

func fx(t *testing.T, s string) fixedpoint.Fixed {
	t.Helper()
	v, err := fixedpoint.FromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func restingOrder(t *testing.T, id, acct string) *models.Order {
	return &models.Order{
		ID: id, ClientOrderID: "c-" + id, Symbol: "BTC-BI2XUSD", Market: models.Futures,
		Side: models.Buy, Type: models.Limit, TimeInForce: models.GTC,
		Price: fx(t, "50000"), Quantity: fx(t, "0.5"), Filled: fx(t, "0.1"),
		Status: models.StatusPartiallyFilled, AccountID: acct, Leverage: 10, MarginMode: models.MarginIsolated,
		CreatedAt: time.Unix(1700000000, 0).UTC(), UpdatedAt: time.Unix(1700000001, 0).UTC(),
	}
}

func newStore(t *testing.T) (*Store, *risk.Ledger, *settlement.FuturesSettlement) {
	t.Helper()
	pool := testpg.Open(t, settlejournal.Schema+Schema)
	led := risk.NewLedger()
	fut := settlement.NewFuturesSettlement(led, nil, nil, nil)
	s := New(pool, led, fut)
	if _, err := s.Begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s, led, fut
}

func TestFlushAndLoadRoundTrip(t *testing.T) {
	s, led, fut := newStore(t)
	ctx := context.Background()

	if err := led.Deposit("alice", models.Futures, "BI2XUSD", fx(t, "1000")); err != nil {
		t.Fatal(err)
	}
	if err := led.Reserve("alice", models.Futures, "BI2XUSD", fx(t, "250")); err != nil {
		t.Fatal(err)
	}
	ord := restingOrder(t, "o1", "alice")
	s.Collect("BTC-BI2XUSD", models.Futures, []orderbook.OrderState{{ID: "o1", Order: ord}}, []string{"t1"})
	fut.RestorePositions([]settlement.PositionSnapshot{{Key: "alice:BTC-BI2XUSD", Position: settlement.Position{
		AccountID: "alice", Symbol: "BTC-BI2XUSD", Side: models.Buy, Size: fx(t, "0.2"),
		EntryPrice: fx(t, "49000"), Margin: fx(t, "980"), Leverage: 10, MarginMode: models.MarginIsolated}}})

	if err := s.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	snap, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Orders) != 1 {
		t.Fatalf("orders = %d", len(snap.Orders))
	}
	got := snap.Orders[0]
	if got.ID != "o1" || got.Price != ord.Price || got.Quantity != ord.Quantity || got.Filled != ord.Filled ||
		got.Leverage != 10 || got.AccountID != "alice" || got.Status != models.StatusPartiallyFilled {
		t.Fatalf("order did not round-trip: %+v", got)
	}
	key := risk.ReservedKey{Account: "alice", Market: models.Futures, Asset: "BI2XUSD"}
	if snap.Reservations[key] != fx(t, "250") {
		t.Fatalf("reservations = %v", snap.Reservations)
	}
}

func TestPositionsRoundTripAndCloseTombstone(t *testing.T) {
	s, _, _ := newStore(t)
	ctx := context.Background()
	pos := settlement.Position{AccountID: "bob", Symbol: "ETH-BI2XUSD", Side: models.Sell, Size: fx(t, "2"),
		EntryPrice: fx(t, "3000"), Margin: fx(t, "600"), Leverage: 10, MarginMode: models.MarginCross}
	if err := s.write(ctx, nil, nil, nil, []settlement.PositionSnapshot{{Key: "bob:ETH-BI2XUSD", Position: pos, Ver: 1}}); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Load(ctx)
	if err != nil || len(snap.Positions) != 1 || snap.Positions[0].Position.Size != fx(t, "2") || snap.Positions[0].Position.MarginMode != models.MarginCross {
		t.Fatalf("positions = %+v err=%v", snap.Positions, err)
	}
	// A close at a higher version removes it; a late, older snapshot cannot revive it.
	if err := s.write(ctx, nil, nil, nil, []settlement.PositionSnapshot{{Key: "bob:ETH-BI2XUSD", Closed: true, Ver: 3}}); err != nil {
		t.Fatal(err)
	}
	if err := s.write(ctx, nil, nil, nil, []settlement.PositionSnapshot{{Key: "bob:ETH-BI2XUSD", Position: pos, Ver: 2}}); err != nil {
		t.Fatal(err)
	}
	snap, _ = s.Load(ctx)
	if len(snap.Positions) != 0 {
		t.Fatalf("stale snapshot revived a closed position: %+v", snap.Positions)
	}
}

func TestStaleOrderWriteCannotOverwriteNewer(t *testing.T) {
	s, _, _ := newStore(t)
	ctx := context.Background()
	older := restingOrder(t, "o1", "alice")
	newer := restingOrder(t, "o1", "alice")
	newer.Filled = fx(t, "0.4")
	if err := s.write(ctx, map[string]pendingOrder{"o1": {state: orderbook.OrderState{ID: "o1", Order: newer}, sym: "BTC-BI2XUSD", mkt: models.Futures, ver: 5}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.write(ctx, map[string]pendingOrder{"o1": {state: orderbook.OrderState{ID: "o1", Order: older}, sym: "BTC-BI2XUSD", mkt: models.Futures, ver: 4}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	snap, _ := s.Load(ctx)
	if len(snap.Orders) != 1 || snap.Orders[0].Filled != fx(t, "0.4") {
		t.Fatalf("stale write overwrote newer state: %+v", snap.Orders)
	}
	// A removal at a newer version closes the order.
	if err := s.write(ctx, map[string]pendingOrder{"o1": {state: orderbook.OrderState{ID: "o1"}, sym: "BTC-BI2XUSD", mkt: models.Futures, ver: 6}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if snap, _ = s.Load(ctx); len(snap.Orders) != 0 {
		t.Fatalf("closed order still loaded: %+v", snap.Orders)
	}
}

func TestFailedFlushKeepsChangesForRetry(t *testing.T) {
	s, led, _ := newStore(t)
	if err := led.Deposit("alice", models.Futures, "BI2XUSD", fx(t, "100")); err != nil {
		t.Fatal(err)
	}
	if err := led.Reserve("alice", models.Futures, "BI2XUSD", fx(t, "40")); err != nil {
		t.Fatal(err)
	}
	s.Collect("BTC-BI2XUSD", models.Futures, []orderbook.OrderState{{ID: "o1", Order: restingOrder(t, "o1", "alice")}}, []string{"t1"})

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Flush(cancelled); err == nil {
		t.Fatal("flush with a cancelled context must fail")
	}
	// Nothing was durable, and nothing was lost: a later flush writes it all.
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	snap, err := s.Load(context.Background())
	if err != nil || len(snap.Orders) != 1 {
		t.Fatalf("orders after retry = %d err=%v", len(snap.Orders), err)
	}
	key := risk.ReservedKey{Account: "alice", Market: models.Futures, Asset: "BI2XUSD"}
	if snap.Reservations[key] != fx(t, "40") {
		t.Fatalf("reservation lost across failed flush: %v", snap.Reservations)
	}
}

func TestMissingFillsDetectsStateBehindJournal(t *testing.T) {
	s, _, _ := newStore(t)
	ctx := context.Background()
	j := settlejournal.New(s.pool)
	payload := `{"legs":[],"fees":[],"trade_ids":["t1","t2"]}`
	if _, _, err := j.Begin(ctx, "settle-batch:x", []string{"a", "b"}, "fp", payload); err != nil {
		t.Fatal(err)
	}
	// An aborted effect never settled, so it is not evidence.
	if _, _, err := j.Begin(ctx, "settle-batch:y", []string{"a"}, "fp2", `{"trade_ids":["t9"]}`); err != nil {
		t.Fatal(err)
	}
	if err := j.MarkAborted(ctx, "settle-batch:y", "never sent"); err != nil {
		t.Fatal(err)
	}
	// A legacy row without trade IDs must not look like missing state.
	if _, _, err := j.Begin(ctx, "settle-batch:z", []string{"a"}, "fp3", `{"legs":[],"fees":[]}`); err != nil {
		t.Fatal(err)
	}

	missing, err := s.MissingFills(ctx, 10)
	if err != nil || len(missing) != 2 || missing[0] != "t1" || missing[1] != "t2" {
		t.Fatalf("missing = %v err=%v", missing, err)
	}
	s.Collect("BTC-BI2XUSD", models.Futures, nil, []string{"t1", "t2"})
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if missing, err = s.MissingFills(ctx, 10); err != nil || len(missing) != 0 {
		t.Fatalf("missing after recording = %v err=%v", missing, err)
	}
}

func TestBeginReportsFreshOnlyOnce(t *testing.T) {
	pool := testpg.Open(t, settlejournal.Schema+Schema)
	s := New(pool, nil, nil)
	m1, err := s.Begin(context.Background())
	if err != nil || !m1.Fresh || m1.Generation != 1 {
		t.Fatalf("first begin = %+v err=%v", m1, err)
	}
	m2, err := s.Begin(context.Background())
	if err != nil || m2.Fresh || m2.Generation != 2 {
		t.Fatalf("second begin = %+v err=%v", m2, err)
	}
}

func TestCloseAccountClosesOnlyThatAccount(t *testing.T) {
	s, led, _ := newStore(t)
	ctx := context.Background()
	for _, a := range []string{"alice", "bob"} {
		if err := led.Deposit(a, models.Futures, "BI2XUSD", fx(t, "100")); err != nil {
			t.Fatal(err)
		}
		if err := led.Reserve(a, models.Futures, "BI2XUSD", fx(t, "10")); err != nil {
			t.Fatal(err)
		}
	}
	s.Collect("BTC-BI2XUSD", models.Futures, []orderbook.OrderState{
		{ID: "oa", Order: restingOrder(t, "oa", "alice")}, {ID: "ob", Order: restingOrder(t, "ob", "bob")}}, nil)
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := s.CloseAccount(ctx, "alice")
	if err != nil || n != 1 {
		t.Fatalf("CloseAccount = %d err=%v", n, err)
	}
	snap, _ := s.Load(ctx)
	if len(snap.Orders) != 1 || snap.Orders[0].AccountID != "bob" {
		t.Fatalf("orders after close = %+v", snap.Orders)
	}
	if _, ok := snap.Reservations[risk.ReservedKey{Account: "alice", Market: models.Futures, Asset: "BI2XUSD"}]; ok {
		t.Fatal("closed account kept a reservation")
	}
	if snap.Reservations[risk.ReservedKey{Account: "bob", Market: models.Futures, Asset: "BI2XUSD"}] != fx(t, "10") {
		t.Fatal("other account's reservation changed")
	}
}

// A restarted process counts versions from zero. Its writes must still replace
// the rows the previous process left, not be discarded as older.
func TestVersionsContinueAcrossRestart(t *testing.T) {
	pool := testpg.Open(t, settlejournal.Schema+Schema)
	ctx := context.Background()

	led1 := risk.NewLedger()
	fut1 := settlement.NewFuturesSettlement(led1, nil, nil, nil)
	s1 := New(pool, led1, fut1)
	if _, err := s1.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	if err := led1.Deposit("alice", models.Futures, "BI2XUSD", fx(t, "100")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ { // push every version counter well above zero
		if err := led1.Reserve("alice", models.Futures, "BI2XUSD", fx(t, "1")); err != nil {
			t.Fatal(err)
		}
		o := restingOrder(t, "o1", "alice")
		s1.Collect("BTC-BI2XUSD", models.Futures, []orderbook.OrderState{{ID: "o1", Order: o}}, nil)
		if err := s1.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// New process: empty counters, same database.
	led2 := risk.NewLedger()
	fut2 := settlement.NewFuturesSettlement(led2, nil, nil, nil)
	s2 := New(pool, led2, fut2)
	if _, err := s2.Begin(ctx); err != nil {
		t.Fatal(err)
	}
	newer := restingOrder(t, "o1", "alice")
	newer.Filled = fx(t, "0.45")
	s2.Collect("BTC-BI2XUSD", models.Futures, []orderbook.OrderState{{ID: "o1", Order: newer}}, nil)
	if err := led2.Deposit("alice", models.Futures, "BI2XUSD", fx(t, "100")); err != nil {
		t.Fatal(err)
	}
	if err := led2.Reserve("alice", models.Futures, "BI2XUSD", fx(t, "77")); err != nil {
		t.Fatal(err)
	}
	fut2.ApplyRepairedPositions([]settlement.PositionSnapshot{{Key: "alice:BTC-BI2XUSD", Position: settlement.Position{
		AccountID: "alice", Symbol: "BTC-BI2XUSD", Side: models.Buy, Size: fx(t, "1"), EntryPrice: fx(t, "1"), Margin: fx(t, "1"), Leverage: 10}}})
	if err := s2.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	snap, err := s2.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Orders) != 1 || snap.Orders[0].Filled != fx(t, "0.45") {
		t.Fatalf("the restarted process's order write was discarded: %+v", snap.Orders)
	}
	if got := snap.Reservations[risk.ReservedKey{Account: "alice", Market: models.Futures, Asset: "BI2XUSD"}]; got != fx(t, "77") {
		t.Fatalf("the restarted process's reservation write was discarded: %v", snap.Reservations)
	}
	if len(snap.Positions) != 1 {
		t.Fatalf("the restarted process's position write was discarded: %+v", snap.Positions)
	}
}
