package orderbook

import (
	"errors"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// fokBook rests two asks, 1 @ 100 (m1) and 1 @ 101 (m2).
func fokBook(t *testing.T) *Book {
	t.Helper()
	b := New("BTC-USDT", models.Spot)
	for _, o := range []*models.Order{
		mkOrder("m1", models.Sell, models.Limit, "100", "1"),
		mkOrder("m2", models.Sell, models.Limit, "101", "1"),
	} {
		if _, _, err := b.Submit(o); err != nil {
			t.Fatalf("rest %s: %v", o.ID, err)
		}
	}
	return b
}

// bookSnapshot captures what a failed FOK must not change: resting quantities,
// maker fills, and the best ask.
func bookSnapshot(t *testing.T, b *Book) string {
	t.Helper()
	_, asks := b.Depth(10)
	s := ""
	for _, l := range asks {
		s += l.Price.String() + ":" + l.TotalQuantity.String() + ";"
	}
	for _, id := range []string{"m1", "m2"} {
		o, ok := b.OrderByID(id)
		if !ok {
			t.Fatalf("maker %s missing from book", id)
		}
		s += id + "=" + o.Filled.String() + "/" + string(o.Status) + ";"
	}
	return s
}

func fokTaker(qty string) *models.Order {
	return mkOrder("t", models.Buy, models.FOK, "101", qty)
}

func TestFOK_MultiFillBatchSuccessAppliesAllFills(t *testing.T) {
	b := fokBook(t)
	var batches [][]*models.Trade
	b.SetFillGate(func(*models.Trade) error { t.Fatal("per-fill gate must not run for a batch"); return nil })
	b.SetBatchGate(func(trades []*models.Trade) (int, error) {
		batches = append(batches, trades)
		return 0, nil
	})

	taker := fokTaker("2")
	trades, _, err := b.Submit(taker)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if len(trades) != 2 || len(batches) != 1 || len(batches[0]) != 2 {
		t.Fatalf("want 2 trades settled in one batch, got trades=%d batches=%d", len(trades), len(batches))
	}
	if taker.Status != models.StatusFilled || !taker.Filled.Equal(fixedpoint.MustFromString("2")) {
		t.Errorf("taker status=%s filled=%s, want filled 2", taker.Status, taker.Filled)
	}
	if _, ok := b.OrderByID("m1"); ok {
		t.Error("m1 should be removed after full fill")
	}
}

func TestFOK_MultiFillBatchFailureLeavesBookUnchanged(t *testing.T) {
	b := fokBook(t)
	before := bookSnapshot(t, b)
	settleErr := errors.New("seller short on margin")
	b.SetFillGate(func(*models.Trade) error { return nil })
	var seen []*models.Trade
	b.SetBatchGate(func(trades []*models.Trade) (int, error) {
		seen = trades
		return 1, settleErr // second fill fails
	})

	taker := fokTaker("2")
	trades, cancelled, err := b.Submit(taker)
	if err == nil {
		t.Fatal("expected settlement failure")
	}
	var sf *SettlementFailedError
	if !errors.As(err, &sf) || !errors.Is(err, settleErr) {
		t.Fatalf("want SettlementFailedError wrapping cause, got %v", err)
	}
	if sf.Trade != seen[1] {
		t.Error("failure should identify the second planned trade")
	}
	if len(trades) != 0 || len(cancelled) != 0 {
		t.Errorf("no fill may be returned on failure: trades=%d cancelled=%d", len(trades), len(cancelled))
	}
	if taker.Status != models.StatusCancelled || !taker.Filled.IsZero() {
		t.Errorf("taker status=%s filled=%s, want cancelled with no fill", taker.Status, taker.Filled)
	}
	if after := bookSnapshot(t, b); after != before {
		t.Errorf("book changed after failed FOK:\n before %s\n after  %s", before, after)
	}
}

func TestFOK_MultiFillWithoutBatchGateRejectedBeforeChange(t *testing.T) {
	b := fokBook(t)
	before := bookSnapshot(t, b)
	b.SetFillGate(func(*models.Trade) error { return nil })

	taker := fokTaker("2")
	trades, _, err := b.Submit(taker)
	if !errors.Is(err, ErrFOKNotAtomic) {
		t.Fatalf("want ErrFOKNotAtomic, got %v", err)
	}
	if len(trades) != 0 || taker.Status != models.StatusCancelled {
		t.Errorf("want no trades and cancelled taker, got trades=%d status=%s", len(trades), taker.Status)
	}
	if after := bookSnapshot(t, b); after != before {
		t.Errorf("book changed by rejected FOK:\n before %s\n after  %s", before, after)
	}
}

func TestFOK_SingleFillFailureLeavesBookUnchanged(t *testing.T) {
	b := fokBook(t)
	before := bookSnapshot(t, b)
	b.SetFillGate(func(*models.Trade) error { return errors.New("buyer short") })

	taker := fokTaker("1")
	trades, _, err := b.Submit(taker)
	if err == nil || len(trades) != 0 {
		t.Fatalf("want failure with no trades, got trades=%d err=%v", len(trades), err)
	}
	if after := bookSnapshot(t, b); after != before {
		t.Errorf("book changed after failed single fill:\n before %s\n after  %s", before, after)
	}
}

func TestFOK_SelfMakerCancelledOnlyWhenSettlementSucceeds(t *testing.T) {
	b := New("BTC-USDT", models.Spot)
	self := mkOrder("self", models.Sell, models.Limit, "100", "1")
	self.AccountID = "acct-t"
	other := mkOrder("m1", models.Sell, models.Limit, "100", "1")
	for _, o := range []*models.Order{self, other} {
		if _, _, err := b.Submit(o); err != nil {
			t.Fatalf("rest %s: %v", o.ID, err)
		}
	}
	b.SetFillGate(func(*models.Trade) error { return errors.New("refused") })
	if _, _, err := b.Submit(fokTaker("1")); err == nil {
		t.Fatal("expected refusal")
	}
	if _, ok := b.OrderByID("self"); !ok {
		t.Fatal("self-trade maker must stay resting when the FOK fails")
	}

	b.SetFillGate(func(*models.Trade) error { return nil })
	taker := fokTaker("1")
	trades, cancelled, err := b.Submit(taker)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if len(trades) != 1 || trades[0].MakerOrderID != "m1" {
		t.Fatalf("want one fill against m1, got %+v", trades)
	}
	if len(cancelled) != 1 || cancelled[0].ID != "self" {
		t.Fatalf("want self maker cancelled, got %+v", cancelled)
	}
}
