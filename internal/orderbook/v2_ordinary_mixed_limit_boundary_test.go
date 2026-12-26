package orderbook

import (
	"errors"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// A real Book fixture for price/FIFO and the pre-apply fill boundary. The
// in-memory fake's funds decision is not wallet accounting or execution
// authority. In production only a verified same-transaction receipt may
// permit the Book to apply a mixed fill.
func TestV2OrdinaryMixedLimitFirstRefusalDoesNotSkipOrApply(t *testing.T) {
	for _, tc := range []struct {
		name         string
		open, close  models.OrderSide
		worse, limit int64
	}{
		{"long_closer_sell_long_opener_buy", models.Buy, models.Sell, 99, 99},
		{"short_closer_buy_short_opener_sell", models.Sell, models.Buy, 101, 101},
	} {
		for _, funded := range []bool{true, false} {
			label := "/shortfall"
			if funded {
				label = "/fake_gate_accept"
			}
			t.Run(tc.name+label, func(t *testing.T) {
				const symbol = "BTC-BI2XUSD"
				b := New(symbol, models.Futures)
				newOrder := func(id string, side models.OrderSide, price, ordinal int64) *models.Order {
					return &models.Order{ID: id, ClientOrderID: id, AccountID: id, Symbol: symbol, Market: models.Futures,
						Type: models.Limit, TimeInForce: models.GTC, Side: side, Price: fp.FromInt64(price), Quantity: fp.FromInt64(1),
						Status: models.StatusOpen, Leverage: 10, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", CreatedAt: time.Unix(0, ordinal)}
				}
				first := newOrder("best-oldest-opener", tc.open, 100, 2)
				later := newOrder("best-later-opener", tc.open, 100, 3)
				worse := newOrder("worse-opener", tc.open, tc.worse, 1)
				if e := b.Restore([]*models.Order{worse, later, first}); e != nil {
					t.Fatal(e)
				}
				closer := newOrder("voluntary-closer", tc.close, tc.limit, 4)
				closer.Status, closer.ReduceOnly = models.StatusPending, true
				b.SetReduceOnlyCapacity(func(o *models.Order) (fp.Fixed, string) {
					if o.ID == closer.ID && o.AccountID == closer.AccountID && o.ReduceOnly {
						return fp.FromInt64(1), "existing-closer-lot"
					}
					return 0, ""
				})
				short := errors.New("synthetic authoritative mixed shortfall")
				calls := 0
				b.SetFillGate(func(x *models.Trade) error {
					calls++
					if x.MakerOrderID != first.ID || x.TakerOrderID != closer.ID || x.MakerSide != tc.open || x.Quantity != fp.FromInt64(1) || x.Price != fp.FromInt64(100) || len(x.PeerReductions) != 0 {
						t.Fatal("different maker, quantity, or price attempted", x)
					}
					if !funded {
						// Do not use an unavailable-maker/ReduceOnly exception:
						// the legacy loop would cancel and continue.
						return short
					}
					return nil
				})
				trades, canceledMakers, e := b.Submit(closer)
				if calls != 1 || len(canceledMakers) != 0 {
					t.Fatal("later maker attempted or removed", calls, len(canceledMakers))
				}
				for _, m := range []*models.Order{later, worse} {
					row, ok := b.OrderByID(m.ID)
					if !ok || row.Status != models.StatusOpen || row.Filled != 0 {
						t.Fatal("unrelated opener mutated", m.ID)
					}
				}
				top, live := b.OrderByID(first.ID)
				if funded {
					if e != nil || len(trades) != 1 || live || closer.Filled != fp.FromInt64(1) || closer.Status != models.StatusFilled {
						t.Fatal("fake gate acceptance did not apply one matching fill", e)
					}
				} else {
					// Local ephemeral submit status is not a canonical cancellation.
					if _, rested := b.OrderByID(closer.ID); rested || closer.Status != models.StatusCancelled {
						t.Fatal("refused aggressor incorrectly rested in local Book")
					}
					if !errors.Is(e, short) || !errors.Is(e, ErrSettlementFailed) || len(trades) != 0 || !live || top.Filled != 0 || top.Status != models.StatusOpen || closer.Filled != 0 {
						t.Fatal("one refused first match applied or skipped", e)
					}
				}
			})
		}
	}
}
