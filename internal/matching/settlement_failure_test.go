package matching

import (
	"errors"
	"sync"
	"testing"

	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/stretchr/testify/require"
)

// failOnNthSettle is a SettlementHandler that succeeds for every trade except
// the failAt-th call (1-based), which returns an error. It records every trade
// it was asked to settle, so tests can check which fills were attempted.
type failOnNthSettle struct {
	mu      sync.Mutex
	failAt  int
	calls   int
	trades  []*models.Trade
	settled []*models.Trade
}

func (f *failOnNthSettle) Settle(t *models.Trade) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.trades = append(f.trades, t)
	if f.calls == f.failAt {
		return errors.New("injected settlement failure")
	}
	f.settled = append(f.settled, t)
	return nil
}

// takerOrder is testOrder for the incoming side. It uses a different account
// from the resting makers, because the engine cancels same-account makers
// (self-trade prevention) instead of filling them.
func takerOrder(symbol string, price, qty string) *models.Order {
	o := testOrder(symbol, models.Buy, price, qty)
	o.AccountID = "acc-taker"
	return o
}

// TestSettlementFailure_LaterMakerFillFails covers an incoming buy that sweeps
// three resting asks. The second fill fails. The first fill stays committed,
// the failed and unattempted fills are not applied, and the taker is refused
// with an error rather than a success response.
func TestSettlementFailure_LaterMakerFillFails(t *testing.T) {
	sh := &failOnNthSettle{failAt: 2}
	bus := newCapturingBus()
	eng := NewEngine("BI2X-BI2XUSD", models.Spot, bus, sh, nil, 0)
	defer eng.Stop()

	for _, px := range []string{"100", "101", "102"} {
		_, err := eng.Submit(testOrder("BI2X-BI2XUSD", models.Sell, px, "1"))
		require.NoError(t, err)
	}
	// Drain the events from the resting orders so later assertions are clear.
	for len(bus.seqs) > 0 {
		<-bus.seqs
	}

	taker := takerOrder("BI2X-BI2XUSD", "102", "3")
	trades, snap, err := eng.SubmitSnapshot(taker)

	require.Error(t, err)
	require.True(t, errors.Is(err, orderbook.ErrSettlementFailed), "want ErrSettlementFailed, got %v", err)
	// Only the fill that settled is returned. The refused fill and the
	// unattempted third fill are absent, and the taker is Cancelled, not Filled.
	require.Len(t, trades, 1, "only the settled fill is returned")
	require.Equal(t, "100", trades[0].Price.String())
	require.NotNil(t, snap)
	require.Equal(t, models.StatusCancelled, snap.Status)
	require.Equal(t, 2, sh.calls, "the third fill must not be attempted after the second fails")
	require.Len(t, sh.settled, 1, "only the first fill settles")
	require.Equal(t, "100", sh.settled[0].Price.String())

	// A settlement failure halts the symbol. Resume it to inspect the book.
	// The 101 ask failed and must still rest. The 102 ask was never touched. A
	// follow-up buy of 2 at 102 must fill exactly 101 and 102.
	sh.failAt = -1
	eng.Resume()
	follow, err := eng.Submit(takerOrder("BI2X-BI2XUSD", "102", "2"))
	require.NoError(t, err)
	require.Len(t, follow, 2)
	require.Equal(t, "101", follow[0].Price.String())
	require.Equal(t, "102", follow[1].Price.String())
}

// TestSettlementFailure_FirstFillFails checks a failure before any fill has
// settled. Nothing may be applied and the whole sweep is refused. The resting
// makers must remain in the book at their original sizes.
func TestSettlementFailure_FirstFillFails(t *testing.T) {
	sh := &failOnNthSettle{failAt: 1}
	bus := newCapturingBus()
	eng := NewEngine("BI2X-BI2XUSD", models.Spot, bus, sh, nil, 0)
	defer eng.Stop()

	_, err := eng.Submit(testOrder("BI2X-BI2XUSD", models.Sell, "100", "1"))
	require.NoError(t, err)

	_, err = eng.Submit(takerOrder("BI2X-BI2XUSD", "100", "1"))
	require.Error(t, err)
	require.True(t, errors.Is(err, orderbook.ErrSettlementFailed))
	require.Empty(t, sh.settled)

	// The symbol is halted after the failure. Resume it to check the book.
	sh.failAt = -1
	eng.Resume()
	follow, err := eng.Submit(takerOrder("BI2X-BI2XUSD", "100", "1"))
	require.NoError(t, err)
	require.Len(t, follow, 1)
	require.Equal(t, "1", follow[0].Quantity.String())
}
