package matching

import (
	"errors"
	"sync"
	"testing"

	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/stretchr/testify/require"
)

// recordingBus keeps every published event in order, so tests can assert on
// event types, statuses and the number of trades published.
type recordingBus struct {
	mu     sync.Mutex
	events []*models.Event
}

func (b *recordingBus) Publish(e *models.Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.events = append(b.events, e)
}

func (b *recordingBus) types() []models.EventType {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]models.EventType, 0, len(b.events))
	for _, e := range b.events {
		out = append(out, e.Type)
	}
	return out
}

func (b *recordingBus) count(t models.EventType) int {
	n := 0
	for _, typ := range b.types() {
		if typ == t {
			n++
		}
	}
	return n
}

// batchSettler implements both Settle and SettleBatch. failSettleAt fails the
// n-th single Settle call (1-based, 0 = never). failBatchAt makes SettleBatch
// fail at that trade index (-1 = never). Nothing is recorded as settled when a
// batch fails, which mirrors the real all-or-nothing settlement.
type batchSettler struct {
	mu            sync.Mutex
	failSettleAt  int
	failBatchAt   int
	settleCalls   int
	batchCalls    int
	batchTrades   []*models.Trade
	settledTrades []*models.Trade
}

func newBatchSettler() *batchSettler { return &batchSettler{failBatchAt: -1} }

func (s *batchSettler) Settle(t *models.Trade) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settleCalls++
	if s.failSettleAt != 0 && s.settleCalls == s.failSettleAt {
		return errors.New("injected settle failure")
	}
	s.settledTrades = append(s.settledTrades, t)
	return nil
}

func (s *batchSettler) SettleBatch(trades []*models.Trade) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchCalls++
	s.batchTrades = append(s.batchTrades, trades...)
	if s.failBatchAt >= 0 {
		return s.failBatchAt, errors.New("injected batch failure")
	}
	s.settledTrades = append(s.settledTrades, trades...)
	return -1, nil
}

// singleOnlySettler has no SettleBatch, so the engine must reject multi-fill
// FOK orders before any settlement happens (options and combo behaviour).
type singleOnlySettler struct {
	mu    sync.Mutex
	calls int
}

func (s *singleOnlySettler) Settle(_ *models.Trade) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return nil
}

func fokTaker(symbol, price, qty string) *models.Order {
	o := takerOrder(symbol, price, qty)
	o.Type = models.FOK
	return o
}

const fokSymbol = "BI2X-BI2XUSD"

// restAsks places one 1-unit ask at each price and drains the resulting events.
func restAsks(t *testing.T, eng *Engine, bus *recordingBus, prices ...string) {
	t.Helper()
	for _, px := range prices {
		_, err := eng.Submit(testOrder(fokSymbol, models.Sell, px, "1"))
		require.NoError(t, err)
	}
	bus.mu.Lock()
	bus.events = nil
	bus.mu.Unlock()
}

func TestFOKMultiFill_BatchSuccessPublishesAllFills(t *testing.T) {
	sh := newBatchSettler()
	bus := &recordingBus{}
	eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
	defer eng.Stop()
	restAsks(t, eng, bus, "100", "101", "102")

	trades, err := eng.Submit(fokTaker(fokSymbol, "102", "3"))
	require.NoError(t, err)
	require.Len(t, trades, 3)
	require.Equal(t, 1, sh.batchCalls, "all three fills settle as one batch")
	require.Equal(t, 0, sh.settleCalls, "per-fill Settle must not be used for FOK batches")
	require.Len(t, sh.settledTrades, 3)

	require.Equal(t, 3, bus.count(models.EventTrade))
	require.Equal(t, 0, bus.count(models.EventTradeSettlementFailed))
	require.Equal(t, 0, bus.count(models.EventOrderCancelled), "a successful FOK must not be reported cancelled")
}

// A failure at a later fill inside the batch must publish no trade, must not
// report the taker as filled, and must leave the book untouched.
func TestFOKMultiFill_BatchFailureAtLaterFillLeavesNoPublishedFills(t *testing.T) {
	for _, idx := range []int{0, 1, 2} {
		t.Run(map[int]string{0: "first", 1: "second", 2: "third"}[idx], func(t *testing.T) {
			sh := newBatchSettler()
			sh.failBatchAt = idx
			bus := &recordingBus{}
			eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
			defer eng.Stop()
			restAsks(t, eng, bus, "100", "101", "102")

			trades, err := eng.Submit(fokTaker(fokSymbol, "102", "3"))
			require.Error(t, err)
			require.True(t, errors.Is(err, orderbook.ErrSettlementFailed), "want ErrSettlementFailed, got %v", err)
			require.Empty(t, trades, "no fill from a failed FOK batch may be returned as success")

			require.Equal(t, 0, bus.count(models.EventTrade), "no trade may be published as settled")
			require.Equal(t, 1, bus.count(models.EventTradeSettlementFailed))
			require.Equal(t, 1, bus.count(models.EventOrderCancelled))
			require.Equal(t, 0, bus.count(models.EventOrderFilled))

			bids, asks := eng.Depth(10)
			require.Empty(t, bids)
			require.Len(t, asks, 3, "all three asks must still rest after the batch failed")
			for _, a := range asks {
				require.Equal(t, "1", a.TotalQuantity.String())
			}
		})
	}
}

// After a settlement failure the symbol is halted. Submitting another order
// while halted must be refused, not matched.
func TestFOKMultiFill_FailureHaltsSymbol(t *testing.T) {
	sh := newBatchSettler()
	sh.failBatchAt = 0
	bus := &recordingBus{}
	eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
	defer eng.Stop()
	restAsks(t, eng, bus, "100", "101")

	_, err := eng.Submit(fokTaker(fokSymbol, "101", "2"))
	require.True(t, errors.Is(err, orderbook.ErrSettlementFailed))

	callsBefore := sh.batchCalls
	sh.failBatchAt = -1
	trades, err := eng.Submit(fokTaker(fokSymbol, "101", "1"))
	require.Error(t, err, "a halted symbol must refuse new orders")
	require.Empty(t, trades)
	require.Equal(t, callsBefore, sh.batchCalls, "the refused order must not reach settlement")
	require.Equal(t, 0, sh.settleCalls)
}

// A single-fill FOK whose one settlement fails is refused and leaves the
// resting maker in place.
func TestFOKSingleFill_SettleFailureLeavesMakerResting(t *testing.T) {
	sh := newBatchSettler()
	sh.failSettleAt = 1
	bus := &recordingBus{}
	eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
	defer eng.Stop()
	restAsks(t, eng, bus, "100")

	trades, err := eng.Submit(fokTaker(fokSymbol, "100", "1"))
	require.Error(t, err)
	require.Empty(t, trades)
	require.Equal(t, 0, bus.count(models.EventTrade))
	require.Equal(t, 1, bus.count(models.EventTradeSettlementFailed))

	_, asks := eng.Depth(10)
	require.Len(t, asks, 1)
	require.Equal(t, "1", asks[0].TotalQuantity.String())
}

// A handler without SettleBatch must reject a multi-fill FOK before any
// settlement call, with the book unchanged. Options and combo use this path.
func TestFOKMultiFill_WithoutBatchHandlerRejectedBeforeAnyChange(t *testing.T) {
	sh := &singleOnlySettler{}
	bus := &recordingBus{}
	eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
	defer eng.Stop()
	restAsks(t, eng, bus, "100", "101")

	trades, err := eng.Submit(fokTaker(fokSymbol, "101", "2"))
	require.True(t, errors.Is(err, orderbook.ErrFOKNotAtomic), "want ErrFOKNotAtomic, got %v", err)
	require.Empty(t, trades)
	require.Equal(t, 0, sh.calls, "no settlement may run for a rejected FOK")
	require.Equal(t, 0, bus.count(models.EventTrade))
	require.Equal(t, 0, bus.count(models.EventTradeSettlementFailed))

	_, asks := eng.Depth(10)
	require.Len(t, asks, 2, "both asks must still rest")
}

// A single-fill FOK does not need a batch handler, so it still works there.
func TestFOKSingleFill_WithoutBatchHandlerStillFills(t *testing.T) {
	sh := &singleOnlySettler{}
	bus := &recordingBus{}
	eng := NewEngine(fokSymbol, models.Spot, bus, sh, nil, 0)
	defer eng.Stop()
	restAsks(t, eng, bus, "100")

	trades, err := eng.Submit(fokTaker(fokSymbol, "100", "1"))
	require.NoError(t, err)
	require.Len(t, trades, 1)
	require.Equal(t, 1, sh.calls)
}
