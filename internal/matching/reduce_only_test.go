package matching

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

const reduceOnlySymbol = "BTC-USDC"

func roOrder(id, account string, side models.OrderSide, typ models.OrderType, price, size int64, ro bool) *models.Order {
	return &models.Order{
		ID: id, AccountID: account, Symbol: reduceOnlySymbol, Market: models.Futures,
		Side: side, Type: typ, Price: fixedpoint.FromInt64(price), Quantity: fixedpoint.FromInt64(size),
		ReduceOnly: ro, Leverage: 10, TimeInForce: models.GTC, CreatedAt: time.Now(),
	}
}

func roLedger() *risk.Ledger {
	l := risk.NewLedger()
	for _, a := range []string{"position", "peer", "taker", "fallback"} {
		l.Credit(a, models.Futures, "USDC", fixedpoint.FromInt64(10000))
	}
	return l
}

func roPositionFill(t *testing.T, s *settlement.FuturesSettlement, id string, side models.OrderSide, size int64) {
	t.Helper()
	buyer, seller := "position", "peer"
	if side == models.Sell {
		buyer, seller = seller, buyer
	}
	require.NoError(t, s.Settle(&models.Trade{
		ID: id, Symbol: reduceOnlySymbol, Market: models.Futures, Price: fixedpoint.FromInt64(100),
		Quantity: fixedpoint.FromInt64(size), MakerSide: models.Sell,
		BuyOrder:  roOrder(id+"-buy", buyer, models.Buy, models.Limit, 100, size, false),
		SellOrder: roOrder(id+"-sell", seller, models.Sell, models.Limit, 100, size, false),
	}))
}

func roSubmit(t *testing.T, e *Engine, o *models.Order) ([]*models.Trade, *models.Order) {
	t.Helper()
	trades, snap, err := e.SubmitSnapshot(o)
	require.NoError(t, err)
	require.False(t, e.IsHalted())
	return trades, snap
}

func roEvents(bus *recordingBus, id string) []models.EventType {
	bus.mu.Lock()
	defer bus.mu.Unlock()
	var types []models.EventType
	for _, e := range bus.events {
		if e.Order != nil && e.Order.ID == id {
			types = append(types, e.Type)
		}
	}
	return types
}

func TestReduceOnlyMakerClampsToRemainingLongAndShort(t *testing.T) {
	for _, sides := range []struct{ position, close models.OrderSide }{
		{models.Buy, models.Sell}, {models.Sell, models.Buy},
	} {
		t.Run(string(sides.position), func(t *testing.T) {
			l := roLedger()
			s := settlement.NewFuturesSettlement(l, nil, nil, nil)
			roPositionFill(t, s, "open", sides.position, 3)
			// A close has no separately owned lock; releasing it must not
			// touch this independent reservation on the same quote wallet.
			locked := fixedpoint.FromInt64(7)
			require.NoError(t, l.Reserve("position", models.Futures, "USDC", locked))
			bus := &recordingBus{}
			checker := risk.NewChecker(l)
			var released []string
			e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, func(o *models.Order) {
				released = append(released, o.ID)
				checker.Release(o)
			}, 0)
			defer e.Stop()
			_, old := roSubmit(t, e, roOrder("resting-close", "position", sides.close, models.Limit, 100, 3, true))
			require.Equal(t, models.StatusOpen, old.Status)
			first, _ := roSubmit(t, e, roOrder("first", "taker", sides.position, models.Market, 0, 1, false))
			require.Len(t, first, 1)
			require.Equal(t, fixedpoint.FromInt64(2), s.GetPosition("position", reduceOnlySymbol).Size)
			stillResting, ok := e.OrderByID(old.ID)
			require.True(t, ok)
			require.Equal(t, models.StatusPartiallyFilled, stillResting.Status)
			require.Equal(t, old.ReduceOnlyGeneration, stillResting.ReduceOnlyGeneration)
			roPositionFill(t, s, "another-close", sides.close, 1)
			_, _ = roSubmit(t, e, roOrder("next-maker", "fallback", sides.close, models.Limit, 100, 1, false))
			trades, snap := roSubmit(t, e, roOrder("second", "taker", sides.position, models.Market, 0, 2, false))
			require.Len(t, trades, 2)
			require.Equal(t, old.ID, trades[0].MakerOrderID, "capped maker keeps price-time priority")
			require.Equal(t, fixedpoint.FromInt64(1), trades[0].Quantity)
			require.Equal(t, "next-maker", trades[1].MakerOrderID)
			require.Equal(t, models.StatusFilled, snap.Status)
			require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
			_, ok = e.OrderByID(old.ID)
			require.False(t, ok)
			require.Equal(t, []string{old.ID}, released)
			require.Equal(t, locked, l.Reserved("position", models.Futures, "USDC"))
			require.Equal(t, []models.EventType{models.EventOrderOpen, models.EventOrderPartial, models.EventOrderPartial, models.EventOrderCancelled}, roEvents(bus, old.ID))
			require.Zero(t, bus.count(models.EventTradeSettlementFailed))
		})
	}
}

func TestReduceOnlyStaleTakerUsesCurrentCapacityAndCancelsRemainder(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 2)
	old := s.GetPosition("position", reduceOnlySymbol).ReduceOnlyGeneration()
	roPositionFill(t, s, "shrink", models.Sell, 1)
	bus := &recordingBus{}
	e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, nil, 0)
	defer e.Stop()
	_, _ = roSubmit(t, e, roOrder("opp", "peer", models.Buy, models.Limit, 100, 2, false))
	close := roOrder("queued", "position", models.Sell, models.Limit, 100, 2, true)
	close.ReduceOnlyGeneration = old
	trades, snap := roSubmit(t, e, close)
	require.Len(t, trades, 1)
	require.Equal(t, fixedpoint.FromInt64(1), trades[0].Quantity)
	require.Equal(t, models.StatusCancelled, snap.Status, "surplus must not rest or flip the original position")
	require.Equal(t, orderbook.ReduceOnlyCancellationReason, snap.RejectReason)
	require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
	_, ok := e.OrderByID(close.ID)
	require.False(t, ok)
	require.Equal(t, []models.EventType{models.EventOrderPartial, models.EventOrderCancelled}, roEvents(bus, close.ID))
}

func TestReduceOnlyCompetingOrdersPreserveFOKAtomicity(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 2)
	bus := &recordingBus{}
	e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, nil, 0)
	defer e.Stop()
	for _, id := range []string{"older", "newer"} {
		_, _ = roSubmit(t, e, roOrder(id, "position", models.Sell, models.Limit, 100, 2, true))
	}
	trades, snap, err := e.SubmitSnapshot(roOrder("fok-ineligible", "taker", models.Buy, models.FOK, 100, 3, false))
	require.ErrorIs(t, err, orderbook.ErrFOKNotFilled)
	require.Empty(t, trades)
	require.Equal(t, models.StatusCancelled, snap.Status)
	require.Len(t, e.AllOrders(), 2)
	require.Equal(t, fixedpoint.FromInt64(2), s.GetPosition("position", reduceOnlySymbol).Size)
	require.Zero(t, bus.count(models.EventTrade))

	_, _ = roSubmit(t, e, roOrder("valid-maker", "fallback", models.Sell, models.Limit, 100, 1, false))
	trades, snap = roSubmit(t, e, roOrder("fok-eligible", "taker", models.Buy, models.FOK, 100, 3, false))
	require.Len(t, trades, 2)
	require.Equal(t, "older", trades[0].MakerOrderID)
	require.Equal(t, "valid-maker", trades[1].MakerOrderID)
	require.Equal(t, models.StatusFilled, snap.Status)
	require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
	require.Equal(t, []models.EventType{models.EventOrderOpen, models.EventOrderCancelled}, roEvents(bus, "newer"))
	require.Zero(t, bus.count(models.EventTradeSettlementFailed))
}

func TestReduceOnlyFOKCountsOrdinaryFillsAgainstSamePosition(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Sell, 2)
	e := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, s, nil, 0)
	defer e.Stop()
	_, _ = roSubmit(t, e, roOrder("ordinary", "position", models.Buy, models.Limit, 100, 1, false))
	_, _ = roSubmit(t, e, roOrder("constrained", "position", models.Buy, models.Limit, 100, 2, true))
	_, _ = roSubmit(t, e, roOrder("fallback", "fallback", models.Buy, models.Limit, 100, 2, false))
	trades, snap := roSubmit(t, e, roOrder("fok", "taker", models.Sell, models.FOK, 100, 4, false))
	require.Equal(t, models.StatusFilled, snap.Status)
	require.Len(t, trades, 3)
	require.Equal(t, "constrained", trades[1].MakerOrderID)
	require.Equal(t, fixedpoint.FromInt64(1), trades[1].Quantity)
	require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
}

type roRaceSettlement struct {
	*settlement.FuturesSettlement
	beforeFill func()
}

func (s *roRaceSettlement) Settle(trade *models.Trade) error {
	if s.beforeFill != nil {
		s.beforeFill()
		s.beforeFill = nil
	}
	return s.FuturesSettlement.Settle(trade)
}

func TestReduceOnlySettlementRaceCancelsStaleSideWithoutHalting(t *testing.T) {
	for _, ownerWasMaker := range []bool{true, false} {
		name := "taker"
		if ownerWasMaker {
			name = "maker"
		}
		t.Run(name, func(t *testing.T) {
			s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
			roPositionFill(t, s, "open", models.Buy, 1)
			handler := &roRaceSettlement{FuturesSettlement: s, beforeFill: func() {
				s.ClosePosition("external-close", "position", reduceOnlySymbol, "USDC", fixedpoint.FromInt64(100), 0)
			}}
			bus := &recordingBus{}
			e := NewEngine(reduceOnlySymbol, models.Futures, bus, handler, nil, 0)
			defer e.Stop()
			if ownerWasMaker {
				_, _ = roSubmit(t, e, roOrder("stale", "position", models.Sell, models.Limit, 100, 1, true))
				_, _ = roSubmit(t, e, roOrder("next", "fallback", models.Sell, models.Limit, 101, 1, false))
				trades, _ := roSubmit(t, e, roOrder("market", "taker", models.Buy, models.Market, 0, 1, false))
				require.Len(t, trades, 1)
				require.Equal(t, "next", trades[0].MakerOrderID)
				require.Equal(t, []models.EventType{models.EventOrderOpen, models.EventOrderCancelled}, roEvents(bus, "stale"))
			} else {
				_, _ = roSubmit(t, e, roOrder("opp", "peer", models.Buy, models.Limit, 100, 1, false))
				trades, snap := roSubmit(t, e, roOrder("stale", "position", models.Sell, models.Market, 0, 1, true))
				require.Empty(t, trades)
				require.Equal(t, models.StatusCancelled, snap.Status)
				require.Equal(t, []models.EventType{models.EventOrderCancelled}, roEvents(bus, "stale"))
				opp, ok := e.OrderByID("opp")
				require.True(t, ok)
				require.True(t, opp.Filled.IsZero())
			}
			require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
			require.Zero(t, bus.count(models.EventTradeSettlementFailed))
		})
	}
}

func TestReduceOnlyRestoredOrderDoesNotCloseNewPosition(t *testing.T) {
	l := roLedger()
	s := settlement.NewFuturesSettlement(l, nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 1)
	e := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, s, nil, 0)
	_, old := roSubmit(t, e, roOrder("old-close", "position", models.Sell, models.Limit, 100, 1, true))
	ordersJSON, err := json.Marshal(e.AllOrders())
	require.NoError(t, err)
	e.Stop()

	roPositionFill(t, s, "flat", models.Sell, 1)
	roPositionFill(t, s, "new-open", models.Buy, 1)
	positionsJSON, err := json.Marshal(s.DrainPositions())
	require.NoError(t, err)
	var orders []*models.Order
	var positions []settlement.PositionSnapshot
	require.NoError(t, json.Unmarshal(ordersJSON, &orders))
	require.NoError(t, json.Unmarshal(positionsJSON, &positions))
	require.Equal(t, old.ReduceOnlyGeneration, orders[0].ReduceOnlyGeneration)
	restored := settlement.NewFuturesSettlement(l, nil, nil, nil)
	restored.RestorePositions(positions)
	bus := &recordingBus{}
	e2 := NewEngine(reduceOnlySymbol, models.Futures, bus, restored, nil, 10)
	defer e2.Stop()
	require.NoError(t, e2.Restore(orders))
	trades, _ := roSubmit(t, e2, roOrder("market", "taker", models.Buy, models.Market, 0, 1, false))
	require.Empty(t, trades)
	now := restored.GetPosition("position", reduceOnlySymbol)
	require.Equal(t, fixedpoint.FromInt64(1), now.Size)
	require.NotEqual(t, old.ReduceOnlyGeneration, now.ReduceOnlyGeneration())
	require.Equal(t, []models.EventType{models.EventOrderCancelled}, roEvents(bus, old.ID))

	_, _ = roSubmit(t, e2, roOrder("new-close", "position", models.Sell, models.Limit, 100, 1, true))
	trades, _ = roSubmit(t, e2, roOrder("market2", "taker", models.Buy, models.Market, 0, 1, false))
	require.Len(t, trades, 1)
	require.Nil(t, restored.GetPosition("position", reduceOnlySymbol))
}

func TestReduceOnlyStopActivationAfterPositionClosedDoesNotTrade(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 1)
	bus := &recordingBus{}
	e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, nil, 0)
	defer e.Stop()
	stop := roOrder("stop", "position", models.Sell, models.Stop, 0, 1, true)
	stop.StopPrice = fixedpoint.FromInt64(95)
	_, _ = roSubmit(t, e, stop)
	roPositionFill(t, s, "flat", models.Sell, 1)
	_, _ = roSubmit(t, e, roOrder("opp", "peer", models.Buy, models.Limit, 95, 1, false))
	require.Empty(t, e.CheckMarkPriceTriggers(fixedpoint.FromInt64(94)))
	require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
	require.Equal(t, []models.EventType{models.EventOrderOpen, models.EventOrderCancelled}, roEvents(bus, "stop"))
	opp, ok := e.OrderByID("opp")
	require.True(t, ok)
	require.True(t, opp.Filled.IsZero())
	require.False(t, e.IsHalted())
}

func TestReduceOnlyTakerFOKIsAllOrNothing(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 2)
	bus := &recordingBus{}
	e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, nil, 0)
	defer e.Stop()
	_, _ = roSubmit(t, e, roOrder("bid1", "peer", models.Buy, models.Limit, 100, 1, false))
	_, _ = roSubmit(t, e, roOrder("bid2", "fallback", models.Buy, models.Limit, 100, 2, false))

	trades, snap, err := e.SubmitSnapshot(roOrder("oversized", "position", models.Sell, models.FOK, 100, 3, true))
	require.ErrorIs(t, err, orderbook.ErrFOKNotFilled)
	require.Empty(t, trades)
	require.Equal(t, models.StatusCancelled, snap.Status)
	require.Equal(t, fixedpoint.FromInt64(2), s.GetPosition("position", reduceOnlySymbol).Size)
	require.Zero(t, bus.count(models.EventTrade))
	trades, snap = roSubmit(t, e, roOrder("exact", "position", models.Sell, models.FOK, 100, 2, true))
	require.Len(t, trades, 2)
	require.Equal(t, models.StatusFilled, snap.Status)
	require.Nil(t, s.GetPosition("position", reduceOnlySymbol))
}

func TestReduceOnlyRestorePreservesEligibleOrder(t *testing.T) {
	l := roLedger()
	f := settlement.NewFuturesSettlement(l, nil, nil, nil)
	roPositionFill(t, f, "open", models.Buy, 1)
	e := NewEngine(reduceOnlySymbol, models.Futures, &recordingBus{}, f, nil, 0)
	defer e.Stop()
	_, _ = roSubmit(t, e, roOrder("original", "position", models.Sell, models.PostOnly, 100, 1, true))
	savedOrders := e.AllOrders()
	e.Stop()

	r := settlement.NewFuturesSettlement(l, nil, nil, nil)
	r.RestorePositions(f.DrainPositions())
	bus := &recordingBus{}
	e2 := NewEngine(reduceOnlySymbol, models.Futures, bus, r, nil, 10)
	defer e2.Stop()
	require.NoError(t, e2.Restore(savedOrders))
	trades, _ := roSubmit(t, e2, roOrder("buyer", "taker", models.Buy, models.Market, 0, 1, false))
	require.Len(t, trades, 1)
	require.Equal(t, "original", trades[0].MakerOrderID)
	require.Nil(t, r.GetPosition("position", reduceOnlySymbol))
	require.Equal(t, []models.EventType{models.EventOrderFilled}, roEvents(bus, "original"))
}

func TestReduceOnlyStaleMakerCancellationPublishedByMarkSweep(t *testing.T) {
	s := settlement.NewFuturesSettlement(roLedger(), nil, nil, nil)
	roPositionFill(t, s, "open", models.Buy, 1)
	bus := &recordingBus{}
	var released []string
	e := NewEngine(reduceOnlySymbol, models.Futures, bus, s, func(o *models.Order) {
		released = append(released, o.ID)
	}, 0)
	defer e.Stop()
	_, _ = roSubmit(t, e, roOrder("stale", "position", models.Sell, models.Limit, 100, 1, true))
	roPositionFill(t, s, "flat", models.Sell, 1)
	_, _ = roSubmit(t, e, roOrder("next", "fallback", models.Sell, models.Limit, 105, 1, false))
	stop := roOrder("stop", "taker", models.Buy, models.Stop, 0, 1, false)
	stop.StopPrice = fixedpoint.FromInt64(100)
	_, _ = roSubmit(t, e, stop)

	trades := e.CheckMarkPriceTriggers(fixedpoint.FromInt64(105))
	require.Len(t, trades, 1)
	require.Equal(t, "next", trades[0].MakerOrderID)
	require.Equal(t, []models.EventType{models.EventOrderOpen, models.EventOrderCancelled}, roEvents(bus, "stale"))
	require.Equal(t, []string{"stale"}, released)
	require.Equal(t, 1, bus.count(models.EventTrade))
	require.False(t, e.IsHalted())
}
