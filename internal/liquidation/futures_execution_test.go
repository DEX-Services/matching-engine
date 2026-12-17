package liquidation

import (
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

const testFuture = "BTC-USDC"

func fpx(v int64) fixedpoint.Fixed { return fixedpoint.FromInt64(v) }

func futuresLiquidationFixture(t *testing.T, side models.OrderSide, mode string) (*Engine, *matching.Engine, <-chan *models.Event) {
	t.Helper()
	ledger := risk.NewLedger()
	for _, account := range []string{"customer", "original-peer", "market-peer"} {
		ledger.Credit(account, models.Futures, "USDC", fpx(1000))
	}
	bus := events.NewBus()
	ch := bus.Subscribe(64)
	ordinaryFee := fixedpoint.MustFromString("0.001")
	fs := settlement.NewFuturesSettlement(ledger, nil, bus, func(string, models.MarketType, string) (fixedpoint.Fixed, fixedpoint.Fixed) {
		return ordinaryFee, ordinaryFee
	})
	reg := matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return fs }, nil, nil)
	matcher := reg.MustRegister(testFuture, models.Futures)
	t.Cleanup(reg.StopAll)
	checker := risk.NewChecker(ledger)
	buyer := futuresOrder("original-buy", "customer", models.Buy, 100, 2)
	seller := futuresOrder("original-sell", "original-peer", models.Sell, 100, 2)
	if side == models.Sell {
		buyer.AccountID, seller.AccountID = seller.AccountID, buyer.AccountID
		seller.MarginMode = mode
	} else {
		buyer.MarginMode = mode
	}
	require.NoError(t, fs.Settle(&models.Trade{
		ID: "seed", Symbol: testFuture, Market: models.Futures,
		Price: fpx(100), Quantity: fpx(2), MakerSide: models.Sell, BuyOrder: buyer, SellOrder: seller,
	}))
	return New(reg, fs, nil, nil, checker, bus, ledger), matcher, ch
}

func futuresOrder(id, account string, side models.OrderSide, price, size int64) *models.Order {
	return &models.Order{
		ID: id, AccountID: account, Symbol: testFuture, Market: models.Futures,
		Side: side, Type: models.Limit, TimeInForce: models.GTC, Price: fpx(price), Quantity: fpx(size),
		MarginMode: models.MarginIsolated, Leverage: 10, CreatedAt: time.Now(),
	}
}

func liquidationEvents(ch <-chan *models.Event) []*models.Liquidation {
	var out []*models.Liquidation
	for {
		select {
		case e := <-ch:
			if e.Type == models.EventLiquidation {
				out = append(out, e.Liquidation)
			}
		default:
			return out
		}
	}
}

func TestFuturesLiquidationRetainsUnmatchedExposureAndRestoresHold(t *testing.T) {
	for _, side := range []models.OrderSide{models.Buy, models.Sell} {
		t.Run(string(side), func(t *testing.T) {
			e, matcher, events := futuresLiquidationFixture(t, side, models.MarginCross)
			pos := e.settlement.GetPosition("customer", testFuture)
			peer := e.settlement.GetPosition("original-peer", testFuture)
			before := e.ledger.Balance("customer", models.Futures, "USDC")
			e.forceClose(pos, fpx(100))
			remaining := e.settlement.GetPosition("customer", testFuture)
			require.Equal(t, pos.Size, remaining.Size)
			require.True(t, remaining.LiquidationPending)
			require.Equal(t, peer, e.settlement.GetPosition("original-peer", testFuture))
			require.Equal(t, before, e.ledger.Balance("customer", models.Futures, "USDC"))
			require.Empty(t, liquidationEvents(events))
			require.False(t, matcher.IsHalted())

			restored := settlement.NewFuturesSettlement(risk.NewLedger(), nil, nil, nil)
			restored.RestorePositions(e.settlement.DrainPositions())
			require.True(t, restored.LiquidationHeld("customer", "ETH-USDC"))
			require.False(t, restored.LiquidationHeld("customer", "ETH-USDT"))
			require.NotNil(t, restored.SetLiquidationPending(restored.GetPosition("customer", testFuture), false))
			require.False(t, restored.LiquidationHeld("customer", "ETH-USDC"))
		})
	}
}

func TestFuturesLiquidationReportsOnlyMatchedQuantityAndExactPenalty(t *testing.T) {
	for _, tc := range []struct {
		side      models.OrderSide
		price     int64
		netCredit string
	}{{models.Buy, 91, "0.181"}, {models.Sell, 109, "0.019"}} {
		t.Run(string(tc.side), func(t *testing.T) {
			e, matcher, events := futuresLiquidationFixture(t, tc.side, models.MarginIsolated)
			e.SetLiquidationFee(func(string) fixedpoint.Fixed { return fixedpoint.MustFromString("0.009") })
			price := fpx(tc.price)
			peer := futuresOrder("book-peer", "market-peer", tc.side, tc.price, 1)
			_, err := matcher.Submit(peer)
			require.NoError(t, err)
			require.NoError(t, e.ledger.Reserve("customer", models.Futures, "USDC", fpx(50)))
			balance := e.ledger.Balance("customer", models.Futures, "USDC")

			pos := e.settlement.GetPosition("customer", testFuture)
			e.forceClose(pos, price)
			remaining := e.settlement.GetPosition("customer", testFuture)
			require.Equal(t, fpx(1), remaining.Size)
			require.True(t, remaining.LiquidationPending)
			require.Equal(t, fpx(50), e.ledger.Reserved("customer", models.Futures, "USDC"))
			want := fixedpoint.MustFromString(tc.netCredit)
			require.Equal(t, want, e.ledger.Balance("customer", models.Futures, "USDC").Sub(balance))
			liqEvents := liquidationEvents(events)
			require.Len(t, liqEvents, 1)
			require.True(t, liqEvents[0].Partial)
			require.Equal(t, fpx(1), liqEvents[0].Size)
			require.Equal(t, price, liqEvents[0].ExecutionPrice)

			// The pre-fill assessment cannot affect the now smaller position.
			e.forceClose(pos, price)
			require.Empty(t, liquidationEvents(events))
			require.False(t, matcher.IsHalted())
		})
	}
}

func TestFuturesLiquidationKeepsDeficitPendingWithoutFabricatingFunds(t *testing.T) {
	e, matcher, events := futuresLiquidationFixture(t, models.Buy, models.MarginIsolated)
	_, err := matcher.Submit(futuresOrder("liquidity", "market-peer", models.Buy, 80, 2))
	require.NoError(t, err)
	before := e.ledger.Balance("customer", models.Futures, "USDC")
	e.forceClose(e.settlement.GetPosition("customer", testFuture), fpx(80))
	pos := e.settlement.GetPosition("customer", testFuture)
	require.True(t, pos.LiquidationPending)
	require.Equal(t, fpx(2), pos.Size)
	require.Equal(t, before, e.ledger.Balance("customer", models.Futures, "USDC"))
	require.Empty(t, liquidationEvents(events))
	require.False(t, matcher.IsHalted())
}

func TestCrossLiquidationRefusesStaleEquityAndIncompletePortfolio(t *testing.T) {
	e, _, _ := futuresLiquidationFixture(t, models.Buy, models.MarginCross)
	old := e.settlement.GetPosition("customer", testFuture)
	oldAvailable := e.ledger.Available("customer", models.Futures, "USDC")
	e.ledger.Credit("customer", models.Futures, "USDC", fpx(20))
	require.False(t, e.settlement.SetCrossLiquidationPending("customer", "USDC", []*settlement.Position{old}, oldAvailable, true))
	require.False(t, e.settlement.GetPosition("customer", testFuture).LiquidationPending)

	other := *old
	other.Symbol = "ETH-USDC"
	e.settlement.RestorePositions([]settlement.PositionSnapshot{{Key: "customer:ETH-USDC", Position: other}})
	cash := e.ledger.Available("customer", models.Futures, "USDC")
	require.False(t, e.settlement.SetCrossLiquidationPending("customer", "USDC", []*settlement.Position{old}, cash, true))
	require.True(t, e.settlement.SetCrossLiquidationPending("customer", "USDC", []*settlement.Position{old, &other}, cash, true))
	require.True(t, e.settlement.LiquidationHeld("customer", "SOL-USDC"))
	require.True(t, e.settlement.GetPosition("customer", testFuture).LiquidationPending)
	require.True(t, e.settlement.GetPosition("customer", "ETH-USDC").LiquidationPending)
	require.True(t, e.settlement.SetCrossLiquidationPending("customer", "USDC", []*settlement.Position{old, &other}, cash, false))
	require.False(t, e.settlement.LiquidationHeld("customer", "SOL-USDC"))
}

func TestPendingFuturesLiquidationBlocksRestingEntryButAllowsReduction(t *testing.T) {
	e, matcher, events := futuresLiquidationFixture(t, models.Buy, models.MarginIsolated)
	staleEntry := futuresOrder("existing-entry", "customer", models.Buy, 90, 1)
	_, err := matcher.Submit(staleEntry)
	require.NoError(t, err)
	e.forceClose(e.settlement.GetPosition("customer", testFuture), fpx(110)) // no bid eligible at the price fence
	require.True(t, e.settlement.GetPosition("customer", testFuture).LiquidationPending)
	require.Error(t, e.settlement.ResolveOpeningTerms(futuresOrder("new-entry", "customer", models.Buy, 100, 1)))

	// The formerly valid resting entry is now cancelled, not filled or fatal.
	take := futuresOrder("take", "market-peer", models.Sell, 90, 1)
	take.Type = models.IOC
	trades, err := matcher.Submit(take)
	require.NoError(t, err)
	require.Empty(t, trades)
	require.False(t, matcher.IsHalted())
	require.Equal(t, fpx(2), e.settlement.GetPosition("customer", testFuture).Size)
	require.Empty(t, liquidationEvents(events))

	_, err = matcher.Submit(futuresOrder("close-liquidity", "market-peer", models.Buy, 98, 2))
	require.NoError(t, err)
	closeOrder := futuresOrder("voluntary-close", "customer", models.Sell, 98, 2)
	closeOrder.Type, closeOrder.ReduceOnly = models.IOC, true
	trades, err = matcher.Submit(closeOrder)
	require.NoError(t, err)
	require.Len(t, trades, 1)
	require.Nil(t, e.settlement.GetPosition("customer", testFuture))
	require.False(t, e.settlement.LiquidationHeld("customer", testFuture))
	require.Empty(t, liquidationEvents(events))
}
