package liquidation

import (
	"testing"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestHeldFuturesCannotChangeLegacyLiquidationState(t *testing.T) {
	stocks := []string{"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD", "LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD"}
	s, err := matching.NewHeldFuturesContracts(stocks)
	require.NoError(t, err)
	bus := events.NewBus()
	ev := bus.Subscribe(64)
	ledger := risk.NewLedger()
	reg := matching.NewRegistryWithHeldFutures(bus, nil, nil, nil, s.WithBI2XReadOnlyHold())
	t.Cleanup(reg.StopAll)
	fs := settlement.NewFuturesSettlement(ledger, nil, bus, nil)
	// No config/mark/risk dependencies: ownership must short-circuit even
	// those reads on held rows (for Cross, before reading a partial group).
	e := New(reg, fs, nil, nil, nil, bus, ledger)
	seed := func(account, symbol, mode string, pending bool) *settlement.Position {
		p := settlement.Position{AccountID: account, Symbol: symbol, Side: models.Buy, Size: fpx(1),
			EntryPrice: fpx(100), Margin: fpx(10), MarginMode: mode, Generation: account, LiquidationPending: pending}
		fs.RestorePositions([]settlement.PositionSnapshot{{Key: account + ":" + symbol, Position: p, Ver: 1}})
		return &p
	}
	for _, symbol := range append(stocks, "BI2X-BI2XUSD") {
		t.Run(symbol, func(t *testing.T) {
			// Underfunded state must not be marked/persisted. A healthy mark
			// also must not clear a previous owner's already-pending state.
			low := seed("low", symbol, models.MarginIsolated, false)
			high := seed("high", symbol, models.MarginIsolated, true)
			e.forceClose(low, fpx(25))
			e.checkIsolatedAtMark(low, fpx(25), fpx(1))
			e.checkIsolatedAtMark(high, fpx(500), fpx(1).Div(fpx(20)))
			require.Equal(t, low, fs.GetPosition("low", symbol))
			require.Equal(t, high, fs.GetPosition("high", symbol))
		})
	}
	// A mixed ownership Cross group must not compute clearance from only
	// the surviving legacy leg, even when held-market config isn't loaded.
	held := seed("cross", "BI2X-BI2XUSD", models.MarginCross, true)
	unheld := seed("cross", "LEGACY-BI2XUSD", models.MarginCross, true)
	e.checkCross([]*settlement.Position{unheld, held}, "cross", "BI2XUSD")
	e.sweep()
	require.Equal(t, held, fs.GetPosition("cross", held.Symbol))
	require.Equal(t, unheld, fs.GetPosition("cross", unheld.Symbol))
	require.Empty(t, fs.DrainPositions())
	require.Empty(t, liquidationEvents(ev))
}
