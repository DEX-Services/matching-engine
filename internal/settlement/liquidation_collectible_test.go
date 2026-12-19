package settlement

import (
	"errors"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/stretchr/testify/require"
)

func TestIsolatedForcedCloseCollectsOnlyWalletPrecisionOfClosedSlice(t *testing.T) {
	fp := fixedpoint.MustFromString
	for _, tc := range []struct {
		name, price, feeRate, fee, credit, peerReturn string
		side                                          models.OrderSide
		deficit, cross                                bool
	}{
		{"long capped at close equity", "9949", "0.02", "49", "49", "1051", models.Buy, false, false},
		{"short capped at close equity", "10050", "0.02", "50", "50", "1050", models.Sell, false, false},
		{"long with top tier discount", "9974", "0.01", "74", "74", "1026", models.Buy, false, false},
		{"short with top tier discount", "10025", "0.01", "75", "75", "1025", models.Sell, false, false},
		{"nominal fee smaller than equity", "9949", "0.001", "9.949", "49", "1051", models.Buy, false, false},
		{"round nominal fee down to wallet unit", "9949.000001", "0.001", "9.949", "49.000001", "1050.999999", models.Buy, false, false},
		{"round cap and credit down to wallet unit", "9949.00000117", "0.02", "49.000001", "49.000001", "1050.99999883", models.Buy, false, false},
		{"exact bankruptcy", "9900", "0.02", "0", "0", "1100", models.Buy, false, false},
		{"sub-raw positive equity", "9900.00000017", "0.02", "0", "0", "1099.99999983", models.Buy, false, false},
		{"long insolvency not funded elsewhere", "9899", "0.02", "0", "0", "0", models.Buy, true, false},
		{"short insolvency not funded elsewhere", "10101", "0.02", "0", "0", "0", models.Sell, true, false},
		{"cross still pays full fee", "9949", "0.02", "198.98", "49", "1051", models.Buy, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const symbol = "TEST-BI2XUSD"
			const asset = "BI2XUSD"
			ledger := risk.NewLedger()
			ledger.Credit("customer", models.Futures, asset, fp("1000"))
			ledger.Credit("peer", models.Futures, asset, fp("1000000"))
			f := NewFuturesSettlement(ledger, nil, nil, nil)
			mode := models.MarginIsolated
			if tc.cross {
				mode = models.MarginCross
			}
			customer := &models.Order{AccountID: "customer", Leverage: 100, MarginMode: mode}
			peer := &models.Order{AccountID: "peer", Leverage: 10, MarginMode: models.MarginIsolated}
			entry := &models.Trade{ID: "open", Symbol: symbol, Market: models.Futures, Price: fp("10000"), Quantity: fp("2"), BuyOrder: customer, SellOrder: peer}
			if tc.side == models.Sell {
				entry.BuyOrder, entry.SellOrder = peer, customer
			}
			require.NoError(t, f.Settle(entry))
			require.NoError(t, ledger.Reserve("customer", models.Futures, asset, fp("11")), "an unrelated live hold stays untouched")
			owner := f.SetLiquidationPending(f.GetPosition("customer", symbol), true)
			require.NotNil(t, owner)
			require.Equal(t, fp("200"), owner.Margin)
			peerBefore := f.GetPosition("peer", symbol)
			availableBefore := ledger.Available("customer", models.Futures, asset)
			peerAvailableBefore := ledger.Available("peer", models.Futures, asset)

			forced := &models.Order{ID: "forced", AccountID: "customer", Type: models.IOC,
				Market: models.Futures, Side: models.Sell, ReduceOnly: true, ReduceOnlyGeneration: owner.ReduceOnlyGeneration(),
				InternalLiquidation: true, LiquidationFeeRate: fp(tc.feeRate), MarginMode: mode, Leverage: 100}
			fill := &models.Trade{ID: "close", TakerOrderID: forced.ID, Symbol: symbol, Market: models.Futures,
				Price: fp(tc.price), Quantity: fp("1"), MakerSide: models.Buy, BuyOrder: peer, SellOrder: forced}
			if tc.side == models.Sell {
				forced.Side = models.Buy
				fill.BuyOrder, fill.SellOrder, fill.MakerSide = forced, peer, models.Sell
			}

			err := f.Settle(fill)
			if tc.deficit {
				var unavailable *models.FuturesCapacityUnavailable
				require.True(t, errors.As(err, &unavailable), "expected the existing bad-debt guard, got %v", err)
				require.Contains(t, unavailable.Reason, "cannot cover its loss")
				require.Equal(t, owner, f.GetPosition("customer", symbol))
				require.Equal(t, peerBefore, f.GetPosition("peer", symbol), "counterparty must roll back too")
				require.Equal(t, availableBefore, ledger.Available("customer", models.Futures, asset))
				require.Equal(t, peerAvailableBefore, ledger.Available("peer", models.Futures, asset))
			} else {
				require.NoError(t, err)
				remainder := f.GetPosition("customer", symbol)
				require.NotNil(t, remainder)
				require.Equal(t, fp("1"), remainder.Size)
				require.Equal(t, fp("100"), remainder.Margin, "fee never draws down the remaining position")
				require.True(t, remainder.LiquidationPending, "partial close does not clear the remaining exposure")
				require.Equal(t, peerBefore.Margin.Sub(fp("1000")), f.GetPosition("peer", symbol).Margin)
				require.Equal(t, availableBefore.Add(fp(tc.credit)).Sub(fp(tc.fee)), ledger.Available("customer", models.Futures, asset))
				require.Equal(t, peerAvailableBefore.Add(fp(tc.peerReturn)), ledger.Available("peer", models.Futures, asset))
			}
			require.Equal(t, fp(tc.fee), fill.TakerFeePaid, "expose only the fee actually collected")
			require.Zero(t, fill.MakerFeePaid)
			require.Equal(t, fp("11"), ledger.Reserved("customer", models.Futures, asset))
		})
	}
}

// If a fill batch encounters an insolvent later slice, the earlier collected
// fee and both counterparties' intermediate balance/position changes must
// roll back, and neither uncommitted trade may expose a collected fee.
func TestIsolatedForcedCloseBatchDoesNotPublishFeeBeforeCommit(t *testing.T) {
	const symbol, asset = "TEST-BI2XUSD", "BI2XUSD"
	fp := fixedpoint.MustFromString
	ledger := risk.NewLedger()
	for _, a := range []string{"customer", "peer"} {
		ledger.Credit(a, models.Futures, asset, fp("5000"))
	}
	f := NewFuturesSettlement(ledger, nil, nil, nil)
	customer := &models.Order{AccountID: "customer", Leverage: 100, MarginMode: models.MarginIsolated}
	peer := &models.Order{AccountID: "peer", Leverage: 10, MarginMode: models.MarginIsolated}
	require.NoError(t, f.Settle(&models.Trade{ID: "open", Symbol: symbol, Market: models.Futures, Price: fp("10000"), Quantity: fp("2"), BuyOrder: customer, SellOrder: peer}))
	holding := f.SetLiquidationPending(f.GetPosition("customer", symbol), true)
	peerPosition := f.GetPosition("peer", symbol)
	customerAvailable := ledger.Available("customer", models.Futures, asset)
	peerAvailable := ledger.Available("peer", models.Futures, asset)
	forced := &models.Order{ID: "forced", AccountID: "customer", Market: models.Futures, Side: models.Sell, Type: models.IOC, ReduceOnly: true,
		ReduceOnlyGeneration: holding.ReduceOnlyGeneration(), InternalLiquidation: true, LiquidationFeeRate: fp("0.02"), Leverage: 100, MarginMode: models.MarginIsolated}
	base := models.Trade{TakerOrderID: forced.ID, Symbol: symbol, Market: models.Futures, Quantity: fp("1"), MakerSide: models.Buy, BuyOrder: peer, SellOrder: forced}
	a, b := base, base
	a.ID, a.Price = "first", fp("9949")
	b.ID, b.Price = "second", fp("9899")
	index, err := f.SettleBatch([]*models.Trade{&a, &b})
	require.ErrorContains(t, err, "cannot cover its loss")
	require.Equal(t, 1, index)
	require.Zero(t, a.TakerFeePaid)
	require.Zero(t, b.TakerFeePaid)
	require.Equal(t, holding, f.GetPosition("customer", symbol))
	require.Equal(t, peerPosition, f.GetPosition("peer", symbol))
	require.Equal(t, customerAvailable, ledger.Available("customer", models.Futures, asset))
	require.Equal(t, peerAvailable, ledger.Available("peer", models.Futures, asset))
}
