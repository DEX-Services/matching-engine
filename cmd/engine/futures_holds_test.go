package main

import (
	"context"
	"math/rand/v2"
	"strconv"
	"testing"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

const holdSymbol = "BTC-USDC"

func holdSetup(t *testing.T) submitDeps {
	t.Helper()
	bus := events.NewBus()
	l := risk.NewLedger()
	check := risk.NewChecker(l)
	f := settlement.NewFuturesSettlement(l, nil, nil, func(string, models.MarketType, string) (fixedpoint.Fixed, fixedpoint.Fixed) {
		rate := fixedpoint.MustFromString("0.001")
		return rate, rate
	})
	r := matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return f }, check.Release, nil)
	_, err := r.Register(holdSymbol, models.Futures)
	require.NoError(t, err)
	t.Cleanup(r.StopAll)
	return submitDeps{reg: r, ledger: l, checker: check, symbolRegistry: config.NewInMemoryRegistry(),
		backend: &backendclient.Client{}, futuresSettlement: f}
}

func holdOrder(user string, side models.OrderSide, typ models.OrderType, price, qty int64, lev int) *models.Order {
	return &models.Order{ID: user + "-" + strconv.FormatUint(rand.Uint64(), 10), AccountID: user, Symbol: holdSymbol, Market: models.Futures,
		Side: side, Type: typ, Leverage: lev, Price: fixedpoint.FromInt64(price), Quantity: fixedpoint.FromInt64(qty), TimeInForce: models.GTC}
}

func holdSubmit(t *testing.T, d submitDeps, o *models.Order) *models.Order {
	t.Helper()
	snap, _, status, err := submitOrderPipeline(context.Background(), d, o, "")
	require.NoError(t, err, "status=%d", status)
	eng, _ := d.reg.Get(holdSymbol, models.Futures)
	require.False(t, eng.IsHalted())
	return snap
}

func TestFuturesOpeningFeeIsReservedWithoutHaltingTheBook(t *testing.T) {
	d := holdSetup(t)
	n := fixedpoint.MustFromString
	require.NoError(t, d.ledger.Deposit("seller", models.Futures, "USDC", n("110")))
	require.NoError(t, d.ledger.Deposit("buyer", models.Futures, "USDC", n("100")))
	holdSubmit(t, d, holdOrder("seller", models.Sell, models.Limit, 100, 1, 1))
	_, trades, status, err := submitOrderPipeline(context.Background(), d, holdOrder("buyer", models.Buy, models.Market, 0, 1, 1), "")
	require.Error(t, err, "margin without the opening fee is insufficient")
	require.Equal(t, 400, status)
	require.Empty(t, trades)
	eng, _ := d.reg.Get(holdSymbol, models.Futures)
	require.False(t, eng.IsHalted())
	require.NoError(t, d.ledger.Deposit("buyer", models.Futures, "USDC", n("0.1")))
	got := holdSubmit(t, d, holdOrder("buyer", models.Buy, models.Market, 0, 1, 1))
	require.Equal(t, models.StatusFilled, got.Status)
	require.Equal(t, n("100"), d.futuresSettlement.GetPosition("buyer", holdSymbol).Margin)
	require.True(t, d.ledger.Balance("buyer", models.Futures, "USDC").IsZero())
	require.True(t, d.ledger.Reserved("buyer", models.Futures, "USDC").IsZero())
}

func TestFuturesCloseFeeSpendsReleasedMarginNotOtherLocks(t *testing.T) {
	for _, reduceOnly := range []bool{true, false} {
		t.Run(strconv.FormatBool(reduceOnly), func(t *testing.T) {
			d := holdSetup(t)
			n := fixedpoint.MustFromString
			require.NoError(t, d.ledger.Deposit("peer", models.Futures, "USDC", n("300")))
			require.NoError(t, d.ledger.Deposit("owner", models.Futures, "USDC", n("10.1")))
			holdSubmit(t, d, holdOrder("peer", models.Sell, models.Limit, 100, 1, 10))
			holdSubmit(t, d, holdOrder("owner", models.Buy, models.Market, 0, 1, 10))

			require.NoError(t, d.ledger.Deposit("owner", models.Futures, "USDC", n("7")))
			require.NoError(t, d.ledger.Reserve("owner", models.Futures, "USDC", n("7")))
			if !reduceOnly {
				require.NoError(t, d.ledger.Deposit("owner", models.Futures, "USDC", n("10.1")))
			}
			holdSubmit(t, d, holdOrder("peer", models.Buy, models.Limit, 100, 1, 10))
			close := holdOrder("owner", models.Sell, models.Market, 0, 1, 10)
			close.ReduceOnly = reduceOnly
			got := holdSubmit(t, d, close)
			require.Equal(t, models.StatusFilled, got.Status)
			require.Nil(t, d.futuresSettlement.GetPosition("owner", holdSymbol))
			require.Equal(t, n("7"), d.ledger.Reserved("owner", models.Futures, "USDC"), "the unrelated lock remains exactly")
			expected := n("9.9")
			if !reduceOnly {
				expected = expected.Add(n("10.1")) // no new margin is stranded on a plain offset
			}
			require.Equal(t, expected, d.ledger.Available("owner", models.Futures, "USDC"))
		})
	}
}

func TestFuturesMakerPartialFillAndCancelKeepExactRemainder(t *testing.T) {
	d := holdSetup(t)
	n := fixedpoint.MustFromString
	require.NoError(t, d.ledger.Deposit("maker", models.Futures, "USDC", n("27.2")))
	require.NoError(t, d.ledger.Deposit("taker", models.Futures, "USDC", n("50")))
	require.NoError(t, d.ledger.Reserve("maker", models.Futures, "USDC", n("7")))
	maker := holdSubmit(t, d, holdOrder("maker", models.Sell, models.Limit, 100, 2, 10))
	require.Equal(t, n("20.2"), maker.FuturesHold.Remaining)
	holdSubmit(t, d, holdOrder("taker", models.Buy, models.Market, 0, 1, 10))
	part, open, err := d.reg.OrderByID(holdSymbol, models.Futures, maker.ID)
	require.NoError(t, err)
	require.True(t, open)
	require.Equal(t, n("10.1"), part.FuturesHold.Remaining)
	require.Equal(t, n("17.1"), d.ledger.Reserved("maker", models.Futures, "USDC"))
	_, err = d.reg.Cancel(holdSymbol, models.Futures, maker.ID)
	require.NoError(t, err)
	require.Equal(t, n("7"), d.ledger.Reserved("maker", models.Futures, "USDC"))
}

func TestFuturesFOKUsesActualMarginAndFeesAcrossTheBatch(t *testing.T) {
	d := holdSetup(t)
	n := fixedpoint.MustFromString
	for _, user := range []string{"ask1", "ask2"} {
		require.NoError(t, d.ledger.Deposit(user, models.Futures, "USDC", n("100")))
	}
	require.NoError(t, d.ledger.Deposit("buyer", models.Futures, "USDC", n("100")))
	require.NoError(t, d.ledger.Reserve("buyer", models.Futures, "USDC", n("7")))
	holdSubmit(t, d, holdOrder("ask1", models.Sell, models.Limit, 100, 1, 10))
	holdSubmit(t, d, holdOrder("ask2", models.Sell, models.Limit, 105, 1, 10))
	closed := holdSubmit(t, d, holdOrder("buyer", models.Buy, models.FOK, 110, 2, 10))
	require.Equal(t, models.StatusFilled, closed.Status)
	require.True(t, closed.FuturesHold.Remaining.IsZero())
	require.Equal(t, n("20.5"), d.futuresSettlement.GetPosition("buyer", holdSymbol).Margin)
	require.Equal(t, n("79.295"), d.ledger.Balance("buyer", models.Futures, "USDC"))
	require.Equal(t, n("7"), d.ledger.Reserved("buyer", models.Futures, "USDC"))
}
