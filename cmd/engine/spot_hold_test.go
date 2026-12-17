package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"

	"github.com/dex/matching-engine/internal/backendclient"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func spotHoldFixture(t *testing.T) (submitDeps, *matching.Engine) {
	t.Helper()
	bus := events.NewBus()
	d := newTestSubmitDeps(bus)
	d.spotFees = func(_ string, _ models.MarketType, _ string) (fixedpoint.Fixed, fixedpoint.Fixed) {
		return fixedpoint.MustFromString("0.0015"), fixedpoint.MustFromString("0.0045")
	}
	spot := settlement.NewSpotSettlement(d.ledger, d.backend, d.spotFees)
	spot.SetAccountGuard(d.futuresSettlement)
	d.reg = matching.NewRegistry(bus, func(string, models.MarketType) matching.SettlementHandler { return spot }, d.checker.Release, nil)
	eng, err := d.reg.Register(realFillSymbol, models.Spot)
	require.NoError(t, err)
	t.Cleanup(d.reg.StopAll)
	n := fixedpoint.FromInt64
	require.NoError(t, d.ledger.Deposit("buyer", models.Spot, "BI2XUSD", n(1000)))
	require.NoError(t, d.ledger.Deposit("seller", models.Spot, "BI2X", n(10)))
	return d, eng
}

func heldSpotOrder(id string, side models.OrderSide, typ models.OrderType, price, qty, trigger int64) *models.Order {
	acct := "buyer"
	if side == models.Sell {
		acct = "seller"
	}
	n := fixedpoint.FromInt64
	return &models.Order{ID: id, AccountID: acct, Symbol: realFillSymbol, Market: models.Spot, Side: side, Type: typ, Price: n(price), Quantity: n(qty), StopPrice: n(trigger), TimeInForce: models.GTC, Status: models.StatusPending, CreatedAt: time.Now()}
}

func submitHeld(t *testing.T, d submitDeps, o *models.Order) *models.Order {
	t.Helper()
	snap, _, _, err := submitOrderPipeline(context.Background(), d, o, "")
	require.NoError(t, err)
	return snap
}

func TestSpotFeeHoldPartialMakerFillAndCancel(t *testing.T) {
	d, eng := spotHoldFixture(t)
	fx := fixedpoint.MustFromString
	submitHeld(t, d, heldSpotOrder("other", models.Buy, models.Limit, 50, 1, 0))
	initial := submitHeld(t, d, heldSpotOrder("buy", models.Buy, models.Limit, 100, 2, 0))
	require.Equal(t, fx("200.90"), initial.SpotHold.Remaining)
	require.Equal(t, fx("251.125"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	submitHeld(t, d, heldSpotOrder("sell", models.Sell, models.Limit, 100, 1, 0))
	live, ok := eng.OrderByID("buy")
	require.True(t, ok)
	require.Equal(t, fx("100.45"), live.SpotHold.Remaining)
	require.Equal(t, fx("200.90"), initial.SpotHold.Remaining, "snapshot may not alias a mutable hold")
	require.Equal(t, fx("899.85"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("99.55"), d.ledger.Balance("seller", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("150.675"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	status, _ := cancelHTTP(t, d, "buy", "buyer")
	require.Equal(t, 200, status)
	status, _ = cancelHTTP(t, d, "buy", "buyer")
	require.Equal(t, 404, status)
	require.Equal(t, fx("50.225"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
}

func TestSpotStandaloneStopSellReservesWithoutBids(t *testing.T) {
	for _, action := range []string{"cancel", "partial trigger", "full trigger"} {
		t.Run(action, func(t *testing.T) {
			d, eng := spotHoldFixture(t)
			n := fixedpoint.FromInt64
			submitHeld(t, d, heldSpotOrder("other", models.Sell, models.Limit, 150, 2, 0))
			stop := submitHeld(t, d, heldSpotOrder("stop", models.Sell, models.Stop, 0, 3, 100))
			require.Equal(t, n(3), stop.SpotHold.Remaining)
			require.Equal(t, n(5), d.ledger.Reserved("seller", models.Spot, "BI2X"))
			if action == "cancel" {
				code, _ := cancelHTTP(t, d, stop.ID, stop.AccountID)
				require.Equal(t, 200, code)
				require.Equal(t, n(10), d.ledger.Balance("seller", models.Spot, "BI2X"))
			} else {
				qty := int64(1)
				if action == "full trigger" {
					qty = 3
				}
				submitHeld(t, d, heldSpotOrder("bid", models.Buy, models.Limit, 95, qty, 0))
				fills := eng.CheckMarkPriceTriggers(n(99))
				require.Len(t, fills, 1)
				require.Equal(t, n(qty), fills[0].Quantity)
				require.Equal(t, n(10-qty), d.ledger.Balance("seller", models.Spot, "BI2X"))
			}
			require.Equal(t, n(2), d.ledger.Reserved("seller", models.Spot, "BI2X"))
			require.False(t, eng.IsHalted())
		})
	}
}

func TestSpotStopBuyGapCannotConsumeNeighbor(t *testing.T) {
	d, eng := spotHoldFixture(t)
	fx := fixedpoint.MustFromString
	submitHeld(t, d, heldSpotOrder("other", models.Buy, models.Limit, 50, 1, 0))
	stop := submitHeld(t, d, heldSpotOrder("stop", models.Buy, models.Stop, 0, 1, 100))
	require.Equal(t, fx("100.45"), stop.SpotHold.Remaining)
	submitHeld(t, d, heldSpotOrder("ask", models.Sell, models.Limit, 110, 1, 0))
	require.Empty(t, eng.CheckMarkPriceTriggers(fx("110")))
	require.Equal(t, fx("1000"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("50.225"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("1"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	require.False(t, eng.IsHalted())
}

func TestSpotFOKAcrossPricesAndFailedRetry(t *testing.T) {
	d, eng := spotHoldFixture(t)
	fx := fixedpoint.MustFromString
	submitHeld(t, d, heldSpotOrder("bid", models.Buy, models.Limit, 50, 1, 0))
	submitHeld(t, d, heldSpotOrder("ask1", models.Sell, models.Limit, 90, 1, 0))
	submitHeld(t, d, heldSpotOrder("ask2", models.Sell, models.Limit, 95, 1, 0))
	_, _, _, err := submitOrderPipeline(context.Background(), d, heldSpotOrder("too-many", models.Buy, models.FOK, 100, 3, 0), "")
	require.Error(t, err)
	require.Equal(t, fx("50.225"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("2"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	buy := submitHeld(t, d, heldSpotOrder("exact", models.Buy, models.FOK, 100, 2, 0))
	require.Equal(t, models.StatusFilled, buy.Status)
	require.Zero(t, buy.SpotHold.Remaining)
	require.Equal(t, fx("50.225"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	require.Equal(t, fx("814.1675"), d.ledger.Balance("buyer", models.Spot, "BI2XUSD"))
	require.Zero(t, d.ledger.Reserved("seller", models.Spot, "BI2X"))
	require.False(t, eng.IsHalted())
}

func TestSpotLadderConfirmsBeforePublishing(t *testing.T) {
	for _, tc := range []string{"success", "insufficient", "crossing", "unproven wallet", "unrelated lock"} {
		t.Run(tc, func(t *testing.T) {
			d, eng := spotHoldFixture(t)
			d.mmAcctLocks = newMMAccountLocks()
			n := fixedpoint.FromInt64
			fx := fixedpoint.MustFromString
			const desk = "mm:BI2X:spot"
			require.NoError(t, d.ledger.Deposit(desk, models.Spot, "BI2XUSD", n(1000)))
			require.NoError(t, d.ledger.Deposit(desk, models.Spot, "BI2X", n(5)))
			replace := func(qty int, clear bool) *httptest.ResponseRecorder {
				replacement := MMReplaceRequest{Account: desk, Symbol: realFillSymbol, Market: "SPOT", ReferencePrice: "100", ReferenceTimestampMs: time.Now().UnixMilli()}
				if !clear {
					for i := 1; i <= 5; i++ {
						replacement.Orders = append(replacement.Orders, MMQuoteDTO{Side: "BUY", Price: strconv.Itoa(100 - i), Qty: "1"}, MMQuoteDTO{Side: "SELL", Price: strconv.Itoa(100 + i), Qty: strconv.Itoa(qty)})
					}
				}
				raw, err := json.Marshal(replacement)
				require.NoError(t, err)
				rec := httptest.NewRecorder()
				marketMakerReplaceHandler(d)(rec, httptest.NewRequest(http.MethodPost, "/market-maker/replace", bytes.NewReader(raw)))
				return rec
			}
			require.Equal(t, 200, replace(1, false).Code)
			require.Len(t, eng.AllOrders(), 10)
			require.Equal(t, fx("487.1825"), d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
			require.Equal(t, n(5), d.ledger.Reserved(desk, models.Spot, "BI2X"))
			old := eng.AllOrders()[0]
			switch tc {
			case "success":
				submitHeld(t, d, heldSpotOrder("sell", models.Sell, models.Limit, 99, 1, 0))
				require.Equal(t, fx("387.737"), d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
				require.Equal(t, 200, replace(1, false).Code)
				require.Equal(t, fx("487.1825"), d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
				require.Equal(t, 200, replace(0, true).Code)
				require.Empty(t, eng.AllOrders())
				require.Zero(t, d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
				require.Zero(t, d.ledger.Reserved(desk, models.Spot, "BI2X"))
				return
			case "insufficient":
				require.Equal(t, 409, replace(2, false).Code)
			case "crossing":
				// Leave an external passive ask below a replacement bid.
				require.Equal(t, 200, replace(0, true).Code)
				submitHeld(t, d, heldSpotOrder("other", models.Sell, models.Limit, 97, 1, 0))
				require.Equal(t, 409, replace(1, false).Code)
				require.Len(t, eng.AllOrders(), 1)
				require.Zero(t, d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
				return
			case "unproven wallet":
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unacknowledged", 502) }))
				defer srv.Close()
				t.Setenv("DEX_BACKEND_URL", srv.URL)
				t.Setenv("DEX_BACKEND_ENGINE_SECRET", "synthetic-loopback")
				d.backend = backendclient.New()
				require.Equal(t, 409, replace(0, true).Code)
				require.True(t, d.futuresSettlement.AccountBlocked(desk))
				_, err := eng.Cancel(old.ID)
				require.Error(t, err)
			case "unrelated lock":
				require.NoError(t, d.ledger.Reserve(desk, models.Spot, "BI2XUSD", n(1)))
				require.Equal(t, 409, replace(0, true).Code)
				require.Equal(t, fx("488.1825"), d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
				return
			}
			_, found := eng.OrderByID(old.ID)
			require.True(t, found)
			require.Len(t, eng.AllOrders(), 10)
			require.Equal(t, fx("487.1825"), d.ledger.Reserved(desk, models.Spot, "BI2XUSD"))
			require.Equal(t, n(5), d.ledger.Reserved(desk, models.Spot, "BI2X"))
		})
	}
}
