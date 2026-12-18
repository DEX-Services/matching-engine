package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"

	"github.com/dex/matching-engine/internal/backendclient"
	"sync"
	"testing"

	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

func requestAmend(d submitDeps, owner string, row OpenOrderDTO, price, qty string) *httptest.ResponseRecorder {
	q := url.Values{"account": {owner}, "symbol": {row.Symbol}, "market": {row.Market}, "order_id": {row.ID},
		"version": {row.AmendVersion}, "price": {price}, "remaining": {qty}}
	w := httptest.NewRecorder()
	amendHandler(d)(w, httptest.NewRequest(http.MethodPost, "/amend?"+q.Encode(), nil))
	return w
}

func enableFixtureAmend(d *submitDeps) {
	d.symbolRegistry = config.NewInMemoryRegistry(&config.SymbolConfig{
		Symbol: realFillSymbol, Market: models.Spot, Active: true, TickSize: fixedpoint.MustFromString("0.01"),
		LotSize: fixedpoint.MustFromString("0.000001"), MaxPrice: fixedpoint.FromInt64(10000), MaxQuantity: fixedpoint.FromInt64(10000),
	})
}

func TestAmendSpotKeepsIDAndPriorFillAndChangesOnlyItsHold(t *testing.T) {
	d, eng := spotHoldFixture(t)
	enableFixtureAmend(&d)
	fx := fixedpoint.MustFromString
	initial := heldSpotOrder("original", models.Sell, models.Limit, 0, 4, 0)
	initial.Price = fx("12.48")
	submitHeld(t, d, initial)
	submitHeld(t, d, heldSpotOrder("other", models.Sell, models.Limit, 50, 1, 0))
	taker := heldSpotOrder("take-one", models.Buy, models.Limit, 0, 1, 0)
	taker.Price = fx("12.48")
	submitHeld(t, d, taker)
	before, ok := eng.OrderByID(initial.ID)
	require.True(t, ok)
	require.Equal(t, fx("1"), before.Filled)
	require.Equal(t, fx("4"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	w := requestAmend(d, "seller", openOrderDTO(before), "12.47", "5")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var row OpenOrderDTO
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &row))
	require.Equal(t, initial.ID, row.ID)
	require.Equal(t, "12.47", row.Price)
	require.Equal(t, "6", row.Qty)
	require.Equal(t, "1", row.Filled)
	require.Equal(t, "PARTIALLY_FILLED", row.Status)
	require.NotEqual(t, openOrderDTO(before).AmendVersion, row.AmendVersion)
	after, ok := eng.OrderByID(initial.ID)
	require.True(t, ok)
	require.Equal(t, before.CreatedAt, after.CreatedAt)
	require.False(t, after.PriorityAt.IsZero())
	require.Equal(t, fx("5"), after.SpotHold.Remaining)
	require.Equal(t, fx("6"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	require.Len(t, eng.AllOrders(), 2)

	dup := requestAmend(d, "seller", openOrderDTO(before), "12.47", "5")
	require.Equal(t, http.StatusConflict, dup.Code)
	require.Equal(t, fx("6"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	reduce := requestAmend(d, "seller", row, "12.47", "2")
	require.Equal(t, http.StatusOK, reduce.Code, reduce.Body.String())
	reduced, ok := eng.OrderByID(initial.ID)
	require.True(t, ok)
	require.Equal(t, after.PriorityAt, reduced.PriorityAt)
	require.Equal(t, fx("2"), reduced.SpotHold.Remaining)
	require.Equal(t, fx("3"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	cancelled, err := eng.Cancel(initial.ID)
	require.NoError(t, err)
	require.Equal(t, "cancelled by user", cancelled.RejectReason)
	require.Equal(t, fx("1"), d.ledger.Reserved("seller", models.Spot, "BI2X"))
}

func TestAmendSpotRejectionsDoNotMutateBookOrHold(t *testing.T) {
	d, eng := spotHoldFixture(t)
	enableFixtureAmend(&d)
	sell := submitHeld(t, d, heldSpotOrder("target", models.Sell, models.Limit, 13, 4, 0))
	submitHeld(t, d, heldSpotOrder("bid", models.Buy, models.Limit, 12, 2, 0))
	row := openOrderDTO(sell)
	for _, tc := range []struct {
		owner, price, qty string
		code              int
	}{
		{"buyer", "12.50", "1", 404}, {"seller", "12.50", "11", 409}, {"seller", "12", "3", 409},
		{"seller", "12.50001", "2", 400}, {"seller", "12.5", "0", 400}, {"seller", "12.5", "1.0000001", 400},
	} {
		w := requestAmend(d, tc.owner, row, tc.price, tc.qty)
		require.Equal(t, tc.code, w.Code, w.Body.String())
		current, ok := eng.OrderByID(row.ID)
		require.True(t, ok)
		require.Equal(t, sell, current)
		require.Equal(t, fixedpoint.FromInt64(4), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	}
}

func TestAmendSpotConcurrentSameVersionChangesExactlyOnce(t *testing.T) {
	d, eng := spotHoldFixture(t)
	enableFixtureAmend(&d)
	sell := submitHeld(t, d, heldSpotOrder("target", models.Sell, models.Limit, 13, 4, 0))
	row := openOrderDTO(sell)
	var wg sync.WaitGroup
	outcomes := make(chan int, 2)
	for _, price := range []string{"14", "15"} {
		wg.Add(1)
		go func(p string) { defer wg.Done(); outcomes <- requestAmend(d, "seller", row, p, "6").Code }(price)
	}
	wg.Wait()
	require.ElementsMatch(t, []int{200, 409}, []int{<-outcomes, <-outcomes})
	require.Equal(t, fixedpoint.FromInt64(6), d.ledger.Reserved("seller", models.Spot, "BI2X"))
	require.Len(t, eng.AllOrders(), 1)
}

func TestAmendSpotDurableWalletRetryAndRefusal(t *testing.T) {
	for _, mode := range []string{"confirmed", "denied", "unproven"} {
		t.Run(mode, func(t *testing.T) {
			d, eng := spotHoldFixture(t)
			enableFixtureAmend(&d)
			sell := submitHeld(t, d, heldSpotOrder("target", models.Sell, models.Limit, 13, 4, 0))
			var calls atomic.Int32
			keys := make(chan string, 2)
			wallet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				count := calls.Add(1)
				keys <- r.Header.Get("Idempotency-Key")
				if r.URL.Path != "/internal/balance/amend-reservation" {
					t.Errorf("wrong wallet path: %s", r.URL.Path)
				}
				var payload map[string]string
				if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload["expectedLocked"] != "4000000" ||
					payload["delta"] != "2000000" || payload["userId"] != "seller" || payload["asset"] != "BI2X" {
					t.Errorf("wrong wallet payload: %v (%v)", payload, err)
				}
				switch {
				case mode == "denied":
					writeJSON(w, http.StatusConflict, map[string]string{"code": "spot_amend_funds"})
				case mode == "unproven" || count == 1:
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "lost acknowledgement"})
				default:
					writeJSON(w, http.StatusOK, map[string]string{"status": "adjusted"})
				}
			}))
			defer wallet.Close()
			t.Setenv("DEX_BACKEND_URL", wallet.URL)
			t.Setenv("DEX_BACKEND_ENGINE_SECRET", "fixture-only")
			d.backend = backendclient.New()
			w := requestAmend(d, "seller", openOrderDTO(sell), "12.47", "6")
			current, ok := eng.OrderByID(sell.ID)
			require.True(t, ok)
			key := <-keys
			require.NotEmpty(t, key)
			switch mode {
			case "confirmed":
				require.Equal(t, 200, w.Code, w.Body.String())
				require.Equal(t, int32(2), calls.Load())
				require.Equal(t, key, <-keys)
				require.Equal(t, fixedpoint.FromInt64(6), current.Quantity)
				require.Equal(t, fixedpoint.FromInt64(6), d.ledger.Reserved("seller", models.Spot, "BI2X"))
			case "denied":
				require.Equal(t, 409, w.Code, w.Body.String())
				require.Equal(t, int32(1), calls.Load())
				require.Equal(t, sell, current)
				require.Equal(t, fixedpoint.FromInt64(4), d.ledger.Reserved("seller", models.Spot, "BI2X"))
			case "unproven":
				require.Equal(t, 503, w.Code, w.Body.String())
				require.Equal(t, int32(2), calls.Load())
				require.Equal(t, key, <-keys)
				require.Equal(t, sell, current)
				require.True(t, d.futuresSettlement.AccountBlocked("seller"))
				require.Equal(t, 409, requestAmend(d, "seller", openOrderDTO(sell), "12.45", "5").Code)
			}
		})
	}
}

func TestAmendSpotBuyRepricesQuoteLockAndThenFillsSameOrder(t *testing.T) {
	d, eng := spotHoldFixture(t)
	enableFixtureAmend(&d)
	fx := fixedpoint.MustFromString
	bid := submitHeld(t, d, heldSpotOrder("original-buy", models.Buy, models.Limit, 10, 2, 0))
	rest := submitHeld(t, d, heldSpotOrder("other-bid", models.Buy, models.Limit, 5, 1, 0))
	row := openOrderDTO(bid)
	w := requestAmend(d, "buyer", row, "12", "3")
	require.Equal(t, 200, w.Code, w.Body.String())
	require.Equal(t, fx("41.1845"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	// The emulated incoming sell actually matches the amended resting bid.
	// It isn't an edit with immediate execution and neither order is live.
	sell := heldSpotOrder("later-seller", models.Sell, models.Limit, 12, 1, 0)
	submitHeld(t, d, sell)
	current, ok := eng.OrderByID(row.ID)
	require.True(t, ok)
	require.Equal(t, fx("1"), current.Filled)
	require.Equal(t, fx("12"), current.Price)
	require.Equal(t, fx("24.108"), current.SpotHold.Remaining)
	require.Equal(t, fx("29.1305"), d.ledger.Reserved("buyer", models.Spot, "BI2XUSD"))
	other, ok := eng.OrderByID(rest.ID)
	require.True(t, ok)
	require.Equal(t, rest.SpotHold, other.SpotHold)
}
