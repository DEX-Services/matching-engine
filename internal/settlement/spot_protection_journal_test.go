package settlement

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/stretchr/testify/require"
)

// Simulates a lost process after an acknowledged or unacknowledged wallet
// effect. Recovery sends exactly the same Spot key AND fee-bearing payload.
func TestSpotProtectionReplayKeepsWalletIdentityAndFees(t *testing.T) {
	type request struct{ key, body string }
	got := make(chan request, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "synthetic read failed", http.StatusBadRequest)
			return
		}
		got <- request{r.Header.Get("Idempotency-Key"), string(body)}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	t.Setenv("DEX_BACKEND_URL", srv.URL)
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "local-synthetic")
	c := backendclient.New()
	require.True(t, c.Enabled())
	legs := []spotWalletLeg{{Key: "spot-trade:fixture", Buyer: "buyer", Seller: "seller", Base: "BTC", Quote: "USDC",
		Qty: "2", BuyerCost: "202", SellerCredit: "197", BuyerFee: "2", SellerFee: "3"}}
	require.NoError(t, replaySpotLegs(c, legs))
	require.NoError(t, replaySpotLegs(c, legs))
	first, second := <-got, <-got
	require.Equal(t, first, second)
	require.Equal(t, "spot-trade:fixture", first.key)
	require.Contains(t, first.body, "buyerFee")
	require.Contains(t, first.body, "sellerFee")
}

func TestProtectionJournalDoesNotResurrectAnActivatedStopRemainder(t *testing.T) {
	n := fixedpoint.FromInt64
	for _, tt := range []struct {
		name          string
		typ           models.OrderType
		status        models.OrderStatus
		recoveredType models.OrderType
	}{
		{"stop market", models.Market, models.StatusCancelled, ""},
		{"stop limit", models.Limit, models.StatusPartiallyFilled, models.Limit},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent := &models.Order{ID: "parent", Type: tt.typ, StopPrice: n(9), Quantity: n(2)}
			tp := &models.Order{ID: "maker", Type: models.Limit, Quantity: n(1)}
			post := capturePostOrders([]*models.Trade{{ID: "trade", TakerOrderID: parent.ID,
				BuyOrder: parent, SellOrder: tp, Quantity: n(1)}}, nil)
			require.Equal(t, []PostOrder{
				{ID: "parent", Filled: n(1), Status: tt.status, Type: tt.recoveredType},
				{ID: "maker", Filled: n(1), Status: models.StatusFilled},
			}, post)
		})
	}
}
