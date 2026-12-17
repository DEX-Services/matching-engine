package settlement

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/stretchr/testify/require"
)

type syntheticSpotJournal struct {
	row                settlejournal.Entry
	failBegin, failAck bool
	work               []models.ProtectionIntent
}

func (j *syntheticSpotJournal) BeginWithProtection(_ context.Context, key string, accounts []string, fp, payload string, work []models.ProtectionIntent) (bool, string, error) {
	if j.row.EffectID != "" {
		return false, j.row.State, nil
	}
	j.row = settlejournal.Entry{EffectID: key, Accounts: accounts, Fingerprint: fp, Payload: payload, State: settlejournal.StatePending}
	j.work = work
	if j.failBegin {
		return false, "", errors.New("lost insert response")
	}
	return true, j.row.State, nil
}
func (j *syntheticSpotJournal) MarkApplied(_ context.Context, id string) error {
	if j.failAck {
		return errors.New("lost journal acknowledgement")
	}
	j.row.State = settlejournal.StateApplied
	return nil
}
func (j *syntheticSpotJournal) MarkBlocked(_ context.Context, id, detail string) error {
	j.row.State = settlejournal.StateBlocked
	return nil
}

func TestSpotAtomicWalletAndRecovery(t *testing.T) {
	for _, tc := range []string{"success", "wallet response lost", "journal acknowledgement lost", "insert response lost"} {
		t.Run(tc, func(t *testing.T) {
			type req struct{ Key, Path, Body string }
			records := make(chan req, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				records <- req{r.Header.Get("Idempotency-Key"), r.URL.Path, string(body)}
				if tc == "wallet response lost" && len(records) == 1 {
					http.Error(w, "outcome unknown", 502)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			t.Setenv("DEX_BACKEND_URL", srv.URL)
			t.Setenv("DEX_BACKEND_ENGINE_SECRET", "synthetic-loopback")
			ledger, s := spotFixture(t, []string{"buyer"}, []string{"s1", "s2"})
			s.backend = backendclient.New()
			j := &syntheticSpotJournal{failAck: tc == "journal acknowledgement lost", failBegin: tc == "insert response lost"}
			s.journal = j
			s.SetAccountGuard(NewFuturesSettlement(ledger, s.backend, nil, nil))
			n := fixedpoint.FromInt64
			trades := []*models.Trade{spotTrade("one", "buyer", "s1", 1), spotTrade("two", "buyer", "s2", 2)}
			buy := &models.Order{ID: "buy", AccountID: "buyer", Quantity: n(3), Price: n(50000), Symbol: "BTC-USDT", Market: models.Spot, Type: models.FOK, Side: models.Buy,
				ProtectionPlan: &models.ProtectionPlan{StopLoss: n(45000)}}
			buy.Price = n(51000)
			buy.SpotHold = &models.SpotOrderHold{Price: n(51000), FeeRate: fixedpoint.MustFromString("0.001"), Remaining: n(153153)}
			for _, tr := range trades {
				tr.SellOrder.SpotHold = &models.SpotOrderHold{Price: tr.Price, Remaining: tr.Quantity}
				tr.BuyOrder = buy
				tr.SellOrder.ID = "sell-" + tr.ID
				tr.SellOrder.Type = models.Limit
				tr.SellOrder.Quantity = tr.Quantity
				tr.SellOrder.Price = tr.Price
				tr.SellOrder.Side = models.Sell
				tr.SellOrder.Market = models.Spot
				tr.SellOrder.Symbol = tr.Symbol
				require.NoError(t, ledger.Reserve(tr.SellOrder.AccountID, models.Spot, "BTC", tr.Quantity))
			}
			require.NoError(t, ledger.Reserve("buyer", models.Spot, "USDT", n(153153)))
			_, err := s.SettleBatch(trades)
			require.Equal(t, atomicSpotPrefix+batchEffectID(trades), j.row.EffectID)
			require.Len(t, j.work, 2)
			for _, work := range j.work {
				require.NoError(t, work.Validate())
			}
			var intent intentPayload
			require.NoError(t, json.Unmarshal([]byte(j.row.Payload), &intent))
			require.Equal(t, []string{"one", "two"}, intent.TradeIDs)
			require.Len(t, intent.Post.Orders, 3)
			require.Equal(t, n(3), intent.Post.Orders[0].Filled)
			require.Len(t, intent.Legs, 10)
			require.Equal(t, "unlock", intent.Legs[4].Op)
			require.Equal(t, "1001000000", intent.Legs[4].Amount)
			require.Equal(t, "2002000000", intent.Legs[9].Amount)
			require.NotNil(t, intent.Post.Orders[0].SpotHoldRemaining)
			require.Zero(t, *intent.Post.Orders[0].SpotHoldRemaining)
			require.Len(t, intent.Fees, 4)
			require.Equal(t, "50050000000", intent.Legs[0].Amount)
			require.Equal(t, "49975000000", intent.Legs[3].Amount)
			require.Equal(t, "spot", intent.Fees[0].Category)
			if tc == "success" {
				require.NoError(t, err)
				require.Equal(t, settlejournal.StateApplied, j.row.State)
				require.Equal(t, n(3), ledger.Balance("buyer", models.Spot, "BTC"))
				require.Equal(t, n(849850), ledger.Balance("buyer", models.Spot, "USDT"))
				require.Equal(t, n(0), ledger.Reserved("buyer", models.Spot, "USDT"))
				require.Zero(t, buy.SpotHold.Remaining)
				require.Equal(t, n(50), trades[0].TakerFeePaid)
				require.Len(t, records, 1)
				return
			}
			require.ErrorIs(t, err, ErrSpotUnproven)
			require.Equal(t, n(0), ledger.Balance("buyer", models.Spot, "BTC"))
			require.Equal(t, n(1000000), ledger.Balance("buyer", models.Spot, "USDT"))
			require.Equal(t, n(153153), ledger.Reserved("buyer", models.Spot, "USDT"))
			require.Equal(t, n(10), ledger.Balance("s1", models.Spot, "BTC"))
			require.Equal(t, n(1), ledger.Reserved("s1", models.Spot, "BTC"))
			require.Equal(t, n(153153), buy.SpotHold.Remaining)
			require.Zero(t, trades[0].TakerFeePaid)
			require.True(t, s.SpotAccountHeld("s1"))
			require.True(t, s.SpotAccountHeld("buyer"))
			require.True(t, s.SpotAccountHeld("s2"))
			_, err = s.SettleBatch(trades)
			require.ErrorIs(t, err, ErrAccountBlocked)
			if j.failBegin {
				require.Empty(t, records)
			} else {
				require.Len(t, records, 1)
			}
			if tc == "wallet response lost" {
				require.Equal(t, settlejournal.StateBlocked, j.row.State)
			}
			// Startup does not consult today's price/fees or create fresh IDs.
			restarted := NewFuturesSettlement(ledger, s.backend, nil, nil)
			require.NoError(t, restarted.replayTradeEffect(j.row))
			if !j.failBegin {
				require.Len(t, records, 2)
				first := <-records
				require.Equal(t, "/internal/settlement/fill", first.Path)
				require.Equal(t, j.row.EffectID, first.Key)
				require.Equal(t, first, <-records)
			}
		})
	}
}

func TestSpotQuoteConservedAtWalletPrecision(t *testing.T) {
	_, s := spotFixture(t, []string{"b"}, []string{"s"})
	tr := spotTrade("p", "b", "s", 1)
	tr.Price = fixedpoint.MustFromString("1.23456789")
	l, err := s.prepareLegs(tr)
	require.NoError(t, err)
	require.Equal(t, "1.234567", l.notional.String())
	require.Equal(t, "0.001234", l.buyerFee.String())
	require.Equal(t, "0.000617", l.sellerFee.String())
	tr.Quantity = fixedpoint.MustFromString("0.00000001")
	_, err = s.prepareLegs(tr)
	require.Error(t, err)
}

// The second seller's hold is short but another order in its wallet has
// sufficient funds. Reject the entire FOK without consuming either hold.
func TestSpotFOKShortFinalOrderRollsBackPriorLegs(t *testing.T) {
	ledger, s := spotFixture(t, []string{"buyer"}, []string{"s1", "s2"})
	n := fixedpoint.FromInt64
	trades := []*models.Trade{spotTrade("a", "buyer", "s1", 1), spotTrade("b", "buyer", "s2", 2)}
	buy := &models.Order{ID: "buy", AccountID: "buyer", Market: models.Spot, Side: models.Buy, Type: models.FOK, Quantity: n(3), Price: n(50000),
		SpotHold: &models.SpotOrderHold{Price: n(50000), FeeRate: fixedpoint.MustFromString("0.001"), Remaining: n(150150)}}
	require.NoError(t, ledger.Reserve("buyer", models.Spot, "USDT", n(150150)))
	for _, trade := range trades {
		trade.BuyOrder = buy
		sell := trade.SellOrder
		sell.ID = sell.AccountID
		sell.Side = models.Sell
		sell.Type = models.Limit
		sell.Quantity = trade.Quantity
		sell.SpotHold = &models.SpotOrderHold{Remaining: n(1)}
		require.NoError(t, ledger.Reserve(sell.AccountID, models.Spot, "BTC", n(4)))
	}
	idx, err := s.SettleBatch(trades)
	var refused *models.SpotCapacityUnavailable
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "s2", refused.OrderID)
	require.Equal(t, 1, idx)
	require.Equal(t, n(150150), buy.SpotHold.Remaining)
	require.Equal(t, n(150150), ledger.Reserved("buyer", models.Spot, "USDT"))
	require.Equal(t, n(1000000), ledger.Balance("buyer", models.Spot, "USDT"))
	require.Zero(t, ledger.Balance("buyer", models.Spot, "BTC"))
	for _, tr := range trades {
		require.Equal(t, n(4), ledger.Reserved(tr.SellOrder.ID, models.Spot, "BTC"))
		require.Equal(t, n(1), tr.SellOrder.SpotHold.Remaining)
		require.Zero(t, tr.MakerFeePaid)
		require.Zero(t, tr.TakerFeePaid)
	}
}
