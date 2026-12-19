package main

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Tests the real scheduled forced close, wallet, treasury and PostgreSQL
// restart/recovery using the existing 100x BTC market; no new market cap is
// needed for this test. Each subtest gets a distinct temporary database.
func TestE2E_TradeIsolatedLiquidationCollectsActualPenalty(t *testing.T) {
	for _, tc := range []struct {
		name    string
		loseAck bool
	}{
		{"confirmed", false},
		{"wallet_commits_then_engine_crashes", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newE2EStack(t)
			s.startBackend()
			for _, id := range []string{"u-a", "u-b", "u-c", "u-d"} {
				s.addUser(id, "100000000000")
			}
			s.migrateClientOrders()
			require.True(t, s.startEngineVerified().Verified)
			ctx := context.Background()
			var feeRate string
			require.NoError(t, s.direct.QueryRow(ctx, "SELECT rate::text FROM fee_config WHERE key='liquidation'").Scan(&feeRate))
			require.Equal(t, "0.020000", feeRate, "real base penalty must stay at 2%")

			place := func(acct, side, kind, price, qty, id, leverage string) {
				t.Helper()
				q := tradeFixtureQuery(acct, "BTC-BI2XUSD", "FUTURES", side, kind, price, qty, id)
				q.Set("leverage", leverage)
				code, body := s.engineDo(http.MethodPost, "/order?"+q.Encode())
				mustOK(t, id, code, body)
			}
			place("u-a", "SELL", "LIMIT", "50000", "1", "capped-entry-maker", "10")
			place("u-b", "BUY", "IOC", "50000", "1", "capped-entry-owner", "100")
			s.waitJournalApplied(t, 1)
			beforeTotal, beforeLocked := s.backendRow("u-b")
			require.Equal(t, "0", beforeLocked)
			require.Len(t, s.enginePositions("u-b"), 1)
			place("u-c", "BUY", "LIMIT", "49745", "2", "capped-lower-bid", "10")
			if tc.loseAck {
				s.fault.dropAckPayload = func(path string, body []byte) bool {
					return path == "/internal/settlement/fill" && bytes.Contains(body, []byte(`"category":"liquidation"`))
				}
				s.fault.afterDrop = s.killEngine
			}
			// Marks a 0.51% move: 500 posted margin less 255 realized loss
			// leaves 245 BI2XUSD. The configured base fee would be 994.90.
			place("u-d", "SELL", "IOC", "49745", "0.1", "capped-fresh-mark", "10")
			if tc.loseAck {
				s.waitFor(t, "scheduled liquidation wallet acknowledgement to be lost", 35*time.Second, func() bool {
					return s.fault.drops.Load() == 1
				})
				time.Sleep(time.Second)
				s.fault.dropAckPayload = nil
				s.clearFaults()
			} else {
				s.waitJournalApplied(t, 3)
				require.Empty(t, s.enginePositions("u-b"))
			}

			evidence := func() {
				t.Helper()
				var entries int
				var routed string
				require.NoError(t, s.direct.QueryRow(ctx, `
					SELECT count(*), COALESCE(sum(amount_raw),0)::text
					FROM platform_treasury_entries WHERE account_id='u-b' AND category='liquidation'`).Scan(&entries, &routed))
				require.Equal(t, 1, entries)
				require.Equal(t, "245000000", routed, "the treasury receives only collectible collateral")
				var feeAmount, creditAmount string
				require.NoError(t, s.direct.QueryRow(ctx, `
					SELECT f->>'amount', l->>'amount'
					FROM settlement_journal j,
					     LATERAL jsonb_array_elements(j.payload::jsonb->'fees') f,
					     LATERAL jsonb_array_elements(j.payload::jsonb->'legs') l
					WHERE f->>'category'='liquidation' AND f->>'payerUserId'='u-b'
					  AND l->>'userId'='u-b' AND l->>'op'='credit'`).Scan(&feeAmount, &creditAmount))
				require.Equal(t, "245000000", feeAmount)
				require.Equal(t, feeAmount, creditAmount, "this liquidation cannot use the customer's unrelated available balance")
				total, locked := s.backendRow("u-b")
				require.Equal(t, beforeTotal, total)
				require.Equal(t, beforeLocked, locked)
				require.Equal(t, 3, s.fillKeyCount(), "wallet effects are applied once")
			}
			evidence()
			if !tc.loseAck {
				s.killEngine()
			}
			require.True(t, s.startEngineVerified().Verified)
			s.waitJournalApplied(t, 3)
			require.Empty(t, s.enginePositions("u-b"), "durable post-state restores the true closed position")
			evidence()
			for _, id := range []string{"u-a", "u-b", "u-c", "u-d"} {
				s.requireConsistent(id)
			}
		})
	}
}
