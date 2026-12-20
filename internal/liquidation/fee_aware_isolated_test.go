package liquidation

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/stretchr/testify/require"
)

func TestFeeAwareIsolatedIndicativeTrigger(t *testing.T) {
	mmr := fixedpoint.MustFromString("0.005")
	for _, tc := range []struct {
		name         string
		side         models.OrderSide
		size, margin string
		fee, trigger string
		healthy      string
		triggered    string
	}{
		{"long, whole wallet", models.Buy, "9.9552", "99.552", "0.02", "92.3076923", "92.31", "92.30"},
		{"short, whole wallet", models.Sell, "9.9552", "99.552", "0.02", "107.31707317", "107.31", "107.32"},
		{"long, already discounted fee", models.Buy, "9.9552", "99.552", "0.01", "91.37055838", "91.38", "91.37"},
		{"short, already discounted fee", models.Sell, "9.9552", "99.552", "0.01", "108.37438424", "108.37", "108.38"},
		{"long, zero fee", models.Buy, "9.9552", "99.552", "0", "90.4522613", "90.46", "90.45"},
		{"long, no positive trigger at 1x", models.Buy, "1", "100", "0.02", "0", "0.01", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pos := &settlement.Position{Side: tc.side, EntryPrice: fpx(100), Size: fixedpoint.MustFromString(tc.size),
				Margin: fixedpoint.MustFromString(tc.margin), MarginMode: models.MarginIsolated}
			rate := fixedpoint.MustFromString(tc.fee)
			trigger, ok := feeAwareIsolatedTrigger(pos, mmr, rate)
			require.True(t, ok)
			require.LessOrEqual(t, trigger.Sub(fixedpoint.MustFromString(tc.trigger)).Abs(), fixedpoint.Fixed(3))
			a, ok := assessFeeAwareIsolated(pos, fixedpoint.MustFromString(tc.healthy), mmr, rate)
			require.True(t, ok)
			require.False(t, a.triggered())
			if tc.triggered != "" {
				a, ok = assessFeeAwareIsolated(pos, fixedpoint.MustFromString(tc.triggered), mmr, rate)
				require.True(t, ok)
				require.True(t, a.triggered())
			}
		})
	}
}

func TestFeeAwareIsolatedEntryBoundaryAndInvalidInputs(t *testing.T) {
	mmr, penalty := fixedpoint.MustFromString("0.005"), fixedpoint.MustFromString("0.02")
	for _, side := range []models.OrderSide{models.Buy, models.Sell} {
		pos := &settlement.Position{Side: side, EntryPrice: fpx(100), Size: fpx(100), MarginMode: models.MarginIsolated}
		for _, tc := range []struct {
			margin    int64
			triggered bool
		}{{251, false}, {250, true}, {200, true}, {100, true}} {
			pos.Margin = fpx(tc.margin)
			a, ok := assessFeeAwareIsolated(pos, fpx(100), mmr, penalty)
			require.True(t, ok)
			require.Equal(t, fpx(50), a.maintenance)
			require.Equal(t, fpx(200), a.estimatedPenalty)
			require.Equal(t, tc.triggered, a.triggered(), "side %s margin %d", side, tc.margin)
		}
		for _, bad := range []fixedpoint.Fixed{fixedpoint.MustFromString("-0.01"), fpx(1)} {
			_, ok := assessFeeAwareIsolated(pos, fpx(100), mmr, bad)
			require.False(t, ok)
		}
		pos.MarginMode = models.MarginCross
		_, ok := assessFeeAwareIsolated(pos, fpx(100), mmr, penalty)
		require.False(t, ok)
	}
}

func TestFeeAwareIsolatedSweepCandidateAndExistingPolicy(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "legacy_is_unchanged"
		if selected {
			name = "opt_in_uses_same_discounted_rate_for_trigger_and_forced_close"
		}
		t.Run(name, func(t *testing.T) {
			e, matcher, stream := futuresLiquidationFixture(t, models.Buy, models.MarginIsolated)
			pos := e.settlement.GetPosition("customer", testFuture)
			mmr := fixedpoint.MustFromString("0.005")
			// The effective rate lookup has already applied the account's 50%
			// discount to a 2% base rate. This package must not discount it again.
			discounted := fixedpoint.MustFromString("0.01")
			var lookups int
			e.SetLiquidationFee(func(account string) fixedpoint.Fixed {
				require.Equal(t, "customer", account)
				lookups++
				if lookups <= 2 {
					return discounted
				}
				return fixedpoint.MustFromString("0.02")
			})
			if selected {
				e.feeAwareIsolatedEligible = func(p *settlement.Position) bool {
					return p.ReduceOnlyGeneration() == pos.ReduceOnlyGeneration()
				}
			}
			before := e.ledger.Balance("customer", models.Futures, "USDC")
			available := e.ledger.Available("customer", models.Futures, "USDC")
			hold := e.ledger.Reserved("customer", models.Futures, "USDC")
			e.checkIsolatedAtMark(pos, fpx(92), mmr)
			require.Equal(t, before, e.ledger.Balance("customer", models.Futures, "USDC"))
			require.Equal(t, available, e.ledger.Available("customer", models.Futures, "USDC"))
			require.Equal(t, hold, e.ledger.Reserved("customer", models.Futures, "USDC"))
			require.Empty(t, liquidationEvents(stream))

			_, err := matcher.Submit(futuresOrder("fee-aware-liquidity", "market-peer", models.Buy, 91, 2))
			require.NoError(t, err)
			e.checkIsolatedAtMark(pos, fpx(91), mmr)
			if !selected {
				require.Equal(t, 0, lookups)
				require.Equal(t, pos, e.settlement.GetPosition("customer", testFuture))
				require.Empty(t, liquidationEvents(stream))
				return
			}
			require.Equal(t, 2, lookups, "rate resolved once per assessment, never again in forced order construction")
			require.Nil(t, e.settlement.GetPosition("customer", testFuture))
			liqEvents := liquidationEvents(stream)
			require.Len(t, liqEvents, 1)
			require.Equal(t, fpx(91), liqEvents[0].ExecutionPrice)
			// At the actual fill price equity = 2, effective fee = 1.82.
			// Any normal closing fee or second discount would change the .18 return.
			require.Equal(t, fixedpoint.MustFromString("0.18"), e.ledger.Balance("customer", models.Futures, "USDC").Sub(before))
		})
	}
}
