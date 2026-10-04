package risk

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// TestSpotReservationSurvivesFuturesLiquidation is the regression test for
// the confirmed production bug that motivated partitioning this ledger by
// market type: before this change, Spot and Futures shared one balance pool
// per account+asset, and Ledger.Debit only checked total balance, never
// what was reserved — so a futures liquidation's debit could silently
// consume funds a resting spot order had already reserved. Nothing
// cancelled or revalidated the resting spot order when that happened; if it
// later filled, its own Debit call could fail, which halts the ENTIRE
// symbol's matching pending manual reconciliation
// (matching/engine.go's settlement-failure halt path).
//
// This test reproduces the exact scenario: a resting spot order reserves
// funds, then a simulated futures liquidation debits an amount that would,
// under the old single-pool design, have exceeded what was available
// outside the spot reservation. It must prove:
//  1. The futures debit succeeds using ONLY the Futures pool's own balance,
//     never touching Spot's balance or reservation at all.
//  2. The Spot reservation is completely unaffected by the Futures activity.
//  3. The spot order can still fill (its own Debit succeeds) afterward —
//     no halt condition is created.
func TestSpotReservationSurvivesFuturesLiquidation(t *testing.T) {
	l := NewLedger()
	const account = "trader1"
	const asset = "BI2XUSD"

	// Fund BOTH pools independently, as a real account would after Phase 1's
	// migration split (this is the point: they are genuinely separate funds
	// now, not one pool with two labels).
	if err := l.Deposit(account, models.Spot, asset, fixedpoint.FromInt64(1000)); err != nil {
		t.Fatalf("deposit spot: %v", err)
	}
	if err := l.Deposit(account, models.Futures, asset, fixedpoint.FromInt64(1000)); err != nil {
		t.Fatalf("deposit futures: %v", err)
	}

	// A resting spot order reserves 800 of the 1000 spot balance — e.g. a
	// large limit buy sitting on the book.
	if err := l.Reserve(account, models.Spot, asset, fixedpoint.FromInt64(800)); err != nil {
		t.Fatalf("reserve spot: %v", err)
	}
	if got := l.Available(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(200)) {
		t.Fatalf("spot available after reserve = %s, want 200", got)
	}

	// Simulate a futures liquidation debiting a LARGE loss — specifically,
	// an amount that would have been impossible to satisfy from a single
	// shared pool's "available outside the spot reservation" (200) without
	// dipping into the spot order's 800 reservation, but is well within the
	// Futures pool's own independent 1000 balance. Under the OLD design
	// (one pool, Debit checks only total balance), this exact debit against
	// a shared 2000 total would have succeeded by silently eating into the
	// funds the resting spot order already claimed. Under the split design,
	// it can only ever draw from the Futures pool's own 1000.
	liquidationLoss := fixedpoint.FromInt64(900)
	if err := l.Debit(account, models.Futures, asset, liquidationLoss); err != nil {
		t.Fatalf("futures liquidation debit: %v", err)
	}

	// The Futures pool reflects the loss.
	if got := l.Balance(account, models.Futures, asset); !got.Equal(fixedpoint.FromInt64(100)) {
		t.Fatalf("futures balance after liquidation = %s, want 100 (1000 - 900)", got)
	}

	// THE CRITICAL ASSERTION: the Spot pool — balance, reservation, and
	// available — is completely untouched by the Futures liquidation. This
	// is what "separate pools" structurally guarantees that a shared pool
	// with only a soft reservation convention could not: there is no code
	// path by which a Futures-scoped Debit call can reach Spot's map entry
	// at all, let alone its reservation.
	if got := l.Balance(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(1000)) {
		t.Fatalf("spot balance after futures liquidation = %s, want unchanged 1000", got)
	}
	if got := l.Reserved(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(800)) {
		t.Fatalf("spot reserved after futures liquidation = %s, want unchanged 800 (this is the bug: a shared pool would have shrunk this)", got)
	}
	if got := l.Available(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(200)) {
		t.Fatalf("spot available after futures liquidation = %s, want unchanged 200", got)
	}

	// The resting spot order can still fill: settlement's Debit call for the
	// full reserved amount must succeed, proving no halt condition was
	// created. This is the real-world consequence check — under the old
	// bug, this Debit could fail if the liquidation had silently consumed
	// the funds backing this reservation, which would halt the entire
	// symbol per matching/engine.go's settlement-failure path.
	if err := l.Debit(account, models.Spot, asset, fixedpoint.FromInt64(800)); err != nil {
		t.Fatalf("spot order fill debit failed (this would halt the symbol in production): %v", err)
	}
	if got := l.Available(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(200)) {
		t.Fatalf("spot available after fill = %s, want 200 (1000 - 800 debited, 0 remaining reserved)", got)
	}
	if got := l.Reserved(account, models.Spot, asset); !got.IsZero() {
		t.Fatalf("spot reserved after fill = %s, want 0", got)
	}
}

// TestPerPoolInvariant_AvailablePlusReservedEqualsBalance asserts the core
// ledger invariant holds independently within EACH market pool, across a
// sequence of operations that touches both pools for the same account+asset
// — the invariant must never leak across pools (e.g. a Futures operation
// must never cause Spot's available+reserved to stop summing to its own
// balance).
func TestPerPoolInvariant_AvailablePlusReservedEqualsBalance(t *testing.T) {
	l := NewLedger()
	const account = "trader2"
	const asset = "BI2XUSD"

	check := func(t *testing.T, market models.MarketType, label string) {
		t.Helper()
		bal := l.Balance(account, market, asset)
		avail := l.Available(account, market, asset)
		res := l.Reserved(account, market, asset)
		if !avail.Add(res).Equal(bal) {
			t.Fatalf("%s: available(%s) + reserved(%s) != balance(%s)", label, avail, res, bal)
		}
	}

	_ = l.Deposit(account, models.Spot, asset, fixedpoint.FromInt64(500))
	_ = l.Deposit(account, models.Futures, asset, fixedpoint.FromInt64(500))
	check(t, models.Spot, "after both deposits (spot)")
	check(t, models.Futures, "after both deposits (futures)")

	_ = l.Reserve(account, models.Spot, asset, fixedpoint.FromInt64(300))
	check(t, models.Spot, "after spot reserve (spot)")
	check(t, models.Futures, "after spot reserve (futures, must be untouched)")
	if got := l.Balance(account, models.Futures, asset); !got.Equal(fixedpoint.FromInt64(500)) {
		t.Fatalf("futures balance changed by a spot-only reserve: got %s, want unchanged 500", got)
	}

	_ = l.Debit(account, models.Futures, asset, fixedpoint.FromInt64(400))
	check(t, models.Spot, "after futures debit (spot, must be untouched)")
	check(t, models.Futures, "after futures debit (futures)")
	if got := l.Reserved(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(300)) {
		t.Fatalf("spot reservation changed by a futures-only debit: got %s, want unchanged 300", got)
	}

	if err := l.TransferBetweenPools(account, models.Spot, models.Futures, asset, fixedpoint.FromInt64(100)); err != nil {
		t.Fatalf("transfer: %v", err)
	}
	check(t, models.Spot, "after transfer (spot)")
	check(t, models.Futures, "after transfer (futures)")
	if got := l.Balance(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(400)) {
		t.Fatalf("spot balance after transfer = %s, want 400 (500 - 100)", got)
	}
	if got := l.Balance(account, models.Futures, asset); !got.Equal(fixedpoint.FromInt64(200)) {
		t.Fatalf("futures balance after transfer = %s, want 200 (100 + 100)", got)
	}
}

// TestTransferBetweenPools_RespectsAvailableNotTotal confirms a transfer can
// only draw on unreserved funds in the source pool, matching how every
// other balance-reducing operation in this ledger behaves — it must not be
// a backdoor that bypasses the reservation a resting order is relying on.
func TestTransferBetweenPools_RespectsAvailableNotTotal(t *testing.T) {
	l := NewLedger()
	const account = "trader3"
	const asset = "BI2XUSD"

	_ = l.Deposit(account, models.Spot, asset, fixedpoint.FromInt64(1000))
	_ = l.Reserve(account, models.Spot, asset, fixedpoint.FromInt64(900)) // only 100 available

	if err := l.TransferBetweenPools(account, models.Spot, models.Futures, asset, fixedpoint.FromInt64(500)); err == nil {
		t.Fatal("expected transfer exceeding available (not total) balance to fail")
	}
	// Nothing should have moved.
	if got := l.Balance(account, models.Spot, asset); !got.Equal(fixedpoint.FromInt64(1000)) {
		t.Fatalf("spot balance after failed transfer = %s, want unchanged 1000", got)
	}
	if got := l.Balance(account, models.Futures, asset); !got.IsZero() {
		t.Fatalf("futures balance after failed transfer = %s, want 0", got)
	}

	// Exactly the available amount succeeds.
	if err := l.TransferBetweenPools(account, models.Spot, models.Futures, asset, fixedpoint.FromInt64(100)); err != nil {
		t.Fatalf("transfer of exactly available amount failed: %v", err)
	}
}
