// Package recovery decides, from durable evidence, whether the engine's state
// rebuilt after a restart can be trusted. It restores nothing itself: it
// returns a verdict, and anything it cannot prove stays blocked.
//
// Evidence used:
//   - the durable state store: resting orders and positions;
//   - the settlement journal, via the trade IDs of settled fills, to prove the
//     stored orders and positions include every settled fill;
//   - the backend's per-pool locked balances, an independent record.
//
// The funds a resting order holds are not taken from the engine's own ledger
// snapshot. That figure drifts from the backend by the fees charged against a
// resting order's reservation (the engine reduces the reservation by the fee,
// the backend does not reduce its lock), so comparing the two flags every
// partially filled order. Instead the hold each restored order should have is
// recomputed from the order itself, exactly as cancelling it would release it,
// and compared with the backend's lock. When they agree, the backend's figure
// becomes the restored reservation.
//
// Verdicts are per account where evidence can be attributed to an account, and
// global where it cannot. Global issues hold all trading.
package recovery

import (
	"fmt"
	"sort"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/statestore"
)

// rawUnit is one backend raw unit (6 decimals) in engine fixed point.
const rawUnit = fixedpoint.Fixed(100)

// Input is everything Reconcile needs. It performs no I/O.
type Input struct {
	// Fresh is true when the state store had never been used before this start.
	Fresh bool
	// JournalRows counts settlement journal rows of any state.
	JournalRows int64
	// MissingFills are settled trade IDs absent from the state store.
	MissingFills []string
	Snapshot     statestore.Snapshot
	// BackendLocks are the backend's non-zero locked amounts per pool.
	BackendLocks map[risk.ReservedKey]fixedpoint.Fixed
	// Tolerance is added to the rounding allowance. The backend stores 6
	// decimals and truncates each lock, so a pool holding n orders may differ
	// from the engine's exact sum by up to n+1 raw units even when correct.
	Tolerance fixedpoint.Fixed
}

// Report is the outcome of a reconciliation.
type Report struct {
	// Verified is true only when there are no global issues.
	Verified bool
	// GlobalIssues each hold all trading.
	GlobalIssues []string
	// AccountIssues block only the named account.
	AccountIssues map[string][]string
	// Restorable accounts have orders whose holds match the backend's locks.
	Restorable map[string]bool
	// RestoreLocks is the amount to reserve in the ledger for each pool of a
	// restorable account: the backend's lock.
	RestoreLocks map[risk.ReservedKey]fixedpoint.Fixed
	// Mismatches list every pool where the expected hold and the lock differ.
	Mismatches []Mismatch
}

// Mismatch is one pool where the expected hold and the backend lock differ.
type Mismatch struct {
	Key      risk.ReservedKey
	Expected fixedpoint.Fixed
	Backend  fixedpoint.Fixed
}

func absDiff(a, b fixedpoint.Fixed) fixedpoint.Fixed {
	if a.GreaterThan(b) {
		return a.Sub(b)
	}
	return b.Sub(a)
}

// Reconcile compares the restored state with the independent evidence.
func Reconcile(in Input) Report {
	r := Report{
		AccountIssues: map[string][]string{},
		Restorable:    map[string]bool{},
		RestoreLocks:  map[risk.ReservedKey]fixedpoint.Fixed{},
	}

	if in.Fresh {
		// A store that has never run holds no evidence about what existed before
		// it. It is provably empty only if nothing was ever journaled and the
		// backend holds no locks.
		if in.JournalRows > 0 || len(in.BackendLocks) > 0 || len(in.Snapshot.Orders) > 0 || len(in.Snapshot.Positions) > 0 {
			r.GlobalIssues = append(r.GlobalIssues,
				"fresh state store but prior settlement or backend locks exist: orders and positions from before the store cannot be proven")
		}
	}
	if len(in.MissingFills) > 0 {
		shown := in.MissingFills
		if len(shown) > 5 {
			shown = shown[:5]
		}
		r.GlobalIssues = append(r.GlobalIssues, fmt.Sprintf(
			"state store is behind settlement: %d settled trade(s) not reflected, e.g. %v", len(in.MissingFills), shown))
	}

	type pool struct {
		expected fixedpoint.Fixed
		orders   int
	}
	expected := map[string]map[risk.ReservedKey]*pool{}
	ordersByAccount := map[string][]*models.Order{}
	unprovable := map[string][]string{}
	nativeAttached := map[string][]*models.Order{}
	exactSpot := map[risk.ReservedKey]bool{}
	addExpected := func(account string, k risk.ReservedKey, amount fixedpoint.Fixed) {
		if expected[account] == nil {
			expected[account] = map[risk.ReservedKey]*pool{}
		}
		if expected[account][k] == nil {
			expected[account][k] = &pool{}
		}
		expected[account][k].expected = expected[account][k].expected.Add(amount)
		expected[account][k].orders++
	}
	for _, o := range in.Snapshot.Orders {
		ordersByAccount[o.AccountID] = append(ordersByAccount[o.AccountID], o)
		if o.GroupID != "" {
			if o.AttachedParentID != "" {
				nativeAttached[o.GroupID] = append(nativeAttached[o.GroupID], o)
				continue
			}
			// The attached TP/SL group (OCO link and trigger state) lives only in
			// memory, so a restored leg would rest without its sibling link.
			unprovable[o.AccountID] = append(unprovable[o.AccountID],
				fmt.Sprintf("order %s belongs to attached group %s whose linkage is not durable", o.ID, o.GroupID))
			continue
		}
		asset, amount := risk.ReleaseAmountFor(o)
		if asset == "" || !amount.IsPositive() {
			unprovable[o.AccountID] = append(unprovable[o.AccountID],
				fmt.Sprintf("order %s (%s) holds an amount that cannot be derived from the order", o.ID, o.Type))
			continue
		}
		k := risk.ReservedKey{Account: o.AccountID, Market: o.Market, Asset: asset}
		if h := o.SpotHold; h != nil {
			// Unlike legacy estimates, these holds are already quantized in
			// wallet units. Neither a stale saved amount nor even one missing
			// raw unit may be borrowed from a different order on restart.
			exactSpot[k] = true
			if o.Market != models.Spot || h.FeeRate.IsNegative() || (o.IsBuy() && (!h.Price.IsPositive() || (o.Price.IsPositive() && o.Price != h.Price))) || h.Remaining != risk.SpotHoldForRemaining(o, o.RemainingQty()) || h.Remaining != risk.SpotWalletAmount(h.Remaining) {
				unprovable[o.AccountID] = append(unprovable[o.AccountID], fmt.Sprintf("order %s has inconsistent Spot lock terms", o.ID))
				continue
			}
		}
		addExpected(o.AccountID, k, amount)
	}
	sharedSpot := map[risk.ReservedKey]bool{}
	for _, group := range nativeAttached {
		key, qty, err := verifyNativeProtection(group, in.Snapshot.Positions)
		if err != nil {
			for _, o := range group {
				unprovable[o.AccountID] = append(unprovable[o.AccountID], err.Error())
			}
			continue
		}
		if qty.IsPositive() {
			addExpected(key.Account, key, qty)
			sharedSpot[key] = true
		}
	}
	backendByAccount := map[string]map[risk.ReservedKey]fixedpoint.Fixed{}
	for k, v := range in.BackendLocks {
		if backendByAccount[k.Account] == nil {
			backendByAccount[k.Account] = map[risk.ReservedKey]fixedpoint.Fixed{}
		}
		backendByAccount[k.Account][k] = v
	}

	accounts := map[string]struct{}{}
	for a := range expected {
		accounts[a] = struct{}{}
	}
	for a := range backendByAccount {
		accounts[a] = struct{}{}
	}
	for a := range ordersByAccount {
		accounts[a] = struct{}{}
	}
	names := make([]string, 0, len(accounts))
	for a := range accounts {
		names = append(names, a)
	}
	sort.Strings(names)

	for _, a := range names {
		ok := true
		if msgs := unprovable[a]; len(msgs) > 0 {
			ok = false
			r.AccountIssues[a] = append(r.AccountIssues[a], msgs...)
		}
		keys := map[risk.ReservedKey]struct{}{}
		for k := range expected[a] {
			keys[k] = struct{}{}
		}
		for k := range backendByAccount[a] {
			keys[k] = struct{}{}
		}
		for k := range keys {
			var want fixedpoint.Fixed
			n := 0
			if p := expected[a][k]; p != nil {
				want, n = p.expected, p.orders
			}
			got := backendByAccount[a][k]
			allowance := in.Tolerance.Add(rawUnit.Mul(fixedpoint.FromInt64(int64(n + 1))))
			if exactSpot[k] {
				allowance = 0
			}
			if sharedSpot[k] {
				// A native Spot pair represents one exact shared hold.
				// Require agreement with both persisted and backend balances
				// rather than guessing ownership of a mismatched pooled lock.
				allowance = 0
				if in.Snapshot.Reservations[k] != want {
					ok = false
					r.AccountIssues[a] = append(r.AccountIssues[a],
						fmt.Sprintf("%s/%s: durable reservation does not cover the verified shared protection", k.Market, k.Asset))
				}
			}
			if absDiff(want, got).GreaterThan(allowance) {
				ok = false
				r.Mismatches = append(r.Mismatches, Mismatch{Key: k, Expected: want, Backend: got})
				kind := "backend lock exceeds what the restored orders hold (stale lock)"
				if got.LessThan(want) {
					kind = "restored orders need more than the backend has locked"
				}
				r.AccountIssues[a] = append(r.AccountIssues[a],
					fmt.Sprintf("%s/%s: orders hold %s, backend locked %s: %s", k.Market, k.Asset, want, got, kind))
			}
		}
		if ok && len(ordersByAccount[a]) > 0 {
			r.Restorable[a] = true
			for k, v := range backendByAccount[a] {
				r.RestoreLocks[k] = v
			}
		}
	}
	sort.Slice(r.Mismatches, func(i, j int) bool {
		a, b := r.Mismatches[i].Key, r.Mismatches[j].Key
		if a.Account != b.Account {
			return a.Account < b.Account
		}
		if a.Market != b.Market {
			return a.Market < b.Market
		}
		return a.Asset < b.Asset
	})

	r.Verified = len(r.GlobalIssues) == 0
	return r
}
