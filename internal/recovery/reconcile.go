// Package recovery decides, from durable evidence, whether the engine's state
// rebuilt after a restart can be trusted. It restores nothing itself: it
// returns a verdict, and anything it cannot prove stays blocked.
//
// Evidence used:
//   - the durable state store (resting orders, positions, reservations);
//   - the settlement journal, via the trade IDs of settled fills, to prove the
//     stored orders and positions include every settled fill;
//   - the backend's per-pool locked balances, an independent record, compared
//     with the restored reservations.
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
	// Tolerance is the largest |engine - backend| treated as equal. The backend
	// stores 6 decimals and the engine 8, and every lock truncates, so exact
	// equality cannot always hold; the default is zero.
	Tolerance fixedpoint.Fixed
}

func absDiff(a, b fixedpoint.Fixed) fixedpoint.Fixed {
	if a.GreaterThan(b) {
		return a.Sub(b)
	}
	return b.Sub(a)
}

// Report is the outcome of a reconciliation.
type Report struct {
	// Verified is true only when there are no global issues.
	Verified bool
	// GlobalIssues each hold all trading.
	GlobalIssues []string
	// AccountIssues block only the named account.
	AccountIssues map[string][]string
	// Restorable accounts have orders and reservations proven consistent.
	Restorable map[string]bool
	// Mismatches list every pool where the engine and the backend disagree.
	Mismatches []Mismatch
}

// Mismatch is one pool where restored and backend amounts differ.
type Mismatch struct {
	Key     risk.ReservedKey
	Engine  fixedpoint.Fixed
	Backend fixedpoint.Fixed
}

// Reconcile compares the restored state with the independent evidence.
func Reconcile(in Input) Report {
	r := Report{AccountIssues: map[string][]string{}, Restorable: map[string]bool{}}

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

	engineByAccount := map[string]map[risk.ReservedKey]fixedpoint.Fixed{}
	for k, v := range in.Snapshot.Reservations {
		if engineByAccount[k.Account] == nil {
			engineByAccount[k.Account] = map[risk.ReservedKey]fixedpoint.Fixed{}
		}
		engineByAccount[k.Account][k] = v
	}
	backendByAccount := map[string]map[risk.ReservedKey]fixedpoint.Fixed{}
	for k, v := range in.BackendLocks {
		if backendByAccount[k.Account] == nil {
			backendByAccount[k.Account] = map[risk.ReservedKey]fixedpoint.Fixed{}
		}
		backendByAccount[k.Account][k] = v
	}
	ordersByAccount := map[string][]*models.Order{}
	for _, o := range in.Snapshot.Orders {
		ordersByAccount[o.AccountID] = append(ordersByAccount[o.AccountID], o)
	}

	accounts := map[string]struct{}{}
	for a := range engineByAccount {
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
		keys := map[risk.ReservedKey]struct{}{}
		for k := range engineByAccount[a] {
			keys[k] = struct{}{}
		}
		for k := range backendByAccount[a] {
			keys[k] = struct{}{}
		}
		ok := true
		for k := range keys {
			e, b := engineByAccount[a][k], backendByAccount[a][k]
			if absDiff(e, b).GreaterThan(in.Tolerance) {
				ok = false
				r.Mismatches = append(r.Mismatches, Mismatch{Key: k, Engine: e, Backend: b})
				kind := "backend lock exceeds engine reservation (stale lock)"
				if b.LessThan(e) {
					kind = "engine reservation exceeds backend lock"
				}
				r.AccountIssues[a] = append(r.AccountIssues[a],
					fmt.Sprintf("%s/%s/%s: engine=%s backend=%s: %s", k.Market, k.Asset, a, e, b, kind))
			}
		}
		if len(ordersByAccount[a]) > 0 && len(engineByAccount[a]) == 0 {
			ok = false
			r.AccountIssues[a] = append(r.AccountIssues[a], "resting orders recorded without any reservation")
		}
		for _, o := range ordersByAccount[a] {
			if o.GroupID != "" {
				// The attached TP/SL group (OCO link and trigger state) lives only in
				// memory, so a restored leg would rest without its sibling link.
				ok = false
				r.AccountIssues[a] = append(r.AccountIssues[a],
					fmt.Sprintf("order %s belongs to attached group %s whose linkage is not durable", o.ID, o.GroupID))
				break
			}
		}
		if ok && len(ordersByAccount[a]) > 0 {
			r.Restorable[a] = true
		}
		if ok && len(engineByAccount[a]) > 0 && len(ordersByAccount[a]) == 0 {
			// A reservation with no order to explain it would hold funds forever.
			r.Restorable[a] = false
			r.AccountIssues[a] = append(r.AccountIssues[a], "reservation recorded without any resting order")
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
