package recovery

import (
	"strings"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/statestore"
)

func fx(t testing.TB, s string) fixedpoint.Fixed {
	if t != nil {
		t.Helper()
	}
	v, err := fixedpoint.FromString(s)
	if err != nil {
		panic(err)
	}
	return v
}

func key(acct string) risk.ReservedKey {
	return risk.ReservedKey{Account: acct, Market: models.Futures, Asset: "BI2XUSD"}
}

// order is a resting futures buy of 0.2 BTC at 50000, 10x: a 1000 margin hold.
func order(acct, id string) *models.Order {
	return &models.Order{
		ID: id, AccountID: acct, Symbol: "BTC-BI2XUSD", Market: models.Futures, Side: models.Buy,
		Type: models.Limit, Price: fx(nil, "50000"), Quantity: fx(nil, "0.2"), Leverage: 10,
	}
}

func hold(t *testing.T, o *models.Order) fixedpoint.Fixed {
	t.Helper()
	asset, amt := risk.ReleaseAmountFor(o)
	if asset != "BI2XUSD" || !amt.IsPositive() {
		t.Fatalf("test order has no derivable hold: %q %s", asset, amt)
	}
	return amt
}

func snapshotOf(orders ...*models.Order) statestore.Snapshot {
	return statestore.Snapshot{Orders: orders, Reservations: map[risk.ReservedKey]fixedpoint.Fixed{}}
}

func TestReconcileMatchingLockIsRestorableAndUsesBackendAmount(t *testing.T) {
	o := order("a", "o1")
	r := Reconcile(Input{Snapshot: snapshotOf(o), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): hold(t, o)}})
	if !r.Verified || !r.Restorable["a"] || len(r.AccountIssues) != 0 {
		t.Fatalf("matching state not restorable: %+v", r)
	}
	if r.RestoreLocks[key("a")] != hold(t, o) {
		t.Fatalf("RestoreLocks = %v", r.RestoreLocks)
	}
}

// The engine reduces a resting order's reservation by the fee charged on a
// partial fill; the backend does not reduce its lock. The engine's own
// reservation figure must therefore play no part in the comparison.
func TestReconcileIgnoresEngineReservationDriftFromFees(t *testing.T) {
	o := order("a", "o1")
	snap := snapshotOf(o)
	snap.Reservations[key("a")] = hold(t, o).Sub(fx(t, "20")) // engine's drifted figure
	r := Reconcile(Input{Snapshot: snap, BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): hold(t, o)}})
	if !r.Restorable["a"] {
		t.Fatalf("fee drift in the engine's own figure must not hold an account: %+v", r.AccountIssues)
	}
}

func TestReconcileStaleBackendLockBlocksOnlyThatAccount(t *testing.T) {
	a, b := order("a", "oa"), order("b", "ob")
	r := Reconcile(Input{
		Snapshot: snapshotOf(a, b),
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{
			key("a"): hold(t, a).Add(fx(t, "700")),
			key("b"): hold(t, b),
		},
	})
	if !r.Verified {
		t.Fatalf("an account-level mismatch must not hold all trading: %+v", r.GlobalIssues)
	}
	if r.Restorable["a"] || !r.Restorable["b"] {
		t.Fatalf("restorable = %v, want only b", r.Restorable)
	}
	if !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "stale lock") {
		t.Fatalf("issue = %v", r.AccountIssues["a"])
	}
	if len(r.Mismatches) != 1 || r.Mismatches[0].Backend != hold(t, a).Add(fx(t, "700")) {
		t.Fatalf("mismatches = %+v", r.Mismatches)
	}
	if _, ok := r.RestoreLocks[key("a")]; ok {
		t.Fatal("a held account's lock must not be restored into the ledger")
	}
}

func TestReconcileOrdersNeedingMoreThanLockedIsMismatch(t *testing.T) {
	o := order("a", "o1")
	r := Reconcile(Input{Snapshot: snapshotOf(o), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): fx(t, "4")}})
	if r.Restorable["a"] || !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "need more than") {
		t.Fatalf("report = %+v", r)
	}
}

func TestReconcileLockWithoutOrderIsStale(t *testing.T) {
	r := Reconcile(Input{Snapshot: snapshotOf(), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("ghost"): fx(t, "3")}})
	if r.Restorable["ghost"] || len(r.AccountIssues["ghost"]) == 0 {
		t.Fatalf("a lock no order explains must hold the account: %+v", r)
	}
	if !r.Verified {
		t.Fatal("an account-level issue must not hold all trading")
	}
}

func TestReconcileOrderWithNoLockIsMismatch(t *testing.T) {
	r := Reconcile(Input{Snapshot: snapshotOf(order("a", "o1"))})
	if r.Restorable["a"] || len(r.AccountIssues["a"]) == 0 {
		t.Fatalf("an order with no backend lock must not be restored: %+v", r)
	}
}

func TestReconcileUnderivableHoldIsNotRestorable(t *testing.T) {
	stop := order("a", "o1")
	stop.Type = models.Stop
	stop.Price = 0
	stop.StopPrice = fx(t, "49000")
	r := Reconcile(Input{Snapshot: snapshotOf(stop), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): fx(t, "1000")}})
	if r.Restorable["a"] || !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "cannot be derived") {
		t.Fatalf("stop-market order must not be restored: %+v", r)
	}
}

func TestReconcileAttachedLegIsNotRestorable(t *testing.T) {
	leg := order("a", "o1")
	leg.GroupID = "grp-1"
	r := Reconcile(Input{Snapshot: snapshotOf(leg), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): hold(t, leg)}})
	if r.Restorable["a"] || !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "attached group") {
		t.Fatalf("attached leg must not be restored without its group: %+v", r)
	}
}

func TestReconcileRoundingAllowanceScalesWithOrders(t *testing.T) {
	o := order("a", "o1")
	lock := hold(t, o).Sub(fx(t, "0.000001")) // one truncated raw unit
	r := Reconcile(Input{Snapshot: snapshotOf(o), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): lock}})
	if !r.Restorable["a"] {
		t.Fatalf("one raw unit of truncation must be tolerated: %+v", r.AccountIssues)
	}
	lock = hold(t, o).Sub(fx(t, "0.00001")) // ten raw units
	r = Reconcile(Input{Snapshot: snapshotOf(o), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): lock}})
	if r.Restorable["a"] {
		t.Fatal("ten raw units is a real difference")
	}
	r = Reconcile(Input{Snapshot: snapshotOf(o), Tolerance: fx(t, "0.0001"), BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): lock}})
	if !r.Restorable["a"] {
		t.Fatalf("configured tolerance ignored: %+v", r.AccountIssues)
	}
}

func TestReconcileMissingFillsHoldEverything(t *testing.T) {
	r := Reconcile(Input{MissingFills: []string{"trade-1"}})
	if r.Verified || len(r.GlobalIssues) != 1 {
		t.Fatalf("report = %+v", r)
	}
}

func TestReconcileFreshStoreOnlyProvablyEmpty(t *testing.T) {
	if r := Reconcile(Input{Fresh: true}); !r.Verified {
		t.Fatalf("empty fresh store must verify: %+v", r.GlobalIssues)
	}
	if r := Reconcile(Input{Fresh: true, JournalRows: 3}); r.Verified {
		t.Fatal("fresh store with prior journal rows must not verify")
	}
	if r := Reconcile(Input{Fresh: true, BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a"): fx(t, "1")}}); r.Verified {
		t.Fatal("fresh store with backend locks must not verify")
	}
}
