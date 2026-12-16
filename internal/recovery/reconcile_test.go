package recovery

import (
	"strings"
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/statestore"
)

func fx(t *testing.T, s string) fixedpoint.Fixed {
	t.Helper()
	v, err := fixedpoint.FromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func key(acct, asset string) risk.ReservedKey {
	return risk.ReservedKey{Account: acct, Market: models.Futures, Asset: asset}
}

func order(acct string) *models.Order {
	return &models.Order{ID: "o-" + acct, AccountID: acct, Symbol: "BTC-BI2XUSD", Market: models.Futures}
}

func TestReconcileMatchingStateIsRestorable(t *testing.T) {
	r := Reconcile(Input{
		Snapshot:     statestore.Snapshot{Orders: []*models.Order{order("a")}, Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")}},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")},
	})
	if !r.Verified || !r.Restorable["a"] || len(r.AccountIssues) != 0 {
		t.Fatalf("matching state not restorable: %+v", r)
	}
}

func TestReconcileStaleBackendLockBlocksOnlyThatAccount(t *testing.T) {
	r := Reconcile(Input{
		Snapshot: statestore.Snapshot{
			Orders:       []*models.Order{order("a"), order("b")},
			Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10"), key("b", "BI2XUSD"): fx(t, "5")},
		},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "25"), key("b", "BI2XUSD"): fx(t, "5")},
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
	if len(r.Mismatches) != 1 || r.Mismatches[0].Backend != fx(t, "25") {
		t.Fatalf("mismatches = %+v", r.Mismatches)
	}
}

func TestReconcileEngineReservationAboveBackendIsMismatch(t *testing.T) {
	r := Reconcile(Input{
		Snapshot:     statestore.Snapshot{Orders: []*models.Order{order("a")}, Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")}},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "4")},
	})
	if r.Restorable["a"] || !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "exceeds backend lock") {
		t.Fatalf("report = %+v", r)
	}
}

func TestReconcileOrderWithoutReservationAndReservationWithoutOrder(t *testing.T) {
	r := Reconcile(Input{
		Snapshot: statestore.Snapshot{
			Orders:       []*models.Order{order("a")},
			Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("b", "BI2XUSD"): fx(t, "3")},
		},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("b", "BI2XUSD"): fx(t, "3")},
	})
	if r.Restorable["a"] || r.Restorable["b"] || len(r.AccountIssues["a"]) == 0 || len(r.AccountIssues["b"]) == 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestReconcileAttachedLegIsNotRestorable(t *testing.T) {
	leg := order("a")
	leg.GroupID = "grp-1"
	r := Reconcile(Input{
		Snapshot:     statestore.Snapshot{Orders: []*models.Order{leg}, Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")}},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")},
	})
	if r.Restorable["a"] || !strings.Contains(strings.Join(r.AccountIssues["a"], ";"), "attached group") {
		t.Fatalf("attached leg must not be restored without its group: %+v", r)
	}
}

func TestReconcileToleranceAllowsRawUnitRounding(t *testing.T) {
	in := Input{
		Snapshot:     statestore.Snapshot{Orders: []*models.Order{order("a")}, Reservations: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10.0000005")}},
		BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "10")},
	}
	if r := Reconcile(in); r.Restorable["a"] {
		t.Fatal("a difference above zero tolerance must not restore")
	}
	in.Tolerance = fx(t, "0.000001")
	if r := Reconcile(in); !r.Restorable["a"] {
		t.Fatalf("difference within tolerance must restore: %+v", r.AccountIssues)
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
	if r := Reconcile(Input{Fresh: true, BackendLocks: map[risk.ReservedKey]fixedpoint.Fixed{key("a", "BI2XUSD"): fx(t, "1")}}); r.Verified {
		t.Fatal("fresh store with backend locks must not verify")
	}
}
