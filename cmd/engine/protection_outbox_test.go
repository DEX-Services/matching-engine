package main

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/stretchr/testify/require"
)

// A durable in-memory stand-in lets tests kill a worker at a boundary and
// create a new worker against exactly the saved record and book evidence.
type protectionMemory struct {
	row        settlejournal.ProtectionWork
	applied    bool
	loseClaim  bool
	loseFinish bool
}

func (m *protectionMemory) ReadyProtection(_ context.Context, _ int) ([]settlejournal.ProtectionWork, error) {
	if !m.applied || m.row.State != settlejournal.ProtectionPending {
		return nil, nil
	}
	return []settlejournal.ProtectionWork{m.row}, nil
}
func (m *protectionMemory) ClaimProtection(_ context.Context, id string, observed json.RawMessage) (bool, error) {
	if id != m.row.ID || m.row.State != settlejournal.ProtectionPending || string(observed) != string(m.row.Body) {
		return false, nil
	}
	m.row.State = settlejournal.ProtectionInstalling
	if m.loseClaim {
		return false, fmt.Errorf("claim acknowledgement lost")
	}
	return true, nil
}
func (m *protectionMemory) FinishProtection(_ context.Context, id, state, detail string) error {
	if id != m.row.ID || m.row.State != settlejournal.ProtectionInstalling || m.loseFinish {
		return fmt.Errorf("receipt not recorded")
	}
	m.row.State, m.row.Detail = state, detail
	return nil
}

func outboxFixture(t *testing.T) (models.ProtectionIntent, *protectionMemory) {
	t.Helper()
	n := fixedpoint.FromInt64
	entry := &models.Order{ID: "parent", AccountID: "account", Symbol: "BTC-USDC", Market: models.Futures,
		Side: models.Buy, ProtectionPlan: &models.ProtectionPlan{TakeProfit: n(110), StopLoss: n(90)}}
	p, ok := models.NewProtectionIntent(entry, "settled-trade", models.OpenedProtection{Quantity: n(2), Generation: "same"})
	require.True(t, ok)
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	return p, &protectionMemory{row: settlejournal.ProtectionWork{ID: p.ID, Account: p.Account, Symbol: p.Symbol,
		State: settlejournal.ProtectionPending, Body: raw, Proven: true}}
}

func TestProtectionOutboxRestartBeforeClaimReplaysOnlyWhenSettlementApplied(t *testing.T) {
	p, store := outboxFixture(t)
	ctx := context.Background()
	step := []string{}
	newWorker := func() protectionWorker {
		return protectionWorker{store: store, install: func(got models.ProtectionIntent) error {
			require.Equal(t, p, got)
			require.Equal(t, settlejournal.ProtectionInstalling, store.row.State)
			step = append(step, "install")
			return nil
		}, flush: func(context.Context) error {
			require.Equal(t, settlejournal.ProtectionInstalling, store.row.State)
			step = append(step, "flush")
			return nil
		}, halt: func(settlejournal.ProtectionWork, error) { t.Fatal("unexpected hold") }}
	}
	require.NoError(t, newWorker().drain(ctx))
	require.Empty(t, step, "proof pending: do not arm a child before wallet settlement")
	// The original process never claimed. Startup can safely run this once.
	store.applied = true
	require.NoError(t, newWorker().drain(ctx))
	require.NoError(t, newWorker().drain(ctx))
	require.Equal(t, []string{"install", "flush"}, step)
	require.Equal(t, settlejournal.ProtectionDone, store.row.State)
}

func TestProtectionOutboxLostClaimNeverPlacesOrRetries(t *testing.T) {
	_, store := outboxFixture(t)
	store.applied, store.loseClaim = true, true
	halted := 0
	worker := protectionWorker{store: store, install: func(models.ProtectionIntent) error {
		t.Fatal("no side action without acknowledged claim")
		return nil
	}, halt: func(settlejournal.ProtectionWork, error) { halted++ }}
	require.Error(t, worker.drain(context.Background()))
	store.loseClaim = false
	require.NoError(t, worker.drain(context.Background()))
	require.False(t, proveInstalledProtection(store.row, nil))
	require.Equal(t, settlejournal.ProtectionInstalling, store.row.State)
	require.Equal(t, 1, halted)
}

func TestProtectionOutboxLostReceiptAcceptsOnlyExactSavedChildren(t *testing.T) {
	p, store := outboxFixture(t)
	store.applied, store.loseFinish = true, true
	var saved []*models.Order
	installs := 0
	worker := protectionWorker{store: store, install: func(got models.ProtectionIntent) error {
		installs++
		g := groupForProtection(got)
		tp := attached.BuildLegOrder(g, g.TakeProfit, "TP", g.ProtectedQty)
		sl := attached.BuildLegOrder(g, g.StopLoss, "SL", g.ProtectedQty)
		tp.ID, sl.ID = g.TakeProfit.ID, g.StopLoss.ID
		tp.Status, sl.Status = models.StatusOpen, models.StatusOpen
		saved = []*models.Order{tp, sl}
		return nil
	}, flush: func(context.Context) error { return nil }, halt: func(settlejournal.ProtectionWork, error) {}}
	ctx := context.Background()
	require.Error(t, worker.drain(ctx))
	require.Equal(t, settlejournal.ProtectionInstalling, store.row.State)
	require.False(t, proveInstalledProtection(store.row, saved[:1]))
	bad := saved[0].Copy()
	bad.ReduceOnlyGeneration = "unrelated"
	require.False(t, proveInstalledProtection(store.row, []*models.Order{bad, saved[1]}))
	bad = saved[0].Copy()
	bad.Price = bad.Price.Add(fixedpoint.FromInt64(1))
	require.False(t, proveInstalledProtection(store.row, []*models.Order{bad, saved[1]}))
	wrongProof := store.row
	wrongProof.Proven = false
	require.False(t, proveInstalledProtection(wrongProof, saved))
	require.True(t, proveInstalledProtection(store.row, saved))
	store.loseFinish = false
	require.NoError(t, store.FinishProtection(ctx, p.ID, settlejournal.ProtectionDone, "verified saved protective legs"))
	require.NoError(t, worker.drain(ctx))
	require.Equal(t, 1, installs)
}

func TestProtectionOutboxBlocksMismatchedProofOrFailedChildFlush(t *testing.T) {
	for _, reason := range []string{"mismatch", "flush"} {
		t.Run(reason, func(t *testing.T) {
			_, store := outboxFixture(t)
			store.applied = true
			if reason == "mismatch" {
				store.row.Proven = false
			}
			installations, halts := 0, 0
			worker := protectionWorker{store: store, install: func(models.ProtectionIntent) error {
				installations++
				return nil
			}, flush: func(context.Context) error { return fmt.Errorf("book state did not persist") },
				halt: func(settlejournal.ProtectionWork, error) { halts++ }}
			require.NoError(t, worker.drain(context.Background()))
			require.NoError(t, worker.drain(context.Background()))
			require.Equal(t, settlejournal.ProtectionBlocked, store.row.State)
			require.Equal(t, 1, halts)
			if reason == "mismatch" {
				require.Zero(t, installations)
			} else {
				require.Equal(t, 1, installations)
			}
		})
	}
}

func TestProtectionOutboxInstallsAProvenSpotPairOnlyOnce(t *testing.T) {
	d, _ := fundedSpotBook(t, nil, 1, 150, 500)
	defer d.reg.StopAll()
	n := fixedpoint.FromInt64
	entry := &models.Order{ID: "bought", AccountID: "account", Symbol: realFillSymbol, Market: models.Spot,
		Side: models.Buy, ProtectionPlan: &models.ProtectionPlan{TakeProfit: n(150), StopLoss: n(90)}}
	intent, ok := models.NewProtectionIntent(entry, "already-settled", models.OpenedProtection{Quantity: n(2)})
	require.True(t, ok)
	raw, err := json.Marshal(intent)
	require.NoError(t, err)
	store := &protectionMemory{applied: true, row: settlejournal.ProtectionWork{ID: intent.ID, Account: intent.Account,
		Symbol: intent.Symbol, State: settlejournal.ProtectionPending, Body: raw, Proven: true}}
	// The two base units stand in for the settled wallet credit loaded at
	// restart; the extra unit belongs to a separate reservation.
	require.NoError(t, d.ledger.Deposit(entry.AccountID, models.Spot, "BI2X", n(3)))
	require.NoError(t, d.ledger.Reserve(entry.AccountID, models.Spot, "BI2X", n(1)))
	worker := protectionWorker{store: store, install: (attachedPlacer{deps: d}).installProtection,
		flush: func(context.Context) error { return nil }, halt: func(settlejournal.ProtectionWork, error) { t.Fatal("unexpected halt") }}
	require.NoError(t, worker.drain(context.Background()))
	require.NoError(t, worker.drain(context.Background()))
	require.Equal(t, settlejournal.ProtectionDone, store.row.State)
	require.Equal(t, n(3), d.ledger.Reserved(entry.AccountID, models.Spot, "BI2X"))
	eng, err := d.reg.Get(realFillSymbol, models.Spot)
	require.NoError(t, err)
	count := 0
	for _, o := range eng.AllOrders() {
		if o.GroupID == intent.ID {
			count++
			require.Equal(t, n(2), o.RemainingQty())
		}
	}
	require.Equal(t, 2, count)
}
