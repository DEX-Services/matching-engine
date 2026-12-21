package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/recovery"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/dex/matching-engine/internal/statestore"
)

// accountHolds are accounts that startup reconciliation could not prove. They
// may not place new orders. Other accounts trade normally.
type accountHolds struct {
	mu sync.RWMutex
	m  map[string][]string
}

var holds = &accountHolds{m: map[string][]string{}}

func (h *accountHolds) Held(account string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.m[account]
	return ok
}

func (h *accountHolds) Reasons(account string) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.m[account]
}

func (h *accountHolds) Replace(m map[string][]string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.m = m
}

func (h *accountHolds) Clear(account string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.m, account)
}

func (h *accountHolds) List() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, 0, len(h.m))
	for a := range h.m {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// lockSource is the backend's view of locked balances.
type lockSource interface {
	LockedBalances(ctx context.Context) ([]backendclient.Lock, error)
	ReleaseLocks(ctx context.Context, userID, market, asset string) error
}

// recoveryManager rebuilds engine state from the durable store and proves it
// against independent evidence before trading reopens.
type recoveryManager struct {
	store           *statestore.Store
	backend         lockSource
	led             *risk.Ledger
	fut             *settlement.FuturesSettlement
	gate            *recoveryGate
	holds           *accountHolds
	tolerance       fixedpoint.Fixed
	protection      *settlejournal.Store
	beforeOpen      func(context.Context) error
	legacyOwnership *matching.Registry
	// restore installs orders on the book of one symbol.
	restore func(symbol string, market models.MarketType, orders []*models.Order) error
	// onBook reports whether an order is resting on the book.
	onBook func(symbol string, market models.MarketType, id string) bool

	mu     sync.Mutex
	report recovery.Report
}

func (m *recoveryManager) fail(meta statestore.Meta, issue string) {
	slog.Error("startup recovery: trading stays held", "issue", issue)
	m.gate.verified.Store(false)
	m.gate.setStatus(gateStatus{GlobalIssues: []string{issue}, AccountIssues: map[string][]string{}, Generation: meta.Generation})
}

// Run restores positions, resting orders and reservations from the durable
// store, reconciles them with the settlement journal and the backend's locks,
// and opens the gate only if everything is proven. It must run after the
// balances were backfilled and before any order is accepted for the restored
// accounts. Any error leaves trading held.
func (m *recoveryManager) Run(ctx context.Context, meta statestore.Meta) {
	m.gate.verified.Store(false)

	snap, err := m.store.Load(ctx)
	if err != nil {
		m.fail(meta, "cannot load durable state: "+err.Error())
		return
	}
	if err = m.verifyLegacyOwnedSnapshot(snap); err != nil {
		m.fail(meta, err.Error())
		return
	}
	missing, err := m.store.MissingFills(ctx, 100)
	if err != nil {
		m.fail(meta, "cannot prove state covers settled fills: "+err.Error())
		return
	}
	// A crash between a settlement's commit and the next durable flush leaves
	// the store one or more effects behind. Bring it forward from the journal
	// when every missing effect is proven applied and recorded its post-fill
	// state; otherwise keep trading held.
	var repair *recovery.Repair
	symbolOf := map[string]recoverKey{}
	for _, o := range snap.Orders {
		symbolOf[o.ID] = recoverKey{o.Symbol, o.Market}
	}
	if len(missing) > 0 {
		all, aerr := m.store.MissingFills(ctx, 100000)
		if aerr != nil {
			m.fail(meta, "cannot list unrecorded fills: "+aerr.Error())
			return
		}
		effects, eerr := m.store.EffectsForTrades(ctx, all)
		if eerr != nil {
			m.fail(meta, "cannot read journal effects for unrecorded fills: "+eerr.Error())
			return
		}
		conv := make([]recovery.Effect, 0, len(effects))
		for _, e := range effects {
			conv = append(conv, recovery.Effect{ID: e.ID, State: e.State, Payload: e.Payload})
		}
		r := recovery.RepairFromJournal(snap, all, conv)
		if len(r.Issues) > 0 {
			m.fail(meta, "state store is behind settlement and cannot be repaired: "+strings.Join(r.Issues, "; "))
			return
		}
		if err = m.verifyLegacyOwnedSnapshot(r.Snapshot); err != nil {
			m.fail(meta, err.Error())
			return
		}
		repair = &r
		snap = r.Snapshot
		missing = nil
	}
	rows, err := m.store.JournalRows(ctx)
	if err != nil {
		m.fail(meta, "cannot read settlement journal: "+err.Error())
		return
	}
	if m.backend == nil {
		m.fail(meta, "backend not configured: locks cannot be compared, state cannot be proven")
		return
	}
	locks, err := m.backend.LockedBalances(ctx)
	if err != nil {
		m.fail(meta, "cannot read backend locks: "+err.Error())
		return
	}

	backendLocks := map[risk.ReservedKey]fixedpoint.Fixed{}
	for _, l := range locks {
		backendLocks[risk.ReservedKey{Account: l.UserID, Market: models.MarketType(l.Market), Asset: l.Asset}] = l.Locked
	}

	rep := recovery.Reconcile(recovery.Input{
		Fresh: meta.Fresh, JournalRows: rows, MissingFills: missing,
		Snapshot: snap, BackendLocks: backendLocks, Tolerance: m.tolerance,
	})

	heldMode := m.legacyOwnership != nil && m.legacyOwnership.HasHeldFuturesContracts()
	if heldMode && (!rep.Verified || len(rep.AccountIssues) > 0) {
		m.fail(meta, errV2LegacyRecoveryHold.Error())
		return
	}
	if m.protection != nil {
		rows, err := m.protection.InterruptedProtection(ctx)
		if err != nil {
			m.fail(meta, "cannot prove interrupted protective orders: "+err.Error())
			return
		}
		if heldMode && len(rows) > 0 {
			m.fail(meta, errV2LegacyRecoveryHold.Error())
			return
		}
		for _, row := range rows {
			if row.State == settlejournal.ProtectionInstalling && rep.Restorable[row.Account] && proveInstalledProtection(row, snap.Orders) {
				if err := m.protection.FinishProtection(ctx, row.ID, settlejournal.ProtectionDone, "verified saved protective legs"); err != nil {
					m.fail(meta, "cannot record verified protection: "+err.Error())
					return
				}
				continue
			}
			delete(rep.Restorable, row.Account)
			for k := range rep.RestoreLocks {
				if k.Account == row.Account {
					delete(rep.RestoreLocks, k)
				}
			}
			rep.AccountIssues[row.Account] = append(rep.AccountIssues[row.Account],
				fmt.Sprintf("cannot prove protection intent %s (%s): %s", row.ID, row.State, row.Detail))
		}
	}

	// Positions are restored unless the store itself is proven stale; a global
	// issue keeps trading closed either way.
	m.fut.RestorePositions(snap.Positions)
	if repair != nil {
		// Make the repair durable on the next flush, together with the trades it
		// accounts for, so a second crash does not repeat the repair differently.
		m.fut.ApplyRepairedPositions(repair.Positions)
		for _, st := range repair.Orders {
			k := symbolOf[st.ID]
			m.store.Collect(k.symbol, k.market, []orderbook.OrderState{st}, nil)
		}
		m.store.Collect("", "", nil, repair.TradeIDs)
	}

	byBook := map[recoverKey][]*models.Order{}
	for _, o := range snap.Orders {
		if !rep.Restorable[o.AccountID] {
			continue
		}
		k := recoverKey{o.Symbol, o.Market}
		byBook[k] = append(byBook[k], o)
	}
	restoredOrders := 0
	var restoreErrs []string
	for k, orders := range byBook {
		if err := m.restore(k.symbol, k.market, orders); err != nil {
			restoreErrs = append(restoreErrs, fmt.Sprintf("%s/%s: %v", k.symbol, k.market, err))
			continue
		}
		restoredOrders += len(orders)
	}
	// The reservation of a restored account is the backend's lock: the figure
	// that was just proven to match what the restored orders hold.
	for rk, v := range rep.RestoreLocks {
		if err := m.led.RestoreReservation(rk.Account, rk.Market, rk.Asset, v); err != nil {
			restoreErrs = append(restoreErrs, fmt.Sprintf("reservation %v: %v", rk, err))
		}
	}

	// Prove the rebuilt state, not only the stored one: every restorable order
	// must be on the book, and the ledger's reservation of every restorable
	// account must equal the backend lock.
	for _, o := range snap.Orders {
		if rep.Restorable[o.AccountID] && !m.onBook(o.Symbol, o.Market, o.ID) {
			restoreErrs = append(restoreErrs, "restored order missing from book: "+o.ID)
		}
	}
	for rk, got := range m.led.AllReserved() {
		if !rep.Restorable[rk.Account] {
			continue
		}
		if want := backendLocks[rk]; got != want {
			restoreErrs = append(restoreErrs, fmt.Sprintf("ledger reservation %v=%s differs from backend lock %s after restore", rk, got, want))
		}
	}

	if len(restoreErrs) > 0 {
		rep.Verified = false
		rep.GlobalIssues = append(rep.GlobalIssues, restoreErrs...)
	}
	// An incomplete restore cannot overwrite old shared wallet state in
	// held staging. Keep existing disk state intact for reconciliation.
	if heldMode && !rep.Verified {
		m.fail(meta, errV2LegacyRecoveryHold.Error())
		return
	}
	// Flush the rebuilt state so the store reflects what the ledger now holds.
	if err := m.store.Flush(ctx); err != nil {
		rep.Verified = false
		rep.GlobalIssues = append(rep.GlobalIssues, "cannot persist restored state: "+err.Error())
	}

	m.mu.Lock()
	m.report = rep
	m.mu.Unlock()

	heldAccounts := map[string][]string{}
	for a, issues := range rep.AccountIssues {
		heldAccounts[a] = issues
	}
	m.holds.Replace(heldAccounts)
	if rep.Verified && m.beforeOpen != nil {
		if err := m.beforeOpen(ctx); err != nil {
			rep.Verified = false
			rep.GlobalIssues = append(rep.GlobalIssues, "cannot drain proven protection before opening: "+err.Error())
			m.mu.Lock()
			m.report = rep
			m.mu.Unlock()
		}
	}
	m.gate.setStatus(gateStatus{
		GlobalIssues: rep.GlobalIssues, AccountIssues: rep.AccountIssues, HeldAccounts: m.holds.List(),
		RestoredOrders: restoredOrders, RestoredPositions: len(snap.Positions), Generation: meta.Generation,
	})
	if rep.Verified {
		m.gate.verified.Store(true)
		slog.Info("startup recovery verified; trading open",
			"orders", restoredOrders, "positions", len(snap.Positions), "heldAccounts", len(heldAccounts), "generation", meta.Generation)
	} else {
		slog.Error("startup recovery NOT verified; trading held", "issues", rep.GlobalIssues)
	}
}

// errAccountHeld is returned for an account that startup reconciliation held.
var errAccountHeld = errors.New("account held pending operator resolution of unproven startup state")

type recoverKey struct {
	symbol string
	market models.MarketType
}

// CancelAccount is the operator's resolution for a held account whose orders
// or locks could not be proven: its stored orders are closed, its backend locks
// are released and the released funds are returned to the engine ledger. Open
// futures positions are not touched. It cancels; it never places or resubmits.
func (m *recoveryManager) CancelAccount(ctx context.Context, account, operator, reason string) (int, error) {
	if m.legacyOwnership != nil && m.legacyOwnership.HasHeldFuturesContracts() {
		return 0, errV2LegacyRecoveryHold
	}
	if !m.holds.Held(account) {
		return 0, fmt.Errorf("account %s is not held by recovery", account)
	}
	locks, err := m.backend.LockedBalances(ctx)
	if err != nil {
		return 0, fmt.Errorf("cannot read backend locks: %w", err)
	}
	released := 0
	for _, l := range locks {
		if l.UserID != account {
			continue
		}
		if err := m.backend.ReleaseLocks(ctx, account, l.Market, l.Asset); err != nil {
			return released, fmt.Errorf("release %s/%s: %w", l.Market, l.Asset, err)
		}
		// The backfilled balance was net of this lock; return it to the engine.
		m.led.Credit(account, models.MarketType(l.Market), l.Asset, l.Locked)
		released++
	}
	orders, err := m.store.CloseAccount(ctx, account)
	if err != nil {
		return released, fmt.Errorf("close stored orders: %w", err)
	}
	detail := fmt.Sprintf("account=%s reason=%q closedOrders=%d releasedPools=%d issues=%s",
		account, reason, orders, released, strings.Join(m.holds.Reasons(account), " | "))
	if err := m.store.Audit(ctx, operator, "cancel-account", detail); err != nil {
		return orders, fmt.Errorf("audit: %w", err)
	}
	if m.protection != nil {
		if err := m.protection.RetireProtection(ctx, account); err != nil {
			return orders, fmt.Errorf("retire pending account protection: %w", err)
		}
	}
	m.holds.Clear(account)
	slog.Warn("recovery: account cancelled by operator", "operator", operator, "detail", detail)
	return orders, nil
}

// flush makes everything collected so far durable and updates the gate. A
// failure holds trading; the next successful flush releases that hold, because
// the changes were kept and are now durable.
func (m *recoveryManager) flush(ctx context.Context) error {
	if m.legacyOwnership != nil && m.legacyOwnership.HasHeldFuturesContracts() && !m.gate.verified.Load() {
		return errV2LegacyRecoveryHold
	}
	err := m.store.Flush(ctx)
	if err != nil {
		m.gate.mu.Lock()
		m.gate.status.FlushError = err.Error()
		m.gate.mu.Unlock()
		if !m.gate.flushHold.Swap(true) {
			slog.Error("state store write failed; trading held until it succeeds", "err", err)
		}
		return err
	}
	if m.gate.flushHold.Swap(false) {
		slog.Warn("state store write recovered; trading hold released")
		m.gate.mu.Lock()
		m.gate.status.FlushError = ""
		m.gate.mu.Unlock()
	}
	return nil
}

// persistAfter makes a trading handler's effects durable before its response
// is released. If the write fails the client gets a 503 and must retry with the
// same clientOrderId; the stored outcome is then replayed, never resubmitted.
func (m *recoveryManager) persistAfter(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m.legacyOwnership != nil && m.legacyOwnership.HasHeldFuturesContracts() && !m.gate.verified.Load() {
			http.Error(w, errV2LegacyRecoveryHold.Error(), http.StatusServiceUnavailable)
			return
		}
		rec := &bufferedResponse{header: http.Header{}, code: http.StatusOK}
		next(rec, r)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := m.flush(ctx); err != nil {
			http.Error(w, "order processed but state could not be made durable; trading is held; retry with the same clientOrderId", http.StatusServiceUnavailable)
			return
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.code)
		_, _ = w.Write(rec.body.Bytes())
	}
}

type bufferedResponse struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header         { return b.header }
func (b *bufferedResponse) WriteHeader(code int)        { b.code = code }
func (b *bufferedResponse) Write(p []byte) (int, error) { return b.body.Write(p) }

// runFlusher persists changes made outside the trading handlers (liquidations,
// funding, mark-price triggers, ledger syncs) on a short interval.
func (m *recoveryManager) runFlusher(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = m.flush(fctx)
			cancel()
		}
	}
}

// registerRecoveryRoutes adds the operator endpoints. All require the engine
// service secret.
func registerRecoveryRoutes(mux *http.ServeMux, m *recoveryManager, blocked func() []string) {
	mux.HandleFunc("/admin/recovery/status", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m.gate.snapshot())
	}))
	mux.HandleFunc("/admin/recovery/ack", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		if m.legacyOwnership != nil && m.legacyOwnership.HasHeldFuturesContracts() {
			http.Error(w, errV2LegacyRecoveryHold.Error(), http.StatusConflict)
			return
		}
		q := r.URL.Query()
		status, msg := m.gate.ackDecision(q, blocked())
		if status == http.StatusOK {
			detail := fmt.Sprintf("reason=%q verified=%v issues=%v", q.Get("reason"), m.gate.verified.Load(), m.gate.snapshot()["detail"])
			if err := m.store.Audit(r.Context(), q.Get("operator"), "override-trading", detail); err != nil {
				// An override that cannot be recorded is not allowed to stand.
				m.gate.overridden.Store(false)
				http.Error(w, "override refused: audit record could not be written: "+err.Error(), http.StatusServiceUnavailable)
				return
			}
			slog.Warn("recovery: operator override reopened trading without verification",
				"operator", q.Get("operator"), "reason", q.Get("reason"))
		}
		http.Error(w, msg, status)
	}))
	mux.HandleFunc("/admin/recovery/cancel-account", requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		account, operator, reason := q.Get("account"), q.Get("operator"), q.Get("reason")
		if r.Method != http.MethodPost || account == "" || operator == "" || reason == "" {
			http.Error(w, "POST with account, operator and reason required", http.StatusBadRequest)
			return
		}
		n, err := m.CancelAccount(r.Context(), account, operator, reason)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		fmt.Fprintf(w, "account %s released; %d stored order(s) closed\n", account, n)
	}))
}

var errV2LegacyRecoveryHold = errors.New("protected Futures hold requires contract-specific legacy reconciliation")

func (m *recoveryManager) verifyLegacyOwnedSnapshot(s statestore.Snapshot) error {
	if m.legacyOwnership == nil || !m.legacyOwnership.HasHeldFuturesContracts() {
		return nil
	}
	for _, o := range s.Orders {
		if o == nil || errors.Is(m.legacyOwnership.CheckLegacyBook(o.Symbol, o.Market), matching.ErrFuturesBookHeld) {
			return errV2LegacyRecoveryHold
		}
	}
	for _, p := range s.Positions {
		if p.Position.Symbol == "" || errors.Is(m.legacyOwnership.CheckLegacyBook(p.Position.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
			return errV2LegacyRecoveryHold
		}
	}
	return nil
}
