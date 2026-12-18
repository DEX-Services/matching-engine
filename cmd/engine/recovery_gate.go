package main

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
)

// recoveryGateRef is the live gate, used by the operator routes.
var recoveryGateRef *recoveryGate

// overrideAccept is the exact statement an operator must send to reopen
// trading without a verified reconciliation.
const overrideAccept = "I_ACCEPT_UNVERIFIED_ORDERS_AND_POSITIONS"

// tradePaths are the endpoints that create new exposure. Cancels stay open so
// a known order can always be reduced.
var tradePaths = map[string]bool{
	"/order":                true,
	"/amend":                true,
	"/spot-budget-buy":      true,
	"/attached-order":       true,
	"/market-maker/replace": true,
}

// recoveryGate prevents clients from trading against state the engine cannot
// prove. Trading is allowed only when all of these hold:
//  1. ready: balances were restored from the backend. The authenticated sync
//     endpoint stays reachable so the backfill can run.
//  2. verified, or overridden: startup reconciliation proved the restored
//     orders, positions and reservations (verified), or an operator took an
//     audited decision to trade without that proof (overridden). An override is
//     never evidence of recovery and is reported as such.
//  3. not flushHold: the durable state store accepted every change made so far.
//     A failed write holds trading until a later write succeeds, because until
//     then a crash would lose state.
//
// Cancels are never held.
type recoveryGate struct {
	ready      atomic.Bool
	verified   atomic.Bool
	overridden atomic.Bool
	flushHold  atomic.Bool
	// requireProof is true when durable state is connected.
	requireProof bool
	next         http.Handler

	mu     sync.Mutex
	status gateStatus
}

// gateStatus is what the operator sees at /admin/recovery/status.
type gateStatus struct {
	GlobalIssues      []string            `json:"globalIssues"`
	AccountIssues     map[string][]string `json:"accountIssues"`
	HeldAccounts      []string            `json:"heldAccounts"`
	RestoredOrders    int                 `json:"restoredOrders"`
	RestoredPositions int                 `json:"restoredPositions"`
	Generation        int64               `json:"generation"`
	OverrideBy        string              `json:"overrideBy,omitempty"`
	OverrideReason    string              `json:"overrideReason,omitempty"`
	FlushError        string              `json:"flushError,omitempty"`
}

func (g *recoveryGate) tradingOpen() bool {
	if !g.requireProof {
		return true
	}
	return (g.verified.Load() || g.overridden.Load()) && !g.flushHold.Load()
}

func (g *recoveryGate) setStatus(s gateStatus) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s.OverrideBy, s.OverrideReason = g.status.OverrideBy, g.status.OverrideReason
	s.FlushError = g.status.FlushError
	g.status = s
}

func (g *recoveryGate) snapshot() map[string]any {
	g.mu.Lock()
	st := g.status
	g.mu.Unlock()
	state := "held"
	switch {
	case !g.requireProof:
		state = "not_required"
	case g.flushHold.Load():
		state = "held_state_store_write_failed"
	case g.verified.Load():
		state = "verified"
	case g.overridden.Load():
		state = "open_by_unverified_override"
	}
	return map[string]any{
		"state":      state,
		"ready":      g.ready.Load(),
		"verified":   g.verified.Load(),
		"overridden": g.overridden.Load(),
		"flushHold":  g.flushHold.Load(),
		"detail":     st,
		"overrideRisk": "an override reopens trading without proof that resting orders, positions and " +
			"reservations match durable records; an unrecorded order, fill or lock may remain",
	}
}

// ackDecision decides whether an operator request may reopen trading without a
// verified reconciliation. It never counts as recovery: it records who took the
// risk and why. It is refused while any account is blocked by an unproven
// settlement effect, and while a state-store write is failing.
func (g *recoveryGate) ackDecision(q url.Values, blocked []string) (int, string) {
	if q.Get("operator") == "" || q.Get("reason") == "" {
		return http.StatusBadRequest, "operator and reason required"
	}
	if q.Get("accept_unverified_state") != overrideAccept {
		return http.StatusBadRequest, "override requires accept_unverified_state=" + overrideAccept
	}
	if !g.ready.Load() {
		return http.StatusConflict, "balance recovery not complete"
	}
	if g.flushHold.Load() {
		return http.StatusConflict, "state store is not accepting writes; an override would trade without durability"
	}
	if len(blocked) > 0 {
		return http.StatusConflict, "accounts still blocked by unresolved settlement: " + strings.Join(blocked, ",")
	}
	g.mu.Lock()
	g.status.OverrideBy, g.status.OverrideReason = q.Get("operator"), q.Get("reason")
	g.mu.Unlock()
	g.overridden.Store(true)
	return http.StatusOK, "trading reopened by audited override; state is NOT verified"
}

func (g *recoveryGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.ready.Load() && r.URL.Path != "/internal/ledger/sync" {
		http.Error(w, "engine balance recovery incomplete", http.StatusServiceUnavailable)
		return
	}
	if tradePaths[r.URL.Path] && !g.tradingOpen() {
		http.Error(w, "could not reserve clientOrderId: trading held until startup reconciliation is verified or an operator overrides it", http.StatusServiceUnavailable)
		return
	}
	g.next.ServeHTTP(w, r)
}
