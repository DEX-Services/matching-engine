package main

import (
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
)

// recoveryGateRef is the live gate, used by the operator acknowledgement route.
var recoveryGateRef *recoveryGate

// ackDecision decides whether an operator request may reopen trading.
// Reopening is an explicit, audited override, not a verified reconciliation:
// the engine cannot yet prove resting orders, positions or reservations from
// durable records, so the request must state that risk. It is refused while
// any account is still blocked by an unproven settlement effect.
func (g *recoveryGate) ackDecision(q url.Values, blocked []string) (int, string) {
	if q.Get("operator") == "" || q.Get("reason") == "" {
		return http.StatusBadRequest, "operator and reason required"
	}
	if q.Get("accept_unverified_state") != "I_ACCEPT_UNVERIFIED_ORDERS_AND_POSITIONS" {
		return http.StatusBadRequest, "override requires accept_unverified_state=I_ACCEPT_UNVERIFIED_ORDERS_AND_POSITIONS"
	}
	if !g.ready.Load() {
		return http.StatusConflict, "balance recovery not complete"
	}
	if len(blocked) > 0 {
		return http.StatusConflict, "accounts still blocked by unresolved settlement: " + strings.Join(blocked, ",")
	}
	g.acked.Store(true)
	return http.StatusOK, "trading reopened by audited override"
}

// tradePaths are the endpoints that create new exposure. Cancels stay open so
// a known order can always be reduced.
var tradePaths = map[string]bool{
	"/order":                true,
	"/attached-order":       true,
	"/market-maker/replace": true,
}

// recoveryGate prevents clients from trading against an incomplete ledger.
//
// Two conditions hold trading closed:
//  1. ready: balances restored from the backend. The authenticated sync
//     endpoint stays reachable for the backfill.
//  2. acked: when durable state is connected, resting orders, positions and
//     reservations are not rebuilt from durable records at startup, so trading
//     stays closed after every restart until an operator acknowledges the
//     reconciliation. The acknowledgement is refused while any account is
//     still blocked by an unproven settlement effect.
type recoveryGate struct {
	ready atomic.Bool
	acked atomic.Bool
	// requireAck is true when durable state is connected.
	requireAck bool
	next       http.Handler
}

func (g *recoveryGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.ready.Load() && r.URL.Path != "/internal/ledger/sync" {
		http.Error(w, "engine balance recovery incomplete", http.StatusServiceUnavailable)
		return
	}
	if g.requireAck && tradePaths[r.URL.Path] && !g.acked.Load() {
		http.Error(w, "could not reserve clientOrderId: trading held until an operator acknowledges restart reconciliation", http.StatusServiceUnavailable)
		return
	}
	g.next.ServeHTTP(w, r)
}
