package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestRecoveryGate(t *testing.T) {
	g := &recoveryGate{next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	check := func(path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d", path, w.Code, want)
		}
	}
	check("/order", http.StatusServiceUnavailable)
	check("/internal/transfer", http.StatusServiceUnavailable)
	check("/internal/ledger/sync", http.StatusNoContent)
	g.ready.Store(true)
	check("/order", http.StatusNoContent)
	check("/internal/transfer", http.StatusNoContent)
}

func TestAckDecisionRequiresExplicitOverride(t *testing.T) {
	g := &recoveryGate{requireProof: true}
	g.ready.Store(true)
	good := url.Values{
		"operator":                {"ops-1"},
		"reason":                  {"restart after incident"},
		"accept_unverified_state": {"I_ACCEPT_UNVERIFIED_ORDERS_AND_POSITIONS"},
	}
	if s, _ := g.ackDecision(url.Values{"reason": {"x"}}, nil); s != http.StatusBadRequest {
		t.Fatalf("missing operator/override: got %d", s)
	}
	if s, _ := g.ackDecision(url.Values{"operator": {"o"}, "reason": {"x"}}, nil); s != http.StatusBadRequest {
		t.Fatalf("bare ack without override accepted: got %d", s)
	}
	if s, _ := g.ackDecision(good, []string{"buyer"}); s != http.StatusConflict || g.overridden.Load() {
		t.Fatalf("blocked account must refuse override: got %d overridden=%v", s, g.overridden.Load())
	}
	g.flushHold.Store(true)
	if s, _ := g.ackDecision(good, nil); s != http.StatusConflict || g.overridden.Load() {
		t.Fatalf("override must be refused while the state store is failing: got %d", s)
	}
	g.flushHold.Store(false)
	if s, _ := g.ackDecision(good, nil); s != http.StatusOK || !g.overridden.Load() {
		t.Fatalf("valid override: got %d overridden=%v", s, g.overridden.Load())
	}
	if g.verified.Load() {
		t.Fatal("an override must never be recorded as verified recovery")
	}
	if st := g.snapshot()["state"]; st != "open_by_unverified_override" {
		t.Fatalf("state = %v, want open_by_unverified_override", st)
	}
}

func TestRecoveryGateTradingRequiresProofAndDurability(t *testing.T) {
	g := &recoveryGate{requireProof: true, next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	g.ready.Store(true)
	check := func(path string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		if w.Code != want {
			t.Fatalf("%s: got %d, want %d", path, w.Code, want)
		}
	}
	check("/order", http.StatusServiceUnavailable)
	check("/attached-order", http.StatusServiceUnavailable)
	check("/market-maker/replace", http.StatusServiceUnavailable)
	check("/cancel", http.StatusNoContent)
	check("/internal/transfer", http.StatusNoContent)

	g.verified.Store(true)
	check("/order", http.StatusNoContent)

	// A failing state store holds trading even after verification, and
	// releasing the hold reopens it; cancels are never held.
	g.flushHold.Store(true)
	check("/order", http.StatusServiceUnavailable)
	check("/cancel", http.StatusNoContent)
	g.flushHold.Store(false)
	check("/order", http.StatusNoContent)
}

func TestRecoveryGateNotRequiredWithoutDurableStore(t *testing.T) {
	g := &recoveryGate{next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	g.ready.Store(true)
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/order", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("got %d", w.Code)
	}
}
