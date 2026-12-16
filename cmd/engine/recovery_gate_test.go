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
	g := &recoveryGate{}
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
	if s, _ := g.ackDecision(good, []string{"buyer"}); s != http.StatusConflict || g.acked.Load() {
		t.Fatalf("blocked account must refuse ack: got %d acked=%v", s, g.acked.Load())
	}
	if s, _ := g.ackDecision(good, nil); s != http.StatusOK || !g.acked.Load() {
		t.Fatalf("valid override: got %d acked=%v", s, g.acked.Load())
	}
}

func TestRecoveryGateHoldsTradingUntilAcked(t *testing.T) {
	g := &recoveryGate{requireAck: true, next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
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
	g.acked.Store(true)
	check("/order", http.StatusNoContent)
}
