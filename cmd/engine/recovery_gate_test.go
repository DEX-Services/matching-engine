package main

import (
	"net/http"
	"net/http/httptest"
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
