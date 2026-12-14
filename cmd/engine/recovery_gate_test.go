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
