package main

import (
	"net/http"
	"sync/atomic"
)

// recoveryGate prevents clients from trading against an incomplete ledger.
// The authenticated sync endpoint remains reachable for the backend backfill.
type recoveryGate struct {
	ready atomic.Bool
	next  http.Handler
}

func (g *recoveryGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !g.ready.Load() && r.URL.Path != "/internal/ledger/sync" {
		http.Error(w, "engine balance recovery incomplete", http.StatusServiceUnavailable)
		return
	}
	g.next.ServeHTTP(w, r)
}
