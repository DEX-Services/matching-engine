package main

import (
	"net/http"
	"strings"

	"github.com/dex/matching-engine/internal/settlement"
)

func spotFeesHandler(snapshot settlement.SpotFeeSnapshot) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		account := strings.TrimSpace(r.URL.Query().Get("account"))
		if account == "" {
			http.Error(w, "account required", http.StatusBadRequest)
			return
		}
		rates, err := snapshot()
		if err != nil || rates == nil {
			http.Error(w, settlement.ErrSpotFeesUnavailable.Error(), http.StatusServiceUnavailable)
			return
		}
		maker, taker := rates(account)
		writeJSON(w, http.StatusOK, map[string]string{"makerRate": maker.String(), "takerRate": taker.String()})
	}
}
