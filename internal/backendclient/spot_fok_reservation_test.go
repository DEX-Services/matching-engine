package backendclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSpotFOKOwnedWalletRequests(t *testing.T) {
	seen := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/internal/balance/spot-fok-lock":
			var req balanceReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID != "fixture-owner" ||
				req.Market != "SPOT" || req.Asset != "BI2XUSD" || req.Amount != "102" ||
				r.Header.Get("Idempotency-Key") != "fixture-order" {
				t.Errorf("unexpected owned lock request: %+v; %v", req, err)
			}
		case "/internal/settlement/fill":
			var req fillSettleReq
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Legs) != 1 ||
				req.Legs[0] != (FillLeg{UserID: "fixture-owner", Market: "SPOT", Asset: "BI2XUSD",
					Amount: "102", Op: "unlock", SpotFOKOrderID: "fixture-order"}) ||
				r.Header.Get("Idempotency-Key") != "fixture-release" {
				t.Errorf("unexpected owned release request: %+v; %v", req, err)
			}
		default:
			t.Errorf("unexpected wallet route %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		seen <- r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := &Client{baseURL: server.URL, secret: "fixture-credential", http: server.Client()}
	ctx := context.Background()
	if err := client.LockSpotFOKReservation(ctx, "fixture-owner", "BI2XUSD", "102", "fixture-order"); err != nil {
		t.Fatal(err)
	}
	if err := client.ReleaseSpotFOKReservation(ctx, "fixture-owner", "BI2XUSD", "102", "fixture-order", "fixture-release"); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || <-seen != "/internal/balance/spot-fok-lock" || <-seen != "/internal/settlement/fill" {
		t.Fatal("unexpected order or number of wallet requests")
	}
}
