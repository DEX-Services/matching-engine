package main

import (
	"log/slog"
	"net/http"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
)

// cancelHandler serves POST /cancel. It is a function so tests can drive the
// real handler against a fully wired submitDeps, the same way orderHandler is
// tested.
func cancelHandler(deps submitDeps) http.HandlerFunc {
	reg := deps.reg
	ledger := deps.ledger
	backend := deps.backend
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		symbol := q.Get("symbol")
		market := models.MarketType(q.Get("market"))
		orderID := q.Get("order_id")
		accountID := q.Get("account")
		if symbol == "" || orderID == "" || accountID == "" {
			http.Error(w, "symbol, order_id, and account are required", http.StatusBadRequest)
			return
		}
		order, resting, lookupErr := reg.OrderByID(symbol, market, orderID)
		if lookupErr != nil || !resting {
			http.Error(w, "order not found", http.StatusNotFound)
			return
		}
		if err := requireOrderOwner(order, accountID); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		// OrderByID and Cancel are two engine round-trips. Another fill or a
		// duplicate cancel can win in between, so a missing order here is a
		// normal 404 and is logged for diagnosis.
		order, err := reg.Cancel(symbol, market, orderID)
		if err != nil {
			slog.Warn("cancel: order not found on second lookup (likely raced a fill/STP-cancel/duplicate cancel)",
				"symbol", symbol, "market", market, "order_id", orderID, "account", accountID, "error", err)
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		// The engine's reqCancel releases the in-memory reservation atomically
		// with removing the order. This handler must not release it again:
		// Ledger.Release floors at zero, so a second release could zero another
		// open order's reservation for the same account and asset.
		if _, shared := risk.SharedProtectionReleaseFor(order); shared.IsPositive() || order.FuturesHold != nil || order.SpotHold != nil {
			// The engine owns these exact releases, including the backend
			// mirror. Releasing again could free another order's funds.
		} else if order.Type == models.Stop && !order.Price.IsPositive() {
			// Stop-market reservations were made against an estimated price that
			// the order does not retain. Re-estimate at cancel time, release in
			// memory, and durably unlock. This is the only release for this case.
			asset := ""
			if eng, gerr := reg.Get(order.Symbol, order.Market); gerr == nil {
				var estPrice fixedpoint.Fixed
				if order.IsBuy() {
					estPrice = eng.BestAsk()
				} else {
					estPrice = eng.BestBid()
				}
				if estPrice.IsPositive() {
					var amount fixedpoint.Fixed
					asset, amount = risk.EstimatedRequired(order, estPrice)
					if amount.IsPositive() {
						ledger.Release(order.AccountID, order.Market, asset, amount)
						if backend.Enabled() {
							// The durable release must finish before the caller can place
							// replacement quotes.
							if err := backend.UnlockMarketIdempotent(r.Context(), order.AccountID, string(order.Market), asset, backendclient.ToRawUnits(amount), order.ID+":cancel-unlock"); err != nil {
								slog.Error("backend unlock after cancel failed", "order", order.ID, "error", err)
							}
						}
					}
				}
			}
		} else if unlockAsset, unlockAmount := risk.ReleaseAmountFor(order); unlockAmount.IsPositive() {
			// Wait for the durable release before acknowledging cancellation;
			// market makers immediately replace cancelled orders.
			if err := backend.UnlockMarketIdempotent(r.Context(), order.AccountID, string(order.Market), unlockAsset, backendclient.ToRawUnits(unlockAmount), order.ID+":cancel-unlock"); err != nil {
				slog.Error("backend unlock after cancel failed", "order", order.ID, "error", err)
			}
		}
		writeJSON(w, http.StatusOK, OrderResponse{
			OrderID: order.ID, Status: string(order.Status), Filled: order.Filled.String(),
		})
	}
}
