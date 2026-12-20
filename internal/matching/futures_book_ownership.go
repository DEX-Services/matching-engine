package matching

import (
	"errors"
	"fmt"

	"github.com/dex/matching-engine/internal/models"
)

// ErrFuturesBookHeld is a fail-closed result, not permission to try a
// different matcher or inspect/release legacy collateral.
var ErrFuturesBookHeld = errors.New("contract is excluded from legacy matching")

// HeldFuturesContracts is an immutable set of exact Futures books excluded
// from one legacy registry for its lifetime. It is not an activation manifest
// or proof of custody. Standard startup does not grant holds or enable V2.
type HeldFuturesContracts struct {
	keys map[SymbolKey]struct{}
}

// NewHeldFuturesContracts validates shape and supported scope only. A future
// production caller must first establish authoritative wallet ownership,
// exclusive writer generation, and a reconciled legacy drain for each entry.
func NewHeldFuturesContracts(symbols []string) (HeldFuturesContracts, error) {
	var h HeldFuturesContracts
	if len(symbols) > 9 {
		return h, errors.New("invalid held Futures contract count")
	}
	h.keys = make(map[SymbolKey]struct{}, len(symbols))
	for _, symbol := range symbols {
		switch symbol {
		case "BTC-BI2XUSD", "ETH-BI2XUSD", "AVAX-BI2XUSD", "LINK-BI2XUSD",
			"SOL-BI2XUSD", "DOGE-BI2XUSD", "TAO-BI2XUSD", "ADA-BI2XUSD", "XRP-BI2XUSD":
		default:
			return HeldFuturesContracts{}, errors.New("unsupported exact held Futures contract")
		}
		key := SymbolKey{symbol, models.Futures}
		if _, found := h.keys[key]; found {
			return HeldFuturesContracts{}, errors.New("duplicate held Futures contract")
		}
		h.keys[key] = struct{}{}
	}
	return h, nil
}

// CheckLegacyBook is safe to call before any durable V1 order reservation.
// It leaves ordinary symbol validation to the registry; an unknown but
// unheld key does not become eligible just because this check succeeds.
func (r *Registry) CheckLegacyBook(symbol string, market models.MarketType) error {
	if _, found := r.held.keys[SymbolKey{symbol, market}]; found {
		return fmt.Errorf("%w: %s/%s", ErrFuturesBookHeld, symbol, market)
	}
	return nil
}

// HasHeldFuturesContracts lets the default legacy router preserve its original
// request handling when there is no separate contract to protect.
func (r *Registry) HasHeldFuturesContracts() bool {
	return len(r.held.keys) != 0
}
