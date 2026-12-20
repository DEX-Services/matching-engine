package main

import (
	"net/http"
	"strings"

	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/discounts"
	"github.com/dex/matching-engine/internal/feeconfig"
	"github.com/dex/matching-engine/internal/fixedpoint"
)

// discountTradingFee is the same account tier arithmetic used by normal
// fills, opening holds and the engine's forced-order penalty lookup.
func discountTradingFee(rate, discount fixedpoint.Fixed) fixedpoint.Fixed {
	if !discount.IsPositive() {
		return rate
	}
	return rate.Mul(fixedpoint.FromInt64(1).Sub(discount))
}

type futuresFeeQuote struct {
	Symbol                string `json:"symbol"`
	MakerRate             string `json:"makerRate"`
	TakerRate             string `json:"takerRate"`
	LiquidationRate       string `json:"liquidationRate"`
	MaintenanceMarginRate string `json:"maintenanceMarginRate"`
	IsolatedTriggerPolicy string `json:"isolatedTriggerPolicy"`
}

func readFuturesFeeQuote(symbols *config.Registry, fees *feeconfig.Registry, disc *discounts.Registry, symbol, account string) (futuresFeeQuote, int) {
	cfg, listed, fresh := symbols.FreshFuturesConfig(symbol)
	if !fresh {
		return futuresFeeQuote{}, http.StatusServiceUnavailable
	}
	if !listed {
		return futuresFeeQuote{}, http.StatusNotFound
	}
	maker, taker, liquidationRate, feeOK := fees.FuturesRates()
	discountsByAccount, discountOK := disc.FeeQuoteSnapshot()
	if !feeOK || !discountOK {
		return futuresFeeQuote{}, http.StatusServiceUnavailable
	}
	quote, ok := configuredFuturesFeeQuote(cfg, maker, taker, liquidationRate, discountsByAccount(account))
	if !ok {
		return futuresFeeQuote{}, http.StatusServiceUnavailable
	}
	return quote, http.StatusOK
}

func configuredFuturesFeeQuote(cfg *config.SymbolConfig, maker, taker, penalty, discount fixedpoint.Fixed) (futuresFeeQuote, bool) {
	// Match the existing opening-fee resolver: a positive symbol override
	// selects BOTH symbol rates, including an explicitly zero opposite rate.
	if cfg.MakerFee.IsPositive() || cfg.TakerFee.IsPositive() {
		maker, taker = cfg.MakerFee, cfg.TakerFee
	}
	one := fixedpoint.FromInt64(1)
	maxTradeFee := fixedpoint.MustFromString("0.05")
	if maker < 0 || maker > maxTradeFee || taker < 0 || taker > maxTradeFee || penalty < 0 ||
		penalty >= one || discount < 0 || discount > one ||
		cfg.MaintenanceMarginRate <= 0 || cfg.MaintenanceMarginRate >= one {
		return futuresFeeQuote{}, false
	}
	return futuresFeeQuote{
		Symbol:                cfg.Symbol,
		MakerRate:             discountTradingFee(maker, discount).String(),
		TakerRate:             discountTradingFee(taker, discount).String(),
		LiquidationRate:       discountTradingFee(penalty, discount).String(),
		MaintenanceMarginRate: cfg.MaintenanceMarginRate.String(),
		// Reflects active service startup, not the unshipped candidate.
		IsolatedTriggerPolicy: "maintenance-only",
	}, true
}

func futuresFeesHandler(read func(symbol, account string) (futuresFeeQuote, int)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		symbol := strings.TrimSpace(r.URL.Query().Get("symbol"))
		account := strings.TrimSpace(r.URL.Query().Get("account"))
		if symbol == "" || len(symbol) > 64 || account == "" {
			http.Error(w, "account and Futures symbol required", http.StatusBadRequest)
			return
		}
		quote, status := read(symbol, account)
		if status != http.StatusOK {
			http.Error(w, "Futures fee rates are unavailable", status)
			return
		}
		writeJSON(w, http.StatusOK, quote)
	}
}
