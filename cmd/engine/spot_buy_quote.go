package main

import (
	"errors"
	"math"
	"net/http"
	"strings"

	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
)

type spotMarketGuard struct{ price, spend fixedpoint.Fixed }

func parseSpotMarketGuard(o *models.Order, slippage string) (*spotMarketGuard, error) {
	if o.SpotMaxPrice == "" && o.SpotMaxSpend == "" {
		return nil, nil
	}
	if o.Market != models.Spot || o.Side != models.Buy || o.Type != models.Market || slippage == "" || o.Budget.IsPositive() {
		return nil, errors.New("Spot price and spend caps require a slippage-protected Spot market buy")
	}
	price, pe := fixedpoint.FromString(o.SpotMaxPrice)
	spend, se := fixedpoint.FromString(o.SpotMaxSpend)
	if pe != nil || se != nil || price <= 0 || spend <= 0 || risk.SpotWalletAmount(spend) != spend {
		return nil, errors.New("Invalid Spot price or spend cap. Refresh the quote.")
	}
	return &spotMarketGuard{price, spend}, nil
}

type spotBuyQuote struct {
	BestAsk    string `json:"bestAsk"`
	MaxPrice   string `json:"maxPrice"`
	MaxSpend   string `json:"maxSpend"`
	Qty        string `json:"qty"`
	OrderValue string `json:"orderValue"`
	Fee        string `json:"fee"`
	Reserved   string `json:"reserved"`
}

func spotBuyQuoteHandler(reg *matching.Registry, cfg *config.Registry, fees settlement.SpotFeeSnapshot) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		symbol, account := q.Get("symbol"), strings.TrimSpace(q.Get("account"))
		budget, err := fixedpoint.FromString(q.Get("maxSpend"))
		bps, bErr := fixedpoint.FromString(q.Get("slippageBps"))
		if account == "" || err != nil || bErr != nil || budget <= 0 || risk.SpotWalletAmount(budget) != budget || bps < 0 || bps >= fixedpoint.FromInt64(10000) {
			http.Error(w, "Invalid Spot order quote", http.StatusBadRequest)
			return
		}
		market, err := reg.Get(symbol, models.Spot)
		if err != nil {
			http.Error(w, "Spot market unavailable", http.StatusNotFound)
			return
		}
		meta, err := cfg.Get(symbol, models.Spot)
		if err != nil {
			http.Error(w, "Spot market settings unavailable", http.StatusServiceUnavailable)
			return
		}
		rates, err := fees()
		if err != nil || rates == nil {
			http.Error(w, settlement.ErrSpotFeesUnavailable.Error(), http.StatusServiceUnavailable)
			return
		}
		ask := market.BestAsk()
		maker, taker := rates(account)
		quote, err := buildSpotBuyQuote(ask, budget, bps, meta, maker, taker)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, quote)
	}
}

// guardedSpotBuyHold protects the exact reserve arithmetic against saturated multiplication or overflow.
func guardedSpotBuyHold(o *models.Order) (fixedpoint.Fixed, bool) {
	n := o.Price.Mul(o.Quantity)
	if n < 0 || n == math.MaxInt64 {
		return 0, false
	}
	principal := risk.SpotWalletAmount(n)
	fee := risk.SpotWalletAmount(principal.Mul(o.SpotHold.FeeRate))
	if fee < 0 || fee > math.MaxInt64-principal {
		return 0, false
	}
	_, hold := risk.RequiredFor(o)
	return hold, true
}

func buildSpotBuyQuote(ask, budget, bps fixedpoint.Fixed, cfg *config.SymbolConfig, maker, taker fixedpoint.Fixed) (spotBuyQuote, error) {
	if ask <= 0 {
		return spotBuyQuote{}, errors.New("No executable Spot asks. Try again when there is liquidity.")
	}
	limit, err := inwardSlippageLimit(ask, bps, cfg.TickSize, true)
	if err != nil || (cfg.MaxPrice > 0 && limit > cfg.MaxPrice) {
		return spotBuyQuote{}, errors.New("The Spot price cap is unavailable.")
	}
	// A traded quantity must satisfy BOTH the market lot size and the
	// six-digit wallet unit. Compute the least common multiple in raw units.
	const walletStep = 100
	step := cfg.LotSize
	if step <= 0 || cfg.MaxQuantity <= 0 {
		return spotBuyQuote{}, errors.New("Spot quantity settings unavailable.")
	}
	a, b := step, fixedpoint.Fixed(walletStep)
	for b != 0 {
		a, b = b, a%b
	}
	if step/a > math.MaxInt64/walletStep {
		return spotBuyQuote{}, errors.New("Spot quantity increment unavailable.")
	}
	step = (step / a) * walletStep
	order := &models.Order{Side: models.Buy, Market: models.Spot, Type: models.IOC, Price: limit,
		SpotHold: &models.SpotOrderHold{Price: limit, FeeRate: fixedpoint.Max(maker, taker)}}
	hold := func(units fixedpoint.Fixed) (fixedpoint.Fixed, bool) {
		order.Quantity = units * step
		return guardedSpotBuyHold(order)
	}
	// Search the exact monotonic reserve function, including wallet-unit rounding.
	lo, hi := fixedpoint.Fixed(0), cfg.MaxQuantity/step
	for lo < hi {
		guess := lo + (hi-lo)/2 + 1
		if amount, safe := hold(guess); safe && amount <= budget {
			lo = guess
		} else {
			hi = guess - 1
		}
	}
	amount, safe := hold(lo)
	if !safe {
		return spotBuyQuote{}, errors.New("Spot order value unavailable.")
	}
	qty := lo * step
	if qty <= 0 || amount <= 0 || limit.Mul(qty) < cfg.MinNotional {
		return spotBuyQuote{}, errors.New("Spot order size is below the exchange minimum.")
	}
	notional := risk.SpotWalletAmount(ask.Mul(qty))
	fee := risk.SpotWalletAmount(notional.Mul(taker))
	return spotBuyQuote{ask.String(), limit.String(), budget.String(), qty.String(), notional.String(), fee.String(), amount.String()}, nil
}
