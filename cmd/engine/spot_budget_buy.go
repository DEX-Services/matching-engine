package main

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/google/uuid"
)

var spotBudgetDecimal = regexp.MustCompile(`^[0-9]{1,11}(\.[0-9]{1,6})?$`)

func spotBudgetRequest(q url.Values, name string) (*models.Order, error) {
	account, symbol, raw := q.Get("account"), q.Get("symbol"), q.Get(name)
	if strings.TrimSpace(account) == "" || strings.TrimSpace(symbol) == "" || !spotBudgetDecimal.MatchString(raw) || len(q[name]) != 1 {
		return nil, errors.New("Enter a valid Spot budget, including fees.")
	}
	budget, err := fixedpoint.FromString(raw)
	if err != nil || budget <= 0 || risk.SpotWalletAmount(budget) != budget {
		return nil, errors.New("Enter a valid Spot budget, including fees.")
	}
	return &models.Order{ID: uuid.NewString(), AccountID: account, ClientOrderID: q.Get("clientOrderId"),
		Symbol: symbol, Market: models.Spot, Side: models.Buy, Type: models.Market, TimeInForce: models.IOCInForce,
		Budget: budget, SpotBudgetBuy: true, Status: models.StatusPending, CreatedAt: time.Now(),
		IsMarketMaker: models.IsMarketMakerAccount(account)}, nil
}

func prepareSpotBudget(d submitDeps, o *models.Order) (string, error) {
	cfg, err := d.symbolRegistry.Get(o.Symbol, models.Spot)
	if err != nil || cfg.LotSize <= 0 || cfg.MaxQuantity <= 0 {
		return "", errors.New("Spot market settings are unavailable.")
	}
	const walletStep = 100 // fixed point 1e-8; wallet 1e-6
	a, b := cfg.LotSize, fixedpoint.Fixed(walletStep)
	for b != 0 {
		a, b = b, a%b
	}
	if cfg.LotSize/a > math.MaxInt64/walletStep {
		return "", errors.New("Spot lot settings are unavailable.")
	}
	o.BudgetLotSize = cfg.LotSize / a * walletStep
	o.SpotBudgetMaxQty = cfg.MaxQuantity
	o.SpotBudgetMinNotional = cfg.MinNotional
	var rate fixedpoint.Fixed
	if !o.TradingFeeExemptMarketMaker() {
		if d.spotFeeSnapshot != nil {
			rates, err := d.spotFeeSnapshot()
			if err != nil || rates == nil {
				return "", settlement.ErrSpotFeesUnavailable
			}
			_, rate = rates(o.AccountID)
		} else if d.spotFees != nil {
			_, rate = d.spotFees(o.Symbol, models.Spot, o.AccountID)
		} else {
			return "", settlement.ErrSpotFeesUnavailable
		}
	}
	if rate < 0 || rate >= fixedpoint.FromInt64(1) {
		return "", settlement.ErrSpotFeesUnavailable
	}
	o.BudgetFeeRate = rate
	asset := risk.BudgetAsset(o)
	if asset == "" {
		return "", errors.New("Spot quote asset is unavailable.")
	}
	return asset, nil
}

func spotBudgetQuoteHandler(d submitDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		o, err := spotBudgetRequest(r.URL.Query(), "maxSpend")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		market, err := d.reg.Get(o.Symbol, models.Spot)
		if err != nil {
			http.Error(w, "Spot market unavailable", http.StatusNotFound)
			return
		}
		if _, err := prepareSpotBudget(d, o); err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		preview, err := market.PreviewSpotBudgetBuy(o)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"mode": "budget", "bestAsk": preview.BestAsk.String(),
			"maxSpend": o.Budget.String(), "qty": preview.Qty.String(),
			"orderValue": preview.Notional.String(), "fee": preview.Fee.String(),
			"reserved": preview.Notional.Add(preview.Fee).String(),
		})
	}
}

func spotBudgetOrderHandler(d submitDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		o, err := spotBudgetRequest(q, "spotQuoteBudget")
		if err == nil && o.ClientOrderID == "" {
			err = errors.New("A client order ID is required for a Spot budget buy.")
		}
		for k := range q {
			switch k {
			case "account", "symbol", "clientOrderId", "spotQuoteBudget":
			default:
				err = errors.New("A Spot budget buy cannot also specify a price, quantity, or order modifiers.")
			}
		}
		if err != nil {
			writeStored(w, http.StatusBadRequest, clientOrderErrorBody(CodeOrderRejected, err.Error()))
			return
		}
		status, body := submitOrderReplayableWith(r.Context(), d, o, "", orderRenderer(o), func() (*models.Order, []*models.Trade, int, error) {
			reject := func(st int, err error) (*models.Order, []*models.Trade, int, error) {
				return rejectPipeline(d, o, err.Error(), st, definiteRiskRefusal(o, err))
			}
			if (d.futuresSettlement != nil && d.futuresSettlement.AccountBlocked(o.AccountID)) || holds.Held(o.AccountID) {
				return reject(http.StatusConflict, errors.New("Account held pending settlement reconciliation."))
			}
			market, err := d.reg.Get(o.Symbol, models.Spot)
			if err != nil {
				return reject(http.StatusBadRequest, errors.New("Spot market unavailable."))
			}
			asset, err := prepareSpotBudget(d, o)
			if err != nil {
				return reject(http.StatusBadRequest, err)
			}
			if available := d.ledger.Available(o.AccountID, models.Spot, asset); o.Budget > available {
				return reject(http.StatusBadRequest, fmt.Errorf("Insufficient available %s for this Spot budget.", asset))
			}
			trades, snap, err := market.SubmitSnapshot(o)
			if err != nil {
				if errors.Is(err, settlement.ErrSpotUnproven) || errors.Is(err, orderbook.ErrSettlementFailed) || len(trades) > 0 {
					// Wallet acknowledgement and a later stop's result can be
					// uncertain. Keep the original client ID and never label
					// an ambiguous order a definite rejection.
					return snap, trades, http.StatusInternalServerError, err
				}
				return nil, nil, http.StatusBadRequest, definiteRiskRefusal(o, err)
			}
			return snap, trades, http.StatusOK, nil
		})
		writeStored(w, status, body)
	}
}
