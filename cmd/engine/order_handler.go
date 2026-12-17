package main

import (
	"net/http"
	"strconv"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/google/uuid"
)

// orderHandler serves POST /order. It is a function so tests can drive the
// real handler against a fully wired submitDeps.
func orderHandler(deps submitDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		side := models.Buy
		if q.Get("side") == "SELL" {
			side = models.Sell
		}
		orderType := models.Limit
		switch q.Get("type") {
		case "MARKET":
			orderType = models.Market
		case "IOC":
			orderType = models.IOC
		case "FOK":
			orderType = models.FOK
		case "POST_ONLY":
			orderType = models.PostOnly
		case "STOP":
			orderType = models.Stop
		}
		price, _ := fixedpoint.FromString(q.Get("price"))
		qty, _ := fixedpoint.FromString(q.Get("qty"))
		leverage, _ := strconv.Atoi(q.Get("leverage"))
		strike, _ := fixedpoint.FromString(q.Get("strike"))
		stopPrice, _ := fixedpoint.FromString(q.Get("stopPrice"))
		reduceOnly := q.Get("reduceOnly") == "true"
		// budget is the maximum BI2XUSD to spend, including the opening fee.
		// Only the amount is client-supplied; fee rate and lot size are set by
		// the engine from server-side configuration.
		var budget fixedpoint.Fixed
		if bs := q.Get("budget"); bs != "" {
			b, berr := fixedpoint.FromString(bs)
			if berr != nil || b.IsNegative() {
				http.Error(w, "invalid budget", http.StatusBadRequest)
				return
			}
			budget = b
		}
		var expiry time.Time
		if exp := q.Get("expiry"); exp != "" {
			expiry, _ = time.Parse(time.RFC3339, exp)
		}
		o := &models.Order{
			ID: uuid.NewString(), AccountID: q.Get("account"),
			ClientOrderID: q.Get("clientOrderId"),
			Symbol:        q.Get("symbol"), Market: models.MarketType(q.Get("market")),
			Side: side, Type: orderType, Price: price, Quantity: qty,
			TimeInForce: models.GTC, Status: models.StatusPending, CreatedAt: time.Now(),
			Leverage: leverage, MarginMode: q.Get("marginMode"), ReduceOnly: reduceOnly,
			StopPrice:  stopPrice,
			OptionType: q.Get("optionType"), StrikePrice: strike, Expiry: expiry,
			IsMarketMaker: models.IsMarketMakerAccount(q.Get("account")),
			Budget:        budget,
			SpotMaxPrice:  q.Get("spotMaxPrice"), SpotMaxSpend: q.Get("spotMaxSpend"),
		}

		status, body := submitOrderReplayable(r.Context(), deps, o, q.Get("slippageBps"), orderRenderer(o))
		writeStored(w, status, body)
	}
}
