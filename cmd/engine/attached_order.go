package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/attached"
	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/google/uuid"
)

// spotPositionSizer implements attached.PositionSizer for SPOT groups
// (added 2026-09-16 for SPOT TP/SL support). Unlike futures
// (*settlement.FuturesSettlement, a real margined position object), spot
// has no "position" — the closest equivalent to "current exposure" is
// simply how much of the base asset the account still holds, which shrinks
// via an ordinary manual sell exactly as validly as a futures position
// shrinks via a partial close. Reports Balance (available+reserved), not
// just Available, so an already-locked TP/SL reservation on that same
// holding doesn't make its own protection look like it's shrinking.
type spotPositionSizer struct {
	ledger *risk.Ledger
}

// CurrentSize returns the account's current total (available + reserved)
// balance of symbol's base asset. symbol is the engine's internal
// "BASE-QUOTE" form (e.g. "BI2X-BI2XUSD"); the base asset is everything
// before the first "-", same split used throughout this package for spot
// symbols (see risk.assetFor's default case).
func (s *spotPositionSizer) CurrentSize(accountID, symbol string) fixedpoint.Fixed {
	base, _, ok := strings.Cut(symbol, "-")
	if !ok || base == "" {
		return fixedpoint.Zero
	}
	return s.ledger.Balance(accountID, models.Spot, base)
}

// AttachedOrderResponse is the payload for POST /attached-order.
type AttachedOrderResponse struct {
	OrderID      string   `json:"orderId"`
	Status       string   `json:"status"`
	Filled       string   `json:"filled"`
	Trades       int      `json:"trades"`
	GroupID      string   `json:"groupId,omitempty"`
	TakeProfitID string   `json:"takeProfitId,omitempty"`
	StopLossID   string   `json:"stopLossId,omitempty"`
	TradeIDs     []string `json:"tradeIds,omitempty"`
}

// readProtectionPrice distinguishes omission from an invalid supplied
// target; a malformed or zero target must never become a missing leg.
func readProtectionPrice(q map[string][]string, key string) (fixedpoint.Fixed, error) {
	values, present := q[key]
	if !present {
		return 0, nil
	}
	if len(values) != 1 {
		return 0, fmt.Errorf("%s needs one positive price", key)
	}
	price, err := fixedpoint.FromString(values[0])
	if err != nil || !price.IsPositive() {
		return 0, fmt.Errorf("%s needs one positive price", key)
	}
	return price, nil
}

func validateProtectionTargets(side models.OrderSide, reference, tp, sl fixedpoint.Fixed) error {
	if !reference.IsPositive() {
		return fmt.Errorf("no executable entry reference price for the attached order")
	}
	if side == models.Buy {
		if tp.IsPositive() && !tp.GreaterThan(reference) {
			return fmt.Errorf("take-profit price must be above the buy entry reference")
		}
		if sl.IsPositive() && !sl.LessThan(reference) {
			return fmt.Errorf("stop-loss price must be below the buy entry reference")
		}
	} else {
		if tp.IsPositive() && !tp.LessThan(reference) {
			return fmt.Errorf("take-profit price must be below the sell entry reference")
		}
		if sl.IsPositive() && !sl.GreaterThan(reference) {
			return fmt.Errorf("stop-loss price must be above the sell entry reference")
		}
	}
	return nil
}

func validateAttachedEntry(d submitDeps, entry *models.Order, tp, sl fixedpoint.Fixed) error {
	if entry.ReduceOnly {
		return fmt.Errorf("attached TP/SL are for entry orders, not reduce-only closes")
	}
	reference := entry.Price
	if entry.Type == models.Market {
		eng, err := d.reg.Get(entry.Symbol, entry.Market)
		if err != nil {
			return err
		}
		if entry.IsBuy() {
			reference = eng.BestAsk()
		} else {
			reference = eng.BestBid()
		}
	} else if entry.Type == models.Stop && !reference.IsPositive() {
		reference = entry.StopPrice
	}
	if err := validateProtectionTargets(entry.Side, reference, tp, sl); err != nil {
		return err
	}
	if cfg, err := d.symbolRegistry.Get(entry.Symbol, entry.Market); err == nil {
		for _, leg := range []struct {
			label string
			price fixedpoint.Fixed
		}{{"take-profit", tp}, {"stop-loss", sl}} {
			if !leg.price.IsPositive() {
				continue
			}
			if cfg.TickSize.IsPositive() && !leg.price.Mod(cfg.TickSize).IsZero() {
				return fmt.Errorf("%s price must be a multiple of tick size %s", leg.label, cfg.TickSize)
			}
			if cfg.MaxPrice.IsPositive() && leg.price.GreaterThan(cfg.MaxPrice) {
				return fmt.Errorf("%s exceeds maximum price %s", leg.label, cfg.MaxPrice)
			}
		}
	}
	return nil
}

// attachedOrderHandler builds POST /attached-order: submits the entry order
// through the exact same pipeline as POST /order, then - only if and once
// the entry actually filled - activates and places the TP/SL legs as real
// reduce-only resting orders tagged with a shared GroupID, via
// internal/attached.Execute. This is what makes the group atomic and
// fill-aware: an entry that rests unfilled or is rejected leaves no
// protective orders behind, and protection is sized to the real fill, not
// the requested quantity.
func attachedOrderHandler(d submitDeps, attachedReg *attached.Registry) http.HandlerFunc {
	return requireEngineServiceAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		side := models.OrderSide(q.Get("side"))
		if side != models.Buy && side != models.Sell {
			http.Error(w, "invalid order: side must be BUY or SELL", http.StatusBadRequest)
			return
		}
		orderType := models.Limit
		switch q.Get("type") {
		case "", "LIMIT":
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
		default:
			http.Error(w, "invalid order: unsupported attached entry type", http.StatusBadRequest)
			return
		}
		price, _ := fixedpoint.FromString(q.Get("price"))
		stopPrice, _ := fixedpoint.FromString(q.Get("stopPrice"))
		if orderType == models.Stop && !stopPrice.IsPositive() {
			http.Error(w, "invalid order: stop entry requires a positive stopPrice", http.StatusBadRequest)
			return
		}
		qty, _ := fixedpoint.FromString(q.Get("qty"))
		leverage, _ := strconv.Atoi(q.Get("leverage"))
		reduceOnly := q.Get("reduceOnly") == "true"

		entry := &models.Order{
			ID: uuid.NewString(), AccountID: q.Get("account"),
			Symbol: q.Get("symbol"), Market: models.MarketType(q.Get("market")),
			Side: side, Type: orderType, Price: price, StopPrice: stopPrice, Quantity: qty,
			TimeInForce: models.GTC, Status: models.StatusPending, CreatedAt: time.Now(),
			Leverage: leverage, MarginMode: q.Get("marginMode"), ReduceOnly: reduceOnly,
			IsMarketMaker: models.IsMarketMakerAccount(q.Get("account")),
			ClientOrderID: q.Get("clientOrderId"),
		}

		// SPOT TP/SL added 2026-09-16 (previously FUTURES-only — see git
		// history/session notes for why: it was never that spot couldn't
		// support this, just that OCO reservation needed its own design,
		// solved by the shared reserveGroup step below, and there was no
		// "exposure changed" signal for a spot holding, solved by
		// spotPositionSizer in main.go).
		if entry.Market != models.Futures && entry.Market != models.Spot {
			http.Error(w, "invalid order: attached TP/SL is only supported for futures and spot", http.StatusBadRequest)
			return
		}
		// SPOT is scoped to BUY entries only (protect a purchase by planning
		// to sell it later — the normal, real-world meaning of "TP/SL" on
		// every spot exchange). A SELL entry's legs would be BUYs needing
		// QUOTE-asset reservations priced at each leg's own limit/stop price
		// — the TP and SL legs could legitimately need different amounts,
		// which breaks the single-shared-lock design reserveGroup relies on
		// (see its doc comment). Not supported for now rather than guessed
		// at with a placeholder price that could under- or over-reserve.
		if entry.Market == models.Spot && side != models.Buy {
			http.Error(w, "invalid order: attached TP/SL for spot is only supported on BUY entries", http.StatusBadRequest)
			return
		}

		tp, err := readProtectionPrice(q, "tpPrice")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sl, err := readProtectionPrice(q, "slStopPrice")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !tp.IsPositive() && !sl.IsPositive() {
			http.Error(w, "invalid order: at least one of tpPrice or slStopPrice is required", http.StatusBadRequest)
			return
		}

		group := attached.Group{
			ID:            uuid.NewString(),
			ParentOrderID: entry.ID,
			Market:        entry.Market,
		}
		if tp.IsPositive() {
			group.TakeProfit = &attached.Leg{ID: uuid.NewString(), LimitPrice: tp}
		}
		if sl.IsPositive() {
			group.StopLoss = &attached.Leg{ID: uuid.NewString(), StopPrice: sl}
		}

		var (
			entrySnap *models.Order
			trades    []*models.Trade
			status    = http.StatusOK
			submitErr error
			submitted bool
		)
		// The entry is reserved before Execute so a replayed request never
		// re-runs Execute, which would register TP/SL legs a second time.
		// Legs themselves are not covered by the entry's clientOrderId.
		reserved := entry.ClientOrderID != ""
		if reserved {
			ex := clientorder.Extras{
				Attached:          true,
				Slippage:          q.Get("slippageBps"),
				TakeProfitPresent: tp.IsPositive(), TakeProfitPrice: tp,
				StopLossPresent: sl.IsPositive(), StopLossPrice: sl,
			}
			claimed, prior, rst, rerr := reserveClientOrder(r.Context(), d, entry, ex)
			if rerr != nil {
				writeStored(w, rst, errorBody(rerr))
				return
			}
			if !claimed {
				st, body := replayStored(entry, prior)
				writeStored(w, st, body)
				return
			}
		}
		// Validate the targets only for a newly claimed request. A retry
		// replays its original outcome even if the live quote has changed.
		if err := validateAttachedEntry(d, entry, tp, sl); err != nil {
			st := http.StatusBadRequest
			body := errorBody(err)
			if reserved {
				body = clientOrderErrorBody(CodeOrderRejected, err.Error())
				if fst, ferr := finishClientOrder(r.Context(), d, entry, nil, st, err, body); fst != st {
					writeStored(w, fst, errorBody(ferr))
					return
				}
			}
			writeStored(w, st, body)
			return
		}
		// Once submission is admitted, a lost response must not cancel
		// the protective work for an entry that may already have filled.
		executionCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 20*time.Second)
		defer cancel()
		submit := func(o *models.Order) (*models.Order, error) {
			submitted = true
			var snap *models.Order
			var tr []*models.Trade
			var st int
			var err error
			if reserved {
				snap, tr, st, err = submitOrderPipelineUnchecked(executionCtx, d, o, q.Get("slippageBps"))
			} else {
				snap, tr, st, err = submitOrderPipeline(executionCtx, d, o, q.Get("slippageBps"))
			}
			trades, status, submitErr = tr, st, err
			if err != nil {
				return nil, err
			}
			entrySnap = snap
			return snap, nil
		}
		placePair := func(orders []*models.Order) []attached.LegPlacement {
			results := make([]attached.LegPlacement, len(orders))
			eng, err := d.reg.Get(entry.Symbol, entry.Market)
			if err != nil {
				for i := range results {
					results[i].Err = err
				}
				return results
			}
			var ready []*models.Order
			var indices []int
			for i, o := range orders {
				if o.Market == models.Futures {
					pos := d.futuresSettlement.GetPosition(o.AccountID, o.Symbol)
					if pos == nil || pos.Side == o.Side || !pos.Size.IsPositive() {
						results[i].Err = fmt.Errorf("entry has no position left to protect")
						continue
					}
					o.Quantity = fixedpoint.Min(o.Quantity, pos.Size)
					o.ReduceOnlyGeneration = pos.ReduceOnlyGeneration()
					o.Leverage = pos.Leverage
				}
				if err := validateOrderConfig(d.symbolRegistry, o); err != nil {
					results[i].Err = err
					continue
				}
				if err := d.checker.Check(o); err != nil {
					results[i].Err = err
					continue
				}
				indices = append(indices, i)
				ready = append(ready, o)
			}
			for i, res := range eng.PlaceProtection(ready) {
				results[indices[i]] = attached.LegPlacement{Order: res.Order, Err: res.Err}
			}
			return results
		}
		// SPOT only: take the single shared reservation backing both legs —
		// see attached.ReserveGroup's doc comment for why a spot TP/SL pair
		// cannot let each leg reserve independently the way futures does.
		// Scoped to BUY entries only (checked above), so the closing side is
		// always SELL and risk.RequiredFor's spot-SELL case (notionalFor's
		// default branch) reserves exactly ProtectedQty of the base asset,
		// independent of price — no placeholder price needed. Reserves
		// through the exact same ledger.Reserve + backend.Lock sequence
		// submitOrderPipeline itself uses, so this shared lock is durably
		// mirrored in Postgres exactly like every other reservation on this
		// platform, not a special, less-safe path.
		reserveGroup := func(g attached.Group) error {
			synthetic := &models.Order{
				AccountID: g.AccountID, Symbol: g.Symbol, Market: g.Market,
				Side: models.Sell, Type: models.Limit, Quantity: g.ProtectedQty,
			}
			resAsset, resAmount := risk.RequiredFor(synthetic)
			if !resAmount.IsPositive() {
				return nil
			}
			if err := d.ledger.Reserve(g.AccountID, g.Market, resAsset, resAmount); err != nil {
				return err
			}
			if d.backend.Enabled() {
				if err := d.backend.LockMarketIdempotent(context.Background(), g.AccountID, string(g.Market), resAsset, backendclient.ToRawUnits(resAmount), g.ID); err != nil {
					d.ledger.Release(g.AccountID, g.Market, resAsset, resAmount)
					return err
				}
			}
			return nil
		}
		// releaseGroup undoes reserveGroup's lock — called by attached.Execute
		// ONLY when every leg failed to place after a successful reservation
		// (see Execute's doc comment on the incident this fixes: without this,
		// funds locked by reserveGroup had no leg left anywhere to eventually
		// release them, leaving them stuck with no user-facing recovery).
		// Recomputes the exact same asset/amount reserveGroup used, via the
		// same risk.RequiredFor call on the same synthetic order shape, so
		// this can never accidentally release a different amount than what
		// was actually locked.
		releaseGroup := func(g attached.Group) error {
			synthetic := &models.Order{
				AccountID: g.AccountID, Symbol: g.Symbol, Market: g.Market,
				Side: models.Sell, Type: models.Limit, Quantity: g.ProtectedQty,
			}
			resAsset, resAmount := risk.RequiredFor(synthetic)
			if !resAmount.IsPositive() {
				return nil
			}
			d.ledger.Release(g.AccountID, g.Market, resAsset, resAmount)
			if d.backend.Enabled() {
				if err := d.backend.UnlockMarketIdempotent(context.Background(), g.AccountID, string(g.Market), resAsset, backendclient.ToRawUnits(resAmount), g.ID+":release"); err != nil {
					return err
				}
			}
			return nil
		}

		result, activatedGroup, err := attached.ExecutePair(attachedReg, attached.Command{Group: group, Entry: entry}, submit, placePair, reserveGroup, releaseGroup)
		_ = result // entry itself is the authoritative record; entrySnap below carries its post-submit state

		respStatus, respBody := attachedRender(entry, entrySnap, trades, activatedGroup, status, submitErr, err)
		if reserved {
			// Finalize on every path so the reservation never stays pending.
			// The rendered response is stored, so a replay returns exactly what
			// this request returned, including the failure of a leg after the
			// entry was submitted. Legs are never re-run.
			fsnap, ferr := entryOutcome(submitted, entrySnap, submitErr, err)
			if fst, ferr2 := finishClientOrder(r.Context(), d, entry, fsnap, respStatus, ferr, respBody); ferr2 != nil {
				http.Error(w, ferr2.Error(), fst)
				return
			}
		}
		writeStored(w, respStatus, respBody)
	})
}

// attachedRender renders the attached-order response. A failure returns its
// error text: the entry's own error if it was submitted and rejected, or a leg
// or validation error otherwise. A success returns AttachedOrderResponse.
func attachedRender(entry *models.Order, entrySnap *models.Order, trades []*models.Trade, activatedGroup *attached.Group, status int, submitErr, execErr error) (int, []byte) {
	if execErr != nil {
		if submitErr != nil {
			if entry.ClientOrderID != "" && status >= 400 && status < 500 && len(trades) == 0 {
				return status, clientOrderErrorBody(CodeOrderRejected, submitErr.Error())
			}
			return status, errorBody(submitErr)
		}
		if entrySnap == nil {
			return http.StatusBadRequest, errorBody(execErr)
		}
		// The entry is already accepted. A protection error is represented
		// by missing leg IDs, never by saying the entry was rejected.
	}
	resp := AttachedOrderResponse{OrderID: entry.ID}
	filled := entry.Filled
	respStatus := entry.Status
	if entrySnap != nil {
		filled = entrySnap.Filled
		respStatus = entrySnap.Status
	}
	resp.Status = string(respStatus)
	resp.Filled = filled.String()
	resp.Trades = len(trades)
	resp.TradeIDs = tradeIDs(trades)
	if activatedGroup != nil {
		if tp := activatedGroup.TakeProfit; tp != nil && tp.Active {
			resp.TakeProfitID = tp.ID
		}
		if sl := activatedGroup.StopLoss; sl != nil && sl.Active {
			resp.StopLossID = sl.ID
		}
		if resp.TakeProfitID != "" || resp.StopLossID != "" {
			resp.GroupID = activatedGroup.ID
		}
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return http.StatusInternalServerError, []byte("marshal attached order response\n")
	}
	return http.StatusOK, append(b, '\n')
}

// entryOutcome chooses the entry order snapshot and error to record. Once the
// entry has been submitted its outcome is authoritative even if a leg later
// fails. If Execute rejected the request before submitting the entry, the
// rejection is recorded instead.
func entryOutcome(submitted bool, snap *models.Order, submitErr, execErr error) (*models.Order, error) {
	if submitted {
		return snap, submitErr
	}
	return nil, execErr
}
