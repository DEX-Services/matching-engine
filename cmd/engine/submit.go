package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/jackc/pgx/v5/pgxpool"
)

// submitDeps bundles the shared state the order-submission pipeline needs.
// Extracted so both POST /order and POST /attached-order (which submits an
// entry plus its TP/SL legs) run through exactly one validation/reservation/
// matching code path instead of two copies that could silently diverge.
type submitDeps struct {
	reg               *matching.Registry
	ledger            *risk.Ledger
	backend           *backendclient.Client
	checker           *risk.Checker
	symbolRegistry    *config.Registry
	futuresSettlement *settlement.FuturesSettlement
	spotFees          settlement.FeeLookup // fixtures only
	spotFeeSnapshot   settlement.SpotFeeSnapshot
	pgPool            *pgxpool.Pool
	mdSvc             *marketdata.Service
	// bus publishes an EventOrderRejected for every order that fails before
	// reaching reg.SubmitSnapshot (invalid slippageBps, reduce-only
	// violation, option validation, config/tick/lot validation, risk check,
	// reservation/lock failure). These orders have a real ID (assigned by
	// the caller) but previously never reached the matching engine, so no
	// event was ever published and no row was ever persisted for them - a
	// rejected order at this stage was invisible to order history entirely.
	// bus may be nil (e.g. in tests); rejectPipeline simply skips publishing.
	bus *events.Bus

	// reservations makes submissions exactly-once per (account, clientOrderId).
	// It is consulted before matching. nil disables duplicate protection
	// (tests and internal callers).
	reservations     clientorder.Store
	attachmentOutbox bool // settlement journals create durable protection work

	// mmAcctLocks serializes marketMakerReplaceHandler per account. See
	// mmAccountLocks' doc comment for why. submitDeps is passed BY VALUE
	// throughout this package (rejectPipeline, submitOrderPipeline, every
	// handler constructor) — go vet flags embedding a sync.Mutex directly
	// here for exactly that reason, since each value copy would silently
	// get its own independent lock, defeating the point. A pointer to a
	// dedicated struct is shared correctly across every copy instead.
	mmAcctLocks *mmAccountLocks
}

// mmAccountLocks is a per-account try-lock, one 1-buffered channel per
// account used the same way Dex-Backend's TradeServer.acctLocks is:
// acquiring means sending into it, releasing means receiving.
//
// marketMakerReplaceHandler's sequence — read the account's current orders
// (AllOrders), swap the live book (ReplaceAccountOrders), then update the
// in-memory reservation and the durable Postgres lock — is four separate
// steps, none atomic with each other across two overlapping HTTP requests
// for the SAME account. Two replace calls close together (e.g. a bot
// requoting faster than one round-trip completes) can otherwise interleave
// arbitrarily: both read the same starting AllOrders snapshot, both compute
// their own targets, and their ReplaceAccountOrders/ReplaceReservations/
// ReplaceLocks calls race each other, so the ledger and the durable lock can
// each end up reflecting a DIFFERENT request's targets. A later fill against
// whichever ladder actually ended up live then checks a lock that belongs to
// the other request's targets and fails "insufficient locked ...", halting
// the whole symbol for every account trading it — reproduced live under
// back-to-back MM replace calls with no client-side wait between them.
// Serializing the whole handler body per account closes this: only one
// replace for a given account runs the sequence at a time.
type mmAccountLocks struct {
	mu    sync.Mutex
	locks map[string]chan struct{}
}

func newMMAccountLocks() *mmAccountLocks {
	return &mmAccountLocks{locks: make(map[string]chan struct{})}
}

// acquire waits for account's turn (creating its slot on first use) and
// returns a release func, or ok=false if the wait times out — the account
// already has a replace in flight that isn't completing.
func (l *mmAccountLocks) acquire(ctx context.Context, account string) (release func(), ok bool) {
	l.mu.Lock()
	ch, exists := l.locks[account]
	if !exists {
		ch = make(chan struct{}, 1)
		l.locks[account] = ch
	}
	l.mu.Unlock()

	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }, true
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
}

// worstCaseFillPrice estimates the worst price a market order of the given
// quantity could fill at, by walking the opposite side of the book
// (deepest-first is unnecessary — Depth already returns levels nearest the
// touch first) until the requested quantity is covered. See its call site's
// comment for why top-of-book alone understates this for a multi-level fill.
// If the visible book doesn't have enough depth to cover the full quantity,
// the deepest available level is used for the shortfall — better than
// under-reserving entirely, though a fill that exhausts the whole visible
// book and continues past it (extremely thin liquidity) can still exceed
// this estimate; that residual gap is the same kind of stale-snapshot race
// this change narrows but cannot fully close from outside the matching
// goroutine.
func worstCaseFillPrice(eng *matching.Engine, isBuy bool, qty fixedpoint.Fixed) fixedpoint.Fixed {
	const maxLevels = 50
	bids, asks := eng.Depth(maxLevels)
	levels := asks
	if !isBuy {
		levels = bids
	}
	if len(levels) == 0 {
		return fixedpoint.Zero
	}
	remaining := qty
	worst := levels[0].Price
	for _, lvl := range levels {
		worst = lvl.Price
		if remaining.LessThanOrEqual(lvl.TotalQuantity) {
			break
		}
		remaining = remaining.Sub(lvl.TotalQuantity)
	}
	return worst
}

// Round the allowed movement down before applying it in either direction.
// Rounding the final sell price down even one raw unit can cross the floor.
func inwardSlippageLimit(ref, bps, tick fixedpoint.Fixed, buy bool) (fixedpoint.Fixed, error) {
	if !ref.IsPositive() || !tick.IsPositive() || bps.IsNegative() || bps >= fixedpoint.FromInt64(10000) {
		return 0, errors.New("cannot establish a protected execution price")
	}
	movement, err := fixedpoint.FromDecimal(ref.ToDecimal().Mul(bps.ToDecimal()).Shift(-4).Truncate(8))
	if err != nil {
		return 0, err
	}
	cap := ref.Sub(movement)
	if buy {
		cap = ref.Add(movement)
		cap -= cap % tick
	} else if rem := cap % tick; rem != 0 {
		cap += tick - rem
	}
	if !cap.IsPositive() || (buy && cap < ref) || (!buy && cap > ref) {
		return 0, errors.New("no tradable tick within slippage limit")
	}
	return cap, nil
}

// initSpotHold binds this order to its own lock before risk checks. Current
// discounted maker and taker rates must be known even on a sell.
func (d submitDeps) initSpotHold(o *models.Order) error {
	if o.Market != models.Spot {
		return nil
	}
	var maker, taker fixedpoint.Fixed
	if !o.TradingFeeExemptMarketMaker() {
		if d.spotFeeSnapshot != nil {
			rates, err := d.spotFeeSnapshot()
			if err != nil || rates == nil {
				return settlement.ErrSpotFeesUnavailable
			}
			maker, taker = rates(o.AccountID)
		} else if d.spotFees != nil {
			maker, taker = d.spotFees(o.Symbol, models.Spot, o.AccountID)
		}
	}
	if o.ReduceOnly && o.GroupID != "" {
		return nil
	}
	if risk.SpotWalletAmount(o.Quantity) != o.Quantity {
		return errors.New("Spot quantity must be representable in wallet units")
	}
	o.SpotHold = &models.SpotOrderHold{Price: o.Price}
	if o.IsBuy() {
		o.SpotHold.FeeRate = fixedpoint.Max(maker, taker)
	}
	return nil
}

// definiteRiskRefusal applies only before sending any money-moving or
// matching operation. An uncertain wallet response or settlement error
// must never be labeled a proven rejection.
func definiteRiskRefusal(o *models.Order, err error) error {
	if o.Market == models.Spot && o.ClientOrderID != "" {
		return clientOrderError{CodeOrderRejected, err}
	}
	return err
}

// rejectPipeline marks o rejected with reason, publishes an
// EventOrderRejected (so the persistence writer records it exactly like any
// other order event), and returns the (nil, nil, status, err) tuple every
// early-return site in submitOrderPipeline needs. Centralized here so every
// pre-book rejection path is persisted identically instead of some being
// remembered and others not.
func rejectPipeline(d submitDeps, o *models.Order, reason string, status int, err error) (*models.Order, []*models.Trade, int, error) {
	o.Status = models.StatusRejected
	o.RejectReason = reason
	if d.bus != nil {
		d.bus.Publish(&models.Event{
			Type:           models.EventOrderRejected,
			Symbol:         o.Symbol,
			Market:         string(o.Market),
			SequenceNumber: d.bus.NextOutOfBandSequence(),
			Order:          o.Copy(),
		})
	}
	return nil, nil, status, err
}

// submitOrderPipeline runs the exact validation/reservation/matching/release
// sequence the original POST /order handler used, unchanged in behavior.
// slippageBps is the raw query-string value ("" if not supplied). Returns
// the post-submit snapshot, trades, and (on error) the HTTP status the
// caller should respond with.
// prepareBudgetOrder validates a budget-based futures market order and sets
// its fee rate and lot size from server-side configuration. The client only
// supplies the budget and leverage, so the engine never trusts a
// client-supplied fee or lot size for risk checks.
func prepareBudgetOrder(d submitDeps, o *models.Order) error {
	if o.Market != models.Futures {
		return errors.New("budget orders are only supported for futures")
	}
	if o.Quantity.IsPositive() {
		return errors.New("budget orders cannot also specify a quantity")
	}
	if o.ReduceOnly || o.InternalLiquidation {
		return errors.New("budget orders cannot be reduce-only")
	}
	if o.Leverage < 1 {
		return errors.New("budget orders require leverage of at least 1")
	}
	cfg, err := d.symbolRegistry.Get(o.Symbol, o.Market)
	if err != nil {
		return err
	}
	if !cfg.LotSize.IsPositive() {
		return errors.New("symbol has no positive lot size")
	}
	// A budget order only opens or adds to a position. Settlement's margin
	// accounting for an opposite-direction (closing) fill does not match the
	// up-front budget reservation, so that case must use a quantity order.
	if pos := d.futuresSettlement.GetPosition(o.AccountID, o.Symbol); pos != nil && pos.Side != o.Side {
		return errors.New("budget orders cannot reduce or flip an open position; use a quantity order")
	}
	o.BudgetFeeRate = 0
	if !o.TradingFeeExemptMarketMaker() {
		o.BudgetFeeRate = d.futuresSettlement.TakerFeeRate(o.Symbol, o.AccountID)
	}
	o.BudgetLotSize = cfg.LotSize
	return nil
}

// submitOrderPipeline enforces exactly-once submission for orders that carry a
// client order ID. See submitOrderPipelineWith.
func submitOrderPipeline(ctx context.Context, d submitDeps, o *models.Order, slippageBps string) (*models.Order, []*models.Trade, int, error) {
	return submitOrderPipelineWith(ctx, d, o, slippageBps, clientorder.Extras{})
}

// submitOrderPipelineWith reserves (account, clientOrderId) durably before the
// order can reach matching. The reservation is the single gate:
//   - If the reservation write fails or its result is uncertain, the order is
//     not matched and 503 is returned.
//   - The first attempt claims the reservation and runs the pipeline, then
//     records the outcome.
//   - A retry with a different fingerprint gets 409 and is not executed.
//   - A retry while the reservation is still pending (in flight, or left
//     pending by a crash) gets 409 and is not executed.
//   - A retry after completion gets the recorded status and error. The order
//     snapshot is returned too; trades are not replayed.
//
// Requests without a client order ID bypass this gate and are not protected.
func submitOrderPipelineWith(ctx context.Context, d submitDeps, o *models.Order, slippageBps string, ex clientorder.Extras) (*models.Order, []*models.Trade, int, error) {
	if err := d.checkLegacyFuturesBook(o); err != nil {
		return nil, nil, http.StatusServiceUnavailable, err
	}
	if o.ClientOrderID == "" {
		return submitOrderPipelineUnchecked(ctx, d, o, slippageBps)
	}
	ex.Slippage = slippageBps
	claimed, prior, st, err := reserveClientOrder(ctx, d, o, ex)
	if err != nil {
		return nil, nil, st, err
	}
	if !claimed {
		return replayReservation(o, prior)
	}
	snap, trades, status, perr := submitOrderPipelineUnchecked(ctx, d, o, slippageBps)
	if st, ferr := finishClientOrder(ctx, d, o, snap, status, perr, nil); ferr != nil {
		return snap, trades, st, ferr
	}
	return snap, trades, status, perr
}

// orderRender turns a finished submission into the HTTP status and body the
// client receives. For a protected order the rendered bytes are stored with
// the reservation, so every replay returns the same status and body.
type orderRender func(snap *models.Order, trades []*models.Trade, status int, err error) (int, []byte)

// submitOrderReplayable runs a submission and returns the HTTP status and body
// to send. With a clientOrderId it reserves the key first and stores the
// rendered response, so a retry replays the original response byte-for-byte
// instead of matching again. Only one caller per key runs the pipeline.
func submitOrderReplayable(ctx context.Context, d submitDeps, o *models.Order, slippageBps string, render orderRender) (int, []byte) {
	return submitOrderReplayableWith(ctx, d, o, slippageBps, render, func() (*models.Order, []*models.Trade, int, error) {
		return submitOrderPipelineUnchecked(ctx, d, o, slippageBps)
	})
}

// orderRun performs the matching for a claimed reservation. Production passes
// the real pipeline; tests pass a stub to exercise the store and replay path
// with filled, partial and rejected outcomes.
type orderRun func() (*models.Order, []*models.Trade, int, error)

// submitOrderReplayableWith is submitOrderReplayable with the matching step
// injected. The run function runs at most once per clientOrderId.
func submitOrderReplayableWith(ctx context.Context, d submitDeps, o *models.Order, slippageBps string, render orderRender, run orderRun) (int, []byte) {
	if err := d.checkLegacyFuturesBook(o); err != nil {
		return render(nil, nil, http.StatusServiceUnavailable, err)
	}
	if o.ClientOrderID == "" {
		snap, trades, status, perr := run()
		return render(snap, trades, status, perr)
	}
	claimed, prior, st, err := reserveClientOrder(ctx, d, o, clientorder.Extras{Slippage: slippageBps})
	if err != nil {
		return st, errorBody(err)
	}
	if !claimed {
		return replayStored(o, prior)
	}
	snap, trades, status, perr := run()
	rst, body := render(snap, trades, status, perr)
	if fst, ferr := finishClientOrder(ctx, d, o, snap, rst, perr, body); ferr != nil {
		return fst, errorBody(ferr)
	}
	return rst, body
}

// replayStored returns the status and body of a finished reservation. A record
// without a stored body was finished before bodies were stored. Its response
// cannot be reproduced, so the retry is refused and the order is not resubmitted.
func replayStored(o *models.Order, prior clientorder.Record) (int, []byte) {
	if len(prior.ResponseBody) == 0 {
		return http.StatusConflict, clientOrderErrorBody(CodeClientOrderPending,
			fmt.Sprintf("clientOrderId %q was already used and its original response was not stored; not resubmitted", o.ClientOrderID))
	}
	return prior.HTTPStatus, prior.ResponseBody
}

// clientOrderError is a protected-submission error carrying a stable code.
type clientOrderError struct {
	code string
	err  error
}

func (e clientOrderError) Error() string { return e.err.Error() }

// errorBody renders an error for a protected submission as JSON with its code.
// Errors without a code keep the plain-text body.
func errorBody(err error) []byte {
	var coe clientOrderError
	if errors.As(err, &coe) {
		return clientOrderErrorBody(coe.code, coe.err.Error())
	}
	return []byte(err.Error() + "\n")
}

// Stable error codes for protected (clientOrderId) submissions. The backend
// and frontend branch on these, so they must not change.
const (
	// CodeClientOrderPending: the outcome is unknown or still in progress.
	// The caller must keep the intent and not resubmit under a new ID.
	CodeClientOrderPending = "client_order_pending"
	// CodeClientOrderConflict: the ID was used for a different payload.
	CodeClientOrderConflict = "client_order_conflict"
	// CodeOrderRejected: the order was processed and definitively refused.
	CodeOrderRejected = "order_rejected"
)

// clientOrderErrorBody is the JSON error body for protected submissions.
func clientOrderErrorBody(code, msg string) []byte {
	b, _ := json.Marshal(map[string]string{"error": msg, "code": code})
	return append(b, '\n')
}

// writeStored sends a stored or freshly rendered response. Error bodies that
// are JSON keep their JSON content type; other error bodies are plain text
// like http.Error; success bodies are JSON.
func writeStored(w http.ResponseWriter, status int, body []byte) {
	if status >= 400 && json.Valid(body) && len(body) > 0 && body[0] == '{' {
		w.Header().Set("Content-Type", "application/json")
	} else if status >= 400 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	w.Write(body)
}

// reserveClientOrder durably reserves (account, clientOrderId) with the
// request fingerprint before any matching. When the reservation is not
// claimed it returns the existing record, which the caller replays or refuses.
// A failed write returns 503 so the order is never matched in that case.
func reserveClientOrder(ctx context.Context, d submitDeps, o *models.Order, ex clientorder.Extras) (bool, clientorder.Record, int, error) {
	// A malformed ID fails before any reservation is read or written. Every
	// stored ID passed this same check, so no earlier record can share it:
	// the rejection is provable and carries CodeOrderRejected.
	if err := validateClientOrderID(o.ClientOrderID); err != nil {
		return false, clientorder.Record{}, http.StatusBadRequest, clientOrderError{CodeOrderRejected, err}
	}
	if d.reservations == nil {
		// Fail closed: a protected order must never match without a store.
		return false, clientorder.Record{}, http.StatusServiceUnavailable,
			fmt.Errorf("clientOrderId reservations are not configured; order not submitted")
	}
	fp, err := clientorder.Fingerprint(o, ex)
	if err != nil {
		// Not coded: a valid ID may already have an earlier record, so this is
		// not a provable rejection. The caller keeps its intent.
		return false, clientorder.Record{}, http.StatusBadRequest, err
	}
	claimed, prior, err := d.reservations.Reserve(ctx, o.AccountID, o.ClientOrderID, fp)
	if err != nil {
		// Reservation state is unknown, so the order is not matched.
		slog.Error("clientOrderId reservation failed; order not submitted", "account", o.AccountID, "clientOrderId", o.ClientOrderID, "err", err)
		return false, clientorder.Record{}, http.StatusServiceUnavailable, clientOrderError{CodeClientOrderPending, fmt.Errorf("could not reserve clientOrderId; order not submitted, retry with the same clientOrderId")}
	}
	if claimed {
		return true, clientorder.Record{}, http.StatusOK, nil
	}
	if prior.Fingerprint != fp {
		return false, prior, http.StatusConflict, clientOrderError{CodeClientOrderConflict, fmt.Errorf("clientOrderId %q was already used for a different order", o.ClientOrderID)}
	}
	if prior.State == clientorder.StatePending {
		return false, prior, http.StatusConflict, clientOrderError{CodeClientOrderPending, fmt.Errorf("order with clientOrderId %q is already being submitted or its outcome is unknown; not resubmitted", o.ClientOrderID)}
	}
	return false, prior, http.StatusOK, nil
}

// finishClientOrder records the outcome of a claimed reservation. If it cannot
// be written, the order has already been processed, so the reservation stays
// pending and is not released. Callers must not resubmit under the same ID.
func finishClientOrder(ctx context.Context, d submitDeps, o *models.Order, snap *models.Order, status int, perr error, body []byte) (int, error) {
	out := clientorder.Outcome{HTTPStatus: status, ResponseBody: body}
	if perr != nil {
		out.ErrorText = perr.Error()
	}
	if snap != nil {
		b, merr := json.Marshal(snap)
		if merr != nil {
			slog.Error("marshal order outcome", "err", merr)
		}
		out.OrderID = snap.ID
		out.OrderJSON = b
	}
	// The order is already processed. A client disconnect must not cancel the
	// write, or the reservation stays pending for a completed order. The write
	// is detached from the request and bounded by its own timeout.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if ferr := d.reservations.Finalize(fctx, o.AccountID, o.ClientOrderID, out); ferr != nil {
		slog.Error("clientOrderId outcome not recorded", "account", o.AccountID, "clientOrderId", o.ClientOrderID, "err", ferr)
		return http.StatusInternalServerError, fmt.Errorf("order processed but its clientOrderId outcome was not recorded; do not resubmit under a new ID")
	}
	return status, perr
}

// orderRenderer renders the POST /order response for order o. A failed
// submission returns its error text; a successful one returns OrderResponse.
func orderRenderer(o *models.Order) orderRender {
	return func(snap *models.Order, trades []*models.Trade, status int, err error) (int, []byte) {
		if err != nil {
			return status, errorBody(err)
		}
		filled := o.Filled
		respStatus := o.Status
		if snap != nil {
			filled = snap.Filled
			respStatus = snap.Status
		}
		b, merr := json.Marshal(OrderResponse{
			OrderID: o.ID, Status: string(respStatus), Filled: filled.String(),
			Trades: len(trades), TradeIDs: tradeIDs(trades),
		})
		if merr != nil {
			return http.StatusInternalServerError, []byte("marshal order response\n")
		}
		return http.StatusOK, append(b, '\n')
	}
}

// tradeIDs lists the IDs of trades in order, or nil when there are none.
func tradeIDs(trades []*models.Trade) []string {
	var ids []string
	for _, t := range trades {
		if t != nil {
			ids = append(ids, t.ID)
		}
	}
	return ids
}

// replayReservation returns the recorded outcome of a finished reservation
// for the legacy submitOrderPipeline path, which does not store a body.
// The caller has already checked the fingerprint and that it is not pending.
func replayReservation(o *models.Order, prior clientorder.Record) (*models.Order, []*models.Trade, int, error) {
	var snap *models.Order
	if len(prior.OrderJSON) > 0 {
		snap = &models.Order{}
		if err := json.Unmarshal(prior.OrderJSON, snap); err != nil {
			return nil, nil, http.StatusInternalServerError, fmt.Errorf("stored outcome for clientOrderId %q is unreadable: %w", o.ClientOrderID, err)
		}
	} else if prior.OrderID != "" {
		snap = &models.Order{ID: prior.OrderID, AccountID: o.AccountID, ClientOrderID: o.ClientOrderID}
	}
	var err error
	if prior.ErrorText != "" {
		err = errors.New(prior.ErrorText)
	}
	return snap, nil, prior.HTTPStatus, err
}

// clientOrderIDPattern limits client order IDs to 1-64 characters of letters,
// digits, '.', '_', ':' and '-'. The engine keeps the legacy '.' and ':' so
// IDs already stored remain reachable for retry and outcome lookup. The
// backend and frontend accept the narrower [A-Za-z0-9_-] set for new orders.
var clientOrderIDPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// validateClientOrderID accepts an empty ID (no dedupe) or a well-formed ID.
func validateClientOrderID(id string) error {
	if id == "" || clientOrderIDPattern.MatchString(id) {
		return nil
	}
	return fmt.Errorf("invalid clientOrderId: must be 1-64 characters of [A-Za-z0-9._:-]")
}

// checkLegacyFuturesBook refuses an assigned-away V1 order before claiming an
// order ID, writing a rejection event, or inspecting and changing V1 balances.
func (d submitDeps) checkLegacyFuturesBook(o *models.Order) error {
	if d.reg == nil || o == nil || o.Market != models.Futures {
		return nil
	}
	return d.reg.CheckLegacyBook(o.Symbol, o.Market)
}

func submitOrderPipelineUnchecked(ctx context.Context, d submitDeps, o *models.Order, slippageBps string) (*models.Order, []*models.Trade, int, error) {
	if err := d.checkLegacyFuturesBook(o); err != nil {
		return nil, nil, http.StatusServiceUnavailable, err
	}
	// Admission gate: an account whose settlement outcome is uncertain may not
	// reserve funds or match until reconciliation clears it. This runs before
	// any reservation, so nothing is locked for a blocked account.
	if d.futuresSettlement != nil && d.futuresSettlement.AccountBlocked(o.AccountID) {
		return rejectPipeline(d, o, "account blocked pending settlement reconciliation", http.StatusConflict, settlement.ErrAccountBlocked)
	}
	if holds.Held(o.AccountID) {
		return rejectPipeline(d, o, "account held: startup reconciliation could not prove its orders or reservations; an operator must resolve it", http.StatusConflict, errAccountHeld)
	}
	guard, guardErr := parseSpotMarketGuard(o, slippageBps)
	if guardErr != nil {
		return rejectPipeline(d, o, guardErr.Error(), http.StatusBadRequest, definiteRiskRefusal(o, guardErr))
	}
	// Market-order slippage protection: an optional slippageBps value caps
	// how far a market order may walk the book from the best opposite quote
	// at submission time. Without this, a market order against a thin book
	// can execute at an arbitrarily bad price (matchAggressively applies no
	// price limit to Market orders). Implemented here (rather than inside
	// the matching core) by converting the order to an equivalent
	// marketable LIMIT at the slippage-bounded price — this reuses the
	// existing, well-tested price-limited matching path instead of adding a
	// second code path.
	if o.Type == models.Market && slippageBps != "" {
		bps, berr := fixedpoint.FromString(slippageBps)
		if berr != nil || bps.IsNegative() || bps >= fixedpoint.FromInt64(10000) {
			return rejectPipeline(d, o, "invalid slippageBps", http.StatusBadRequest, fmt.Errorf("invalid slippageBps"))
		}
		eng, gerr := d.reg.Get(o.Symbol, o.Market)
		if gerr != nil {
			return rejectPipeline(d, o, gerr.Error(), http.StatusBadRequest, fmt.Errorf("invalid order: %w", gerr))
		}
		var refPrice fixedpoint.Fixed
		if o.IsBuy() {
			refPrice = eng.BestAsk()
		} else {
			refPrice = eng.BestBid()
		}
		tick := fixedpoint.Fixed(1)
		if cfg, cerr := d.symbolRegistry.Get(o.Symbol, o.Market); cerr == nil && cfg.TickSize.IsPositive() {
			tick = cfg.TickSize
		}
		limit, err := inwardSlippageLimit(refPrice, bps, tick, o.IsBuy())
		if err == nil && guard != nil {
			if guard.price%tick != 0 {
				err = errors.New("Spot price increment changed. Refresh the quote.")
			} else if refPrice > guard.price {
				err = errors.New("The best ask moved above your Spot price limit. Review the new quote.")
			} else {
				limit = fixedpoint.Min(limit, guard.price)
			}
		}
		if err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, definiteRiskRefusal(o, err))
		}
		o.Price, o.Type = limit, models.IOC // a bounded market order must not rest

	}

	// Reduce-only enforcement (futures only): reject an order that would
	// increase or flip the account's position instead of only shrinking it.
	// Reject invalid quantities at entry, then bind the order so matching
	// and settlement can recheck the same position while it is live.
	if o.Budget.IsPositive() {
		if err := prepareBudgetOrder(d, o); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, fmt.Errorf("invalid order: %w", err))
		}
	}
	if o.ReduceOnly && o.Market == models.Futures && !o.InternalLiquidation {
		pos := d.futuresSettlement.GetPosition(o.AccountID, o.Symbol)
		if err := checkReduceOnly(o, pos); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, fmt.Errorf("invalid order: %w", err))
		}
		o.ReduceOnlyGeneration = pos.ReduceOnlyGeneration()
		o.Leverage, o.MarginMode = pos.Leverage, pos.EffectiveMarginMode()
	}

	// Options AND combos are DISABLED (see markets.go's optionsEnabled for the
	// full context — same crypto-only launch decision as forex/commodities/
	// stocks). Rejected here, before any per-instrument lookup/engine-creation
	// work runs (validateAndPrepareOption/validateAndPrepareCombo would
	// otherwise happily create a live order book on demand for any
	// well-formed order — there's no static registration for options the way
	// currentMarkets provides for spot/futures, so this check is the only
	// thing standing between "seeding is off" and "orders still work
	// anyway"). The rejection is deliberately the same generic shape the mux
	// itself gives an unregistered symbol/market — not a "coming soon"
	// message — since that messaging is frontend-only now; the API doesn't
	// say anything about options being on a roadmap.
	if !optionsEnabled && (o.Market == models.Options || o.Market == models.ComboOptions) {
		notRegistered := fmt.Errorf("no engine registered for %s/%s", o.Symbol, o.Market)
		return rejectPipeline(d, o, notRegistered.Error(), http.StatusNotFound, notRegistered)
	}

	// Options require per-instrument validation and engine creation. Each
	// option contract (unique strike/expiry/type) gets its own order book so
	// different instruments never share a book.
	if o.Market == models.Options {
		if err := validateAndPrepareOption(ctx, d.pgPool, d.symbolRegistry, d.reg, d.mdSvc, o); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, fmt.Errorf("invalid option order: %w", err))
		}
	}

	// Combo (multi-leg spread) orders similarly need their own dedicated
	// order book — one per unique (buy leg, sell leg) pair — created lazily
	// on first use exactly like individual option contracts above.
	if o.Market == models.ComboOptions {
		if err := validateAndPrepareCombo(ctx, d.pgPool, d.reg, d.mdSvc, o); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, fmt.Errorf("invalid combo order: %w", err))
		}
	}

	// Every non-options market (SPOT/FUTURES) must already have a registered
	// order book — checked here, early and generically, rather than only
	// implicitly via whichever later step happens to call d.reg.Get() first
	// (a market order's slippage/reservation lookup, or a limit order not
	// hitting reg.Get() at all until the matching core itself does). Without
	// this, forex/commodity/stock symbols (currently DISABLED — see
	// markets.go's disabledMarkets, not currently in currentMarkets) fell
	// through to whatever generic error happened to fire first: a market
	// order got "no engine registered" wrapped as a 400 risk error, while a
	// funded account's limit order could reach much further into the
	// pipeline before failing. Checking registration up front, before any of
	// that, gives every disabled market — options above, and these below —
	// the exact same clean 404 "no engine registered for X/Y" regardless of
	// order type or account balance, with nothing in the response distinguishing
	// "genuinely never existed" from "disabled by policy".
	if o.Market != models.Options && o.Market != models.ComboOptions {
		if _, gerr := d.reg.Get(o.Symbol, o.Market); gerr != nil {
			return rejectPipeline(d, o, gerr.Error(), http.StatusNotFound, gerr)
		}
	}

	if o.Market == models.Futures && !o.ReduceOnly && !o.InternalLiquidation {
		if err := d.futuresSettlement.ResolveOpeningTerms(o); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, err)
		}
		o.FuturesHold = &models.FuturesOrderHold{FeeRate: d.futuresSettlement.MaxOrderFeeRate(o)}
	}
	if err := validateOrderConfig(d.symbolRegistry, o); err != nil {
		return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, fmt.Errorf("invalid order: %w", err))
	}
	if err := d.initSpotHold(o); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, settlement.ErrSpotFeesUnavailable) {
			status = http.StatusServiceUnavailable
		}
		return rejectPipeline(d, o, err.Error(), status, err)
	}
	if guard != nil {
		hold, safe := guardedSpotBuyHold(o)
		if !safe || hold > guard.spend {
			err := errors.New("The price or fee now exceeds your maximum Spot spend. Review the new quote.")
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, definiteRiskRefusal(o, err))
		}
	}
	if err := d.checker.Check(o); err != nil {
		rerr := fmt.Errorf("risk: %w", err)
		return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, definiteRiskRefusal(o, rerr))
	}

	// Reservation. Compute the worst-case margin/notional to reserve so that
	// settlement's debit (at actual fill prices) never exceeds the
	// reservation — which would either fail the debit (inconsistent ledger)
	// or leak permanently-locked funds.
	//
	//   Market orders:   best opposite quote (no own price).
	//   Stop-market orders (STOP with no limit Price): same worst-case
	//     estimate as Market — the order rests untriggered but will execute
	//     as a market order the instant it fires, so funds must be reserved
	//     now, not at trigger time (the account could spend the balance
	//     elsewhere in between otherwise).
	//   Futures sell limit: max(limit, bestBid) — margin scales with fill
	//     price, and the worst case for a short is filling at the best bid.
	//   Buy limits / spot: the limit price (a buyer never pays more).
	var resAsset string
	var resAmount fixedpoint.Fixed
	reservePrice := o.Price
	if o.Budget.IsPositive() {
		// A budget order reserves its whole budget, fee included, up front.
		// Matching spends at most this amount (margin plus taker fee per fill),
		// and releaseOverReservation returns whatever is left unspent.
		resAsset, resAmount = risk.BudgetAsset(o), o.Budget
	} else if o.Type == models.Market || (o.Type == models.Stop && !o.Price.IsPositive()) {
		eng, gerr := d.reg.Get(o.Symbol, o.Market)
		if gerr != nil {
			return rejectPipeline(d, o, gerr.Error(), http.StatusBadRequest, fmt.Errorf("risk: %w", gerr))
		}
		// Walk the book for this order's quantity instead of using a single
		// top-of-book price. Top-of-book alone understates the reservation
		// for any order whose quantity exceeds what's resting at that one
		// price level: settlement debits at the ACTUAL fill price(s), and a
		// multi-level market fill settles at a worse average price than
		// best-bid/best-ask, which can exceed a reservation sized off the
		// top level alone and fail settlement's locked-balance check with
		// "insufficient locked ..." — halting the whole symbol. Reproduced
		// live: a market order filling across several levels of a fast-
		// moving book (e.g. during rapid market-maker requoting) settled for
		// more than its top-of-book reservation covered.
		//
		// This narrows but does not eliminate the race — Depth is still a
		// snapshot taken before the order actually reaches the matching
		// goroutine, so the book can still move in that gap. It is a real,
		// large improvement (the dominant real-world cause was understating
		// a multi-level fill's cost, not sub-millisecond top-of-book drift)
		// without the risk of restructuring reservation to be atomic with
		// matching, which touches every order type and is out of scope here.
		reservePrice = worstCaseFillPrice(eng, o.IsBuy(), o.Quantity)
		if o.SpotHold != nil && o.IsBuy() && o.Type == models.Stop {
			// The trigger is a conservative cap if the book is empty. A gap
			// beyond this order's own lock must not consume another order.
			reservePrice = fixedpoint.Max(reservePrice, o.StopPrice)
		}
		resAsset, resAmount = risk.EstimatedRequired(o, reservePrice)
	} else if o.Market == models.Futures && o.Side == models.Sell {
		resAsset, resAmount = risk.RequiredFor(o)
		if eng, gerr := d.reg.Get(o.Symbol, o.Market); gerr == nil {
			if bestBid := eng.BestBid(); bestBid.GreaterThan(o.Price) {
				reservePrice = bestBid
				resAsset, resAmount = risk.EstimatedRequired(o, reservePrice)
			}
		}
	} else {
		resAsset, resAmount = risk.RequiredFor(o)
	}
	if o.SpotHold != nil && !resAmount.IsPositive() && o.Type != models.Market {
		return rejectPipeline(d, o, "invalid Spot reservation", http.StatusBadRequest, errors.New("invalid Spot reservation"))
	}
	if resAmount.IsPositive() {
		if err := d.ledger.Reserve(o.AccountID, o.Market, resAsset, resAmount); err != nil {
			return rejectPipeline(d, o, err.Error(), http.StatusBadRequest, definiteRiskRefusal(o, fmt.Errorf("risk: %w", err)))
		}
		// Mirror the reservation into Postgres synchronously: if the real
		// wallet doesn't have the funds (or Dex-Backend is unreachable), the
		// in-memory ledger and Postgres must not diverge, so roll back the
		// local reservation and reject the order.
		if d.backend.Enabled() {
			var err error
			if o.Market == models.Spot && o.Type == models.FOK {
				err = d.backend.LockSpotFOKReservation(ctx, o.AccountID, resAsset, backendclient.ToRawUnits(resAmount), o.ID)
			} else {
				err = d.backend.LockMarketIdempotent(ctx, o.AccountID, string(o.Market), resAsset, backendclient.ToRawUnits(resAmount), o.ID)
			}
			if err != nil {
				d.ledger.Release(o.AccountID, o.Market, resAsset, resAmount)
				return rejectPipeline(d, o, "balance lock failed: "+err.Error(), http.StatusBadRequest, fmt.Errorf("risk: balance lock failed: %w", err))
			}
		}
	}

	if o.SpotHold != nil {
		o.SpotHold.Price, o.SpotHold.Remaining = reservePrice, resAmount
	}
	if o.FuturesHold != nil {
		o.FuturesHold.Price, o.FuturesHold.Remaining = reservePrice, resAmount
	} else if o.Market == models.Futures && o.Type == models.FOK {
		o.FOKReservationAsset, o.FOKReservation = resAsset, resAmount
	}

	// Keep every non-journaled terminal Spot FOK release order scoped too.
	// Other order types keep their established pending-sync protocol.
	queueRelease := func(order *models.Order, amount fixedpoint.Fixed, suffix string) {
		key := order.ID + suffix
		raw := backendclient.ToRawUnits(amount)
		job := backendclient.PendingSync{Op: "unlock", AccountID: order.AccountID, Market: string(order.Market), Asset: resAsset, Amount: raw, IdempotencyKey: key}
		if order.Market == models.Spot && order.Type == models.FOK {
			job.Op, job.Category = "spotFOKUnlock", order.ID
			backendclient.Async(job, func(ctx context.Context) error {
				return d.backend.ReleaseSpotFOKReservation(ctx, order.AccountID, resAsset, raw, order.ID, key)
			})
			return
		}
		backendclient.Async(job, func(ctx context.Context) error {
			return d.backend.UnlockMarketIdempotent(ctx, order.AccountID, string(order.Market), resAsset, raw, key)
		})
	}

	// releaseOverReservation releases the difference between what was
	// reserved (at the worst-case price) and what settlement actually
	// debited (at fill prices), minus the reservation still needed for any
	// resting remainder (at the limit price, since a resting maker fills at
	// its own price). This fixes the price-improvement leak for limit
	// orders and generalises the market-order release to all types.
	releaseOverReservation := func(trades []*models.Trade, snap *models.Order) {
		if snap == nil {
			return
		}
		resting := snap.Status == models.StatusOpen || snap.Status == models.StatusPartiallyFilled
		var amount fixedpoint.Fixed
		if snap.SpotHold != nil {
			if !resting {
				amount = snap.SpotHold.Remaining
			}
		} else if snap.FuturesHold != nil {
			// Each accepted fill already consumed/released its own
			// allocation. Only the recorded unspent hold can be released.
			if !resting {
				amount = snap.FuturesHold.Remaining
			}
		} else {
			restingReserved := fixedpoint.Zero
			if resting {
				_, restingReserved = risk.ReleaseAmountFor(snap)
			}
			amount = resAmount.Sub(risk.FilledDebit(snap, trades)).Sub(restingReserved)
		}
		if amount.IsPositive() {
			d.ledger.Release(snap.AccountID, snap.Market, resAsset, amount)
			if d.backend.Enabled() && !snap.FOKReleaseJournaled {
				queueRelease(snap, amount, ":release")
			}
		}
	}

	// Re-check and top up the reservation for a market order immediately
	// before it reaches matching. The reservation above was computed from a
	// Depth() snapshot, then went through a synchronous HTTP round-trip to
	// Dex-Backend (LockIdempotent) that can take hundreds of milliseconds
	// against the real cloud-hosted DB this stack uses — during which the
	// book can genuinely move (e.g. a market maker replacing its ladder),
	// so the price this order actually matches at can end up worse than
	// what was reserved for. Root-caused with diagnostic logging after
	// three prior fix attempts (each addressing a plausible but wrong
	// mechanism) failed live re-testing: a real trade was reserved at
	// est.price=2.00 but settled at fill price=2.10 because the market
	// maker's ladder replaced twice during the ~340ms LockIdempotent call.
	//
	// This re-check happens with NO network call in between it and
	// SubmitSnapshot below — both go through the same engine goroutine's
	// serialized request channel — so the remaining staleness window
	// shrinks from "one HTTP round-trip" (hundreds of ms) to "however long
	// it takes another request already queued ahead of this one on the
	// engine's single channel to run" (microseconds). It does not
	// eliminate the window in principle, but it removes the dominant, real
	// cause confirmed above.
	if !o.Budget.IsPositive() && (o.Type == models.Market || (o.Type == models.Stop && !o.Price.IsPositive())) && resAmount.IsPositive() {
		if eng, gerr := d.reg.Get(o.Symbol, o.Market); gerr == nil {
			recheckPrice := worstCaseFillPrice(eng, o.IsBuy(), o.RemainingQty())
			_, recheckAmount := risk.EstimatedRequired(o, recheckPrice)
			if shortfall := recheckAmount.Sub(resAmount); shortfall.IsPositive() {
				if err := d.ledger.Reserve(o.AccountID, o.Market, resAsset, shortfall); err == nil {
					topUpOK := true
					if d.backend.Enabled() {
						if err := d.backend.LockMarketIdempotent(ctx, o.AccountID, string(o.Market), resAsset, backendclient.ToRawUnits(shortfall), o.ID+":topup"); err != nil {
							d.ledger.Release(o.AccountID, o.Market, resAsset, shortfall)
							topUpOK = false
						}
					}
					if topUpOK {
						resAmount = resAmount.Add(shortfall)
						if o.SpotHold != nil {
							o.SpotHold.Price, o.SpotHold.Remaining = recheckPrice, resAmount
						}
						if o.FuturesHold != nil {
							o.FuturesHold.Price = recheckPrice
							o.FuturesHold.Remaining = resAmount
						}
					}
				}
				// A failed top-up (insufficient balance, or the backend
				// call itself failing) is deliberately NOT a hard reject
				// here: the original reservation is still valid and the
				// order proceeds on it. Settlement may still fail if the
				// book moved even further in the brief remaining window,
				// which correctly halts the symbol per the existing
				// settlement-failure safety behavior — this re-check
				// closes the dominant real cause without introducing a new
				// way for a legitimately-affordable order to be rejected.
			}
		}
	}

	trades, snap, err := d.reg.SubmitSnapshot(o)
	if err != nil {
		if errors.Is(err, settlement.ErrSpotUnproven) {
			// The transaction may have consumed this order's reservation. Only
			// startup replay and backfill can distinguish this from an unused hold.
			return nil, trades, http.StatusInternalServerError, err
		}
		if errors.Is(err, orderbook.ErrSettlementFailed) {
			// Earlier fills in this order may have settled. Release only the
			// reservation those fills did not use. The order is cancelled and
			// does not rest, so no resting reservation is kept. The caller
			// gets an error, never a success response.
			releaseOverReservation(trades, snap)
			return nil, trades, http.StatusInternalServerError, err
		}
		// A rejected Spot FOK has no fills, but its exact wallet hold was
		// already taken. Persist its cleanup before sending any unlock so
		// a kill before the wallet receives it does not strand the hold.
		if o.Market == models.Spot && o.Type == models.FOK && errors.Is(err, orderbook.ErrFOKNotFilled) &&
			len(trades) == 0 && resAmount.IsPositive() && d.backend.Enabled() {
			if d.futuresSettlement == nil {
				return nil, nil, http.StatusServiceUnavailable, errors.New("Spot FOK wallet cleanup requires a settlement journal")
			}
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			finish, cleanupErr := d.futuresSettlement.PrepareSpotFOKRejectUnlock(cleanupCtx, snap, resAsset, resAmount)
			cancel()
			if cleanupErr != nil {
				d.futuresSettlement.HoldSpotWalletUntilRestart(o.AccountID)
				slog.Error("Spot FOK cleanup intent was not proven; account held", "order", o.ID, "err", cleanupErr)
				return nil, nil, http.StatusServiceUnavailable, errors.New("Spot FOK was rejected; wallet release needs reconciliation")
			}
			d.ledger.Release(o.AccountID, o.Market, resAsset, resAmount)
			finish()
			return nil, nil, http.StatusBadRequest, err
		}
		// Nothing filled in the other rejection paths (halt,
		// post-only-cross, invalid order) — release the full reservation.
		if resAmount.IsPositive() {
			d.ledger.Release(o.AccountID, o.Market, resAsset, resAmount)
			if d.backend.Enabled() {
				queueRelease(o, resAmount, ":reject-unlock")
			}
		}
		return nil, nil, http.StatusBadRequest, err
	}
	// Release any unused reservation after settlement (price improvement on
	// the filled portion + unfilled remainder for market/IOC orders).
	releaseOverReservation(trades, snap)
	return snap, trades, http.StatusOK, nil
}
