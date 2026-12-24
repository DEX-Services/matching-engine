// Package matching wraps the single-threaded order book (Phase 1) with a
// goroutine-per-symbol concurrency model. All order book operations happen
// inside the engine's private goroutine; no mutex is ever held on the book.
package matching

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

// ── Request types ─────────────────────────────────────────────────────────────

type reqKind uint8

const (
	reqSubmit reqKind = iota
	reqCancel
	reqModify
	reqAmendPassive
	reqAllOrders
	reqOrderByID
	reqDepth
	reqReplaceAccountOrders
	reqCheckMarkPriceTriggers
	reqRestore
	reqProtection
	reqSpotBudgetPreview
	reqV2OwnedLimitPreview
	reqV2VerifyRestoredProjection
)

// StateCollector receives, from the engine goroutine, every resting-order
// change and trade ID produced by a request. Collect only queues them in
// memory; a separate flush makes them durable (see internal/statestore).
type StateCollector interface {
	Collect(symbol string, market models.MarketType, orders []orderbook.OrderState, tradeIDs []string)
}

// SetStateCollector installs the collector. Safe to call while running.
func (e *Engine) SetStateCollector(c StateCollector) { e.collector.Store(&c) }

// Restore puts previously resting orders back on this engine's empty book. It
// runs on the engine goroutine, before the symbol accepts any order.
func (e *Engine) Restore(orders []*models.Order) error {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqRestore, orders: orders, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.err
}

func (e *Engine) collectState(trades []*models.Trade) {
	p := e.collector.Load()
	if p == nil {
		return
	}
	states := e.book.DrainDirty()
	if len(states) == 0 && len(trades) == 0 {
		return
	}
	ids := make([]string, 0, len(trades))
	for _, t := range trades {
		ids = append(ids, t.ID)
	}
	(*p).Collect(e.symbol, e.market, states, ids)
}

type request struct {
	kind         reqKind
	order        *models.Order    // reqSubmit
	orderID      string           // reqCancel / reqModify
	newPrice     fixedpoint.Fixed // reqModify
	newQty       fixedpoint.Fixed // reqModify
	levels       int              // reqDepth
	account      string           // reqReplaceAccountOrders
	orders       []*models.Order  // reqReplaceAccountOrders
	snapshot     bool             // reqSubmit: also populate result.orderSnapshot
	v2BestOnly   bool             // reqV2OwnedLimitPreview: only observe best opposing level
	markPrice    fixedpoint.Fixed // reqCheckMarkPriceTriggers
	confirmSpot  func([]*models.Order) error
	amend        orderbook.PassiveAmend
	confirmAmend func(*models.Order, *models.Order) error
	resultCh     chan<- result
}

type result struct {
	spotBudgetPreview   orderbook.SpotBudgetPreview
	v2OwnedLimitPreview orderbook.V2OwnedLimitPreview

	order         *models.Order
	orderSnapshot *models.Order
	orders        []*models.Order
	accepted      []*models.Order
	trades        []*models.Trade
	protection    []ProtectionOutcome
	err           error
	found         bool
	bids          []orderbook.LevelSnapshot
	asks          []orderbook.LevelSnapshot
	bestBid       fixedpoint.Fixed
	bestAsk       fixedpoint.Fixed
}

// ReleaseFunc returns an order's reserved funds to the risk ledger. Invoked
// for resting orders removed by user or automatic cancellation.
type ReleaseFunc func(order *models.Order)

// resultChanPool recycles the buffered `chan result` every blocking public
// method (Submit/Cancel/Modify/Depth/...) needs to wait for its reply. See
// PERFORMANCE-CODE-REVIEW-FINDINGS.md item #3: at high order rates this was
// a fresh channel (plus its own runtime bookkeeping) allocated and thrown
// away per call, purely to synchronize with the engine goroutine's single
// reply. A channel is safe to reuse once fully drained, which acquireResultCh/
// releaseResultCh below guarantee: every caller reads exactly one value
// before returning it to the pool, so it's always empty (and therefore safe
// to hand to the next borrower) at release time.
var resultChanPool = sync.Pool{
	New: func() any { return make(chan result, 1) },
}

func acquireResultCh() chan result {
	return resultChanPool.Get().(chan result)
}

// releaseResultCh returns ch to the pool. Callers must have already received
// the one value the engine goroutine sends on it (every request path here
// does: `r := <-ch` always precedes this call) — returning a channel that
// might still receive a late value would let a future borrower observe a
// stale reply meant for someone else.
func releaseResultCh(ch chan result) {
	resultChanPool.Put(ch)
}

// ── Interfaces ────────────────────────────────────────────────────────────────

// EventPublisher receives outbound events. Satisfied by events.Bus, which
// applies backpressure (blocks) rather than dropping events.
type EventPublisher interface {
	Publish(e *models.Event)
}

// SettlementHandler is invoked after each trade, before the trade event is
// published. Concrete implementations live in internal/settlement (Phase 6).
type SettlementHandler interface {
	Settle(trade *models.Trade) error
}

// NoopSettlement is the default until Phase 6 provides real handlers.
type NoopSettlement struct{}

func (NoopSettlement) Settle(_ *models.Trade) error { return nil }

// BatchSettlementHandler is implemented by handlers that can settle several
// trades as one all-or-nothing unit. FOK orders that need several fills
// require it; SettleBatch returns the index of the failing trade.
type BatchSettlementHandler interface {
	SettleBatch(trades []*models.Trade) (int, error)
}

// ReduceOnlySizer is implemented by futures settlement. Its answer is
// advisory; the same condition is validated again during settlement.
type ReduceOnlySizer interface {
	ReduceOnlyCapacity(*models.Order) (fixedpoint.Fixed, string)
}

// ── Engine ────────────────────────────────────────────────────────────────────

const inputBufSize = 4096

// Engine is a single-symbol, single-goroutine matching engine.
// The book, order index, and sequence counter are all owned exclusively by
// the engine's goroutine — no external locking is required.
type Engine struct {
	symbol string
	market models.MarketType
	book   *orderbook.Book

	inputCh chan request
	// seq is a per-symbol monotonic event sequence number. It MUST be
	// initialized (via NewEngine's startSeq) to the highest sequence_number
	// already persisted in Postgres for this symbol, not left at zero — see
	// internal/persistence/writer.go's applyEvent(), which uses (symbol,
	// sequence_number) as its idempotency/dedupe key (`ON CONFLICT (symbol,
	// sequence_number) DO NOTHING RETURNING true`, backed by the
	// events_symbol_seq unique index). A zero-valued seq after a restart
	// would reissue sequence numbers already claimed by pre-restart events
	// for the same symbol; the writer would then treat the new event as
	// "already persisted by a previous writer" and silently drop its
	// order/trade rows — no error, no log line, and the affected order
	// permanently vanishes from order_history/fills even though matching
	// and balance settlement are completely unaffected (history-only, but a
	// real incident: see SEQUENCE-RESET-HISTORY-LOSS-BUG.md at the
	// workspace root for the postmortem this fixed). Restoration happens in
	// cmd/engine/main.go via matching.SeqLookup, backed by
	// `SELECT COALESCE(MAX(sequence_number), 0) FROM events WHERE symbol = $1`.
	seq       atomic.Uint64
	halted    atomic.Bool
	collector atomic.Pointer[StateCollector]

	pub                    EventPublisher
	settlement             SettlementHandler
	release                ReleaseFunc
	placingProtectionGroup string // only accessed by the matching goroutine

	// onAutoHalt, if set, is invoked whenever this engine halts itself (e.g.
	// on a settlement failure, see the reqSubmit case below) so the admin
	// halt registry (cmd/engine/main.go's haltReg) learns about the halt.
	// Without this, engine.halted could flip true with zero record in
	// haltReg: /admin/halted would report nothing halted while every order
	// on the symbol kept rejecting with "is halted" — a real incident found
	// while triaging test failures that traced back to exactly this gap.
	onAutoHalt func(reason, note string)

	stopOnce sync.Once
	stopCh   chan struct{}
	done     chan struct{}
}

// NewEngine creates and immediately starts a matching engine goroutine.
// release may be nil (defaults to a no-op). startSeq is the first sequence
// number this engine's events will be numbered from — see Engine.seq's doc
// comment for why this must be the highest sequence_number already
// persisted for this symbol (0 for a symbol with no persisted history yet,
// e.g. Postgres disabled locally or a genuinely new symbol).
func NewEngine(symbol string, market models.MarketType, pub EventPublisher, sh SettlementHandler, release ReleaseFunc, startSeq uint64) *Engine {
	if sh == nil {
		sh = NoopSettlement{}
	}
	if release == nil {
		release = func(*models.Order) {}
	}
	e := &Engine{
		symbol:     symbol,
		market:     market,
		book:       orderbook.New(symbol, market),
		inputCh:    make(chan request, inputBufSize),
		pub:        pub,
		settlement: sh,
		release:    release,
		stopCh:     make(chan struct{}),
		done:       make(chan struct{}),
	}
	e.seq.Store(startSeq)
	e.book.SetFillGate(sh.Settle)
	if ps, ok := sh.(ReduceOnlySizer); ok && market == models.Futures {
		e.book.SetReduceOnlyCapacity(ps.ReduceOnlyCapacity)
	}
	if bs, ok := sh.(BatchSettlementHandler); ok {
		e.book.SetBatchGate(bs.SettleBatch)
	}
	go e.run()
	return e
}

// ── Public API ────────────────────────────────────────────────────────────────

// Submit sends an order to the engine goroutine and blocks until it is
// processed. The order argument is mutated in place by the engine goroutine
// (status/filled/etc.) and, if it rests on the book, may be mutated further
// by later matches from other goroutines after Submit returns — callers
// that retain the passed-in pointer and read its fields after Submit
// returns are racing the engine goroutine. Use SubmitSnapshot for a safe
// point-in-time copy instead.
func (e *Engine) Submit(order *models.Order) ([]*models.Trade, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqSubmit, order: order, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.trades, r.err
}

// SubmitSnapshot behaves like Submit but also returns a copy of the order's
// state immediately after processing, safe to read without racing later
// mutation of the resting order by other goroutines. The copy is taken
// inside the engine goroutine before the result is sent, so it cannot race
// a subsequent request that mutates the same underlying order.
func (e *Engine) SubmitSnapshot(order *models.Order) ([]*models.Trade, *models.Order, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqSubmit, order: order, snapshot: true, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.trades, r.orderSnapshot, r.err
}

// Cancel cancels a resting order. Blocks until processed.
func (e *Engine) Cancel(orderID string) (*models.Order, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqCancel, orderID: orderID, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.order, r.err
}

// Modify replaces price/qty on a resting order (cancel-and-replace).
func (e *Engine) Modify(orderID string, newPrice, newQty fixedpoint.Fixed) (*models.Order, []*models.Trade, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqModify, orderID: orderID, newPrice: newPrice, newQty: newQty, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.order, r.trades, r.err
}

// AmendPassive serializes validation, reservation and the same-ID mutation
// with fills and cancels on this symbol.
func (e *Engine) AmendPassive(a orderbook.PassiveAmend, confirm func(*models.Order, *models.Order) error) (*models.Order, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqAmendPassive, amend: a, confirmAmend: confirm, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.order, r.err
}

// CheckMarkPriceTriggers evaluates every resting stop order (this is how
// futures TP/SL legs rest on the book, alongside manually-placed stops)
// against markPrice, activating any whose trigger level has been crossed —
// see reqCheckMarkPriceTriggers's doc comment in handle() for the gap this
// closes (stop triggering used to depend entirely on an actual trade
// printing at the trigger level). Safe to call frequently/periodically; a
// no-op when nothing is triggered. Blocks until processed by the engine
// goroutine, consistent with Submit/Cancel/Modify.
func (e *Engine) CheckMarkPriceTriggers(markPrice fixedpoint.Fixed) []*models.Trade {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqCheckMarkPriceTriggers, markPrice: markPrice, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.trades
}

// PreviewSpotBudgetBuy walks the same serialized order book as execution.
func (e *Engine) PreviewSpotBudgetBuy(order *models.Order) (orderbook.SpotBudgetPreview, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqSpotBudgetPreview, order: order, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.spotBudgetPreview, r.err
}

// V2OwnedLimitFillCount inspects the actual owned Book on the engine
// goroutine, without matching or changing state. Only the private owned-lane
// caller may rely on the result while holding exclusive mutation ownership.
func (e *Engine) V2OwnedLimitFillCount(order *models.Order) (int, error) {
	p, err := e.V2OwnedLimitPreview(order)
	return len(p.Fills), err
}

// V2OwnedLimitPreview returns only the value-only ordered maker observations;
// canonical funding, versions and authority remain independent requirements.
func (e *Engine) V2OwnedLimitPreview(order *models.Order) (orderbook.V2OwnedLimitPreview, error) {
	return e.v2OwnedLimitPreview(order, false)
}

func (e *Engine) V2OwnedPostOnlyPreview(order *models.Order) (orderbook.V2OwnedLimitPreview, error) {
	return e.v2OwnedLimitPreview(order, true)
}

func (e *Engine) v2OwnedLimitPreview(order *models.Order, bestOnly bool) (orderbook.V2OwnedLimitPreview, error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqV2OwnedLimitPreview, order: order, v2BestOnly: bestOnly, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.v2OwnedLimitPreview, r.err
}

// VerifyV2OwnedRestoredProjection checks the actual private Book after
// restoring independently approved rows, without a new execution or event.
func (e *Engine) VerifyV2OwnedRestoredProjection(expected []*models.Order) error {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqV2VerifyRestoredProjection, orders: expected, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.err
}

// AllOrders returns every resting order in this engine's book. Blocks until
// processed by the engine goroutine, consistent with Submit/Cancel/Modify.
func (e *Engine) AllOrders() []*models.Order {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqAllOrders, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.orders
}

// ReplaceAccountOrders removes every resting order owned by account and
// installs orders as one command on the symbol goroutine.  Readers cannot
// observe the transient empty book because Depth/AllOrders are queued behind
// this command.  Events are emitted only after the complete replacement has
// been applied.
func (e *Engine) ReplaceAccountOrders(account string, orders []*models.Order) (removed, accepted []*models.Order, err error) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqReplaceAccountOrders, account: account, orders: orders, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.orders, r.accepted, r.err
}

// ReplaceSpotLadder serializes admission with matching. confirm must not
// call back into this engine; it receives a snapshot of the old desk orders.
func (e *Engine) ReplaceSpotLadder(account string, orders []*models.Order, confirm func([]*models.Order) error) (removed, accepted []*models.Order, err error) {
	if e.market != models.Spot || confirm == nil {
		return nil, nil, fmt.Errorf("missing Spot ladder admission")
	}
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqReplaceAccountOrders, account: account, orders: orders, confirmSpot: confirm, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.orders, r.accepted, r.err
}

// OrderByID returns a copy of a resting order by ID and whether it was found in
// the live book. A terminal order (FILLED/CANCELLED) has already been removed
// from the book, so found=false means "not currently resting" — callers must
// consult the durable Postgres record to distinguish a fill from a cancel.
func (e *Engine) OrderByID(orderID string) (*models.Order, bool) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqOrderByID, orderID: orderID, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.order, r.found
}

// Halt stops the engine from accepting new orders (symbol-wide circuit breaker, Phase 7).
func (e *Engine) Halt() { e.halted.Store(true) }

// Resume re-enables the engine after a halt.
func (e *Engine) Resume() { e.halted.Store(false) }

// IsHalted reports whether the engine is currently halted.
func (e *Engine) IsHalted() bool { return e.halted.Load() }

// SetOnAutoHalt registers a callback invoked whenever this engine halts
// itself (as opposed to being halted via Halt() by an operator through the
// admin registry). See onAutoHalt's doc comment for why this exists.
func (e *Engine) SetOnAutoHalt(fn func(reason, note string)) { e.onAutoHalt = fn }

// Stop shuts down the engine goroutine and waits for it to exit.
func (e *Engine) Stop() {
	e.stopOnce.Do(func() { close(e.stopCh) })
	<-e.done
}

// BestBid returns the current best bid price. Routed through the engine
// goroutine so it never races with concurrent book mutation.
func (e *Engine) BestBid() fixedpoint.Fixed {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqDepth, levels: 0, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.bestBid
}

// BestAsk returns the current best ask price. Routed through the engine
// goroutine so it never races with concurrent book mutation.
func (e *Engine) BestAsk() fixedpoint.Fixed {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqDepth, levels: 0, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.bestAsk
}

// Depth returns up to `levels` price levels for each side as immutable
// snapshots. Routed through the engine goroutine so it never races with
// concurrent book mutation.
func (e *Engine) Depth(levels int) (bids, asks []orderbook.LevelSnapshot) {
	ch := acquireResultCh()
	e.inputCh <- request{kind: reqDepth, levels: levels, resultCh: ch}
	r := <-ch
	releaseResultCh(ch)
	return r.bids, r.asks
}

// ── Internal goroutine ────────────────────────────────────────────────────────

func (e *Engine) run() {
	defer close(e.done)
	for {
		select {
		case req := <-e.inputCh:
			e.handle(req)
		case <-e.stopCh:
			// Drain any buffered requests so their callers don't block
			// forever on resultCh; respond with a shutdown error.
			e.drain()
			return
		}
	}
}

// drain empties the input channel, replying to each pending request with a
// shutdown error so callers waiting on Submit/Cancel/Depth return promptly.
func (e *Engine) drain() {
	for {
		select {
		case req := <-e.inputCh:
			res := result{err: fmt.Errorf("engine %s/%s stopped", e.symbol, e.market)}
			if req.kind == reqSubmit && req.snapshot {
				res.orderSnapshot = req.order.Copy()
			}
			req.resultCh <- res
		default:
			return
		}
	}
}

func (e *Engine) handle(req request) {
	var res result
	// A failed Spot wallet acknowledgement may have consumed a maker lock.
	// Do not let a cancellation or replacement unlock it a second time.
	if guard, ok := e.settlement.(interface{ SpotAccountHeld(string) bool }); ok {
		account := ""
		switch req.kind {
		case reqCancel, reqModify:
			if o, found := e.book.OrderByID(req.orderID); found {
				account = o.AccountID
			}
		case reqAmendPassive:
			account = req.amend.Account
		case reqReplaceAccountOrders:
			account = req.account
		}
		if account != "" && guard.SpotAccountHeld(account) {
			req.resultCh <- result{err: fmt.Errorf("account held pending Spot wallet reconciliation")}
			return
		}
	}
	switch req.kind {
	case reqSubmit:
		if e.halted.Load() {
			req.order.Status = models.StatusRejected
			req.order.RejectReason = fmt.Sprintf("symbol %s/%s is halted", e.symbol, e.market)
			res.err = fmt.Errorf("symbol %s/%s is halted", e.symbol, e.market)
			res.order = req.order
			if req.snapshot {
				res.orderSnapshot = req.order.Copy()
			}
		} else {
			trades, cancelled, err := e.book.Submit(req.order)
			res.trades = trades
			res.err = err
			res.order = req.order
			if req.snapshot {
				res.orderSnapshot = req.order.Copy()
			}
			var sf *orderbook.SettlementFailedError
			if err == nil {
				e.postProcessAndCancel(req.order, trades, cancelled, nil)
			} else if errors.As(err, &sf) {
				// Earlier fills settled and are published. The refused fill and
				// any later fills were never applied.
				e.postProcessAndCancel(req.order, trades, cancelled, sf)
			} else if errors.Is(err, orderbook.ErrFOKNotFilled) {
				e.publishEvent(models.EventOrderCancelled, req.order, nil)
			} else {
				e.publishEvent(models.EventOrderRejected, req.order, nil)
			}
		}

	case reqCancel:
		order, err := e.book.Cancel(req.orderID)
		res.order = order
		res.err = err
		if err == nil {
			// Fixed 2026-09-15: release used to happen in the HTTP handler
			// (cmd/engine/main.go's /cancel), as a SEPARATE round-trip into
			// this same single-threaded engine goroutine after this one
			// (OrderByID to check existence, then this reqCancel to remove
			// it, then a THIRD, out-of-band call to checker.Release). Between
			// those round-trips, arbitrary other requests for this symbol
			// could be processed — a genuine check-then-act race, not a
			// hypothetical one, found investigating a live incident where a
			// resting SPOT order vanished from the book (no fill, no log)
			// while its reservation stayed locked forever. Cancelling here,
			// in the same atomic step that removes the order from the book
			// (this whole switch runs on one goroutine per symbol, exactly
			// like postProcessAndCancel's e.release(c) call for STP-cancelled
			// orders above), makes "removed from book" and "funds released"
			// the same indivisible action instead of two separate ones with
			// a gap between them where a dropped connection, a retry racing
			// itself, or any other interleaved request could leave the
			// reservation stranded with no order left to release it against.
			e.release(order)
			e.publishEvent(models.EventOrderCancelled, order, nil)
		}

	case reqModify:
		order, trades, cancelled, err := e.book.Modify(req.orderID, req.newPrice, req.newQty)
		res.order = order
		res.trades = trades
		res.err = err
		if err == nil {
			e.postProcessAndCancel(order, trades, cancelled, nil)
		} else {
			var sf *orderbook.SettlementFailedError
			if errors.As(err, &sf) {
				e.postProcessAndCancel(order, trades, cancelled, sf)
			}
		}

	case reqAmendPassive:
		if e.halted.Load() {
			res.err = orderbook.ErrBookHalted
			break
		}
		var changed bool
		res.order, changed, res.err = e.book.AmendPassive(req.amend, req.confirmAmend)
		if changed {
			e.publishEvent(models.EventOrderAmended, res.order, nil)
		}

	case reqCheckMarkPriceTriggers:
		if e.halted.Load() {
			break
		}
		// Added 2026-09-16: closes a real gap in TP/SL protection.
		// processStopTriggers (invoked automatically on every reqSubmit) only
		// re-evaluates resting stop orders against the book's own last trade
		// price — a real trade has to print at the trigger level. Liquidation
		// has always instead watched the continuous mark price on a timer;
		// TP/SL stop-loss legs (internal/attached's BuildLegOrder) had no
		// equivalent, so a mark price drifting past a user's SL level in a
		// quiet book would not fire it until the next real trade. Publish
		// both the activated stops and the maker outcomes of any fills.
		trades, cancelled := e.book.CheckMarkPriceTriggers(req.markPrice)
		res.trades = trades
		e.publishBookEvents(trades, cancelled)
		e.haltOnSettlementFailure(e.book.FillFailure())
		e.publishActivated(trades, "")
		for _, c := range cancelled {
			e.release(c)
		}

	case reqSpotBudgetPreview:
		if e.halted.Load() {
			res.err = fmt.Errorf("symbol %s/%s is halted", e.symbol, e.market)
		} else {
			res.spotBudgetPreview, res.err = e.book.PreviewSpotBudgetBuy(req.order)
		}

	case reqV2OwnedLimitPreview:
		if e.halted.Load() {
			res.err = orderbook.ErrV2OwnedMirrorScope
		} else if req.v2BestOnly {
			res.v2OwnedLimitPreview, res.err = e.book.V2OwnedPostOnlyPreview(req.order)
		} else {
			res.v2OwnedLimitPreview, res.err = e.book.V2OwnedLimitPreview(req.order)
		}

	case reqV2VerifyRestoredProjection:
		if e.halted.Load() {
			res.err = orderbook.ErrV2OwnedMirrorScope
		} else {
			res.err = e.book.VerifyV2OwnedRestoredProjection(req.orders)
		}

	case reqAllOrders:
		res.orders = e.book.AllOrders()

	case reqOrderByID:
		order, ok := e.book.OrderByID(req.orderID)
		res.order = order
		res.found = ok

	case reqDepth:
		res.bids, res.asks = e.book.Depth(req.levels)
		res.bestBid = e.book.BestBid()
		res.bestAsk = e.book.BestAsk()

	case reqReplaceAccountOrders:
		if e.halted.Load() {
			res.err = fmt.Errorf("symbol %s/%s is halted", e.symbol, e.market)
			break
		}
		if req.confirmSpot != nil {
			res.orders, res.accepted, res.err = e.book.ReplaceSpotLadder(req.account, req.orders, req.confirmSpot)
			if res.err == nil {
				for _, o := range res.orders {
					e.publishEvent(models.EventOrderCancelled, o, nil)
				}
				for _, o := range res.accepted {
					e.publishEvent(models.EventOrderOpen, o, nil)
				}
			}
			break
		}
		// Validate the complete target before touching the current ladder. The
		// MM endpoint performs risk/config checks; this guards accidental
		// cross-symbol/account requests at the matching boundary.
		for _, o := range req.orders {
			if o == nil || o.AccountID != req.account || o.Symbol != e.symbol || o.Market != e.market || !o.Price.IsPositive() || !o.Quantity.IsPositive() {
				res.err = fmt.Errorf("invalid replacement order")
				break
			}
		}
		if res.err != nil {
			break
		}
		for _, o := range e.book.AllOrders() {
			if o.AccountID != req.account {
				continue
			}
			cancelled, err := e.book.Cancel(o.ID)
			if err != nil {
				res.err = err
				break
			}
			res.orders = append(res.orders, cancelled)
		}
		if res.err != nil {
			break
		}
		for _, o := range req.orders {
			trades, cancelled, err := e.book.Submit(o)
			if err != nil {
				var sf *orderbook.SettlementFailedError
				if errors.As(err, &sf) {
					e.postProcessAndCancel(o, trades, cancelled, sf)
				}
				res.err = err
				break
			}
			// MM quotes are non-crossing by construction. Treat a crossing or
			// self-trade cancellation as a failed replacement rather than
			// exposing a partial ladder.
			if len(trades) != 0 || len(cancelled) != 0 || o.Status != models.StatusOpen {
				res.err = fmt.Errorf("replacement quote did not rest")
				break
			}
			res.accepted = append(res.accepted, o.Copy())
		}
		if res.err != nil {
			// The endpoint only sends passive, prevalidated ladders. This path
			// is defensive; remove any partially installed target before return.
			for _, o := range res.accepted {
				_, _ = e.book.Cancel(o.ID)
			}
			res.accepted = nil
			break
		}
		// Publish after the complete book state is installed. Consumers that
		// fetch depth in response see the full new ladder, never a side-by-side
		// cancel/place transition.
		for _, o := range res.orders {
			e.publishEvent(models.EventOrderCancelled, o, nil)
		}
		for _, o := range res.accepted {
			e.publishEvent(models.EventOrderOpen, o, nil)
		}
	case reqProtection:
		res.protection, res.trades = e.placeProtection(req.orders)
	case reqRestore:
		res.err = e.book.Restore(req.orders)
	}
	switch req.kind {
	case reqSubmit, reqCancel, reqModify, reqAmendPassive, reqCheckMarkPriceTriggers, reqReplaceAccountOrders, reqProtection:
		e.collectState(res.trades)
	}
	req.resultCh <- res
}

// postProcessAndCancel publishes taker, trade, stop activation and maker
// outcomes; any cancelled maker also goes through the ordinary release path.
func (e *Engine) postProcessAndCancel(order *models.Order, trades []*models.Trade, cancelled []*models.Order, failed *orderbook.SettlementFailedError) {
	e.publishTakerResult(order, trades)
	e.publishBookEvents(trades, cancelled)
	e.haltOnSettlementFailure(failed)
	e.publishActivated(trades, order.ID)
	for _, c := range cancelled {
		e.release(c)
	}
}

func (e *Engine) haltOnSettlementFailure(failed *orderbook.SettlementFailedError) {
	if failed != nil {
		slog.Error("settlement failed; halting symbol, fill NOT applied or published",
			"tradeId", failed.Trade.ID, "symbol", failed.Trade.Symbol, "price", failed.Trade.Price, "qty", failed.Trade.Quantity, "err", failed.Err)
		e.publishEvent(models.EventTradeSettlementFailed, nil, failed.Trade)
		e.halted.Store(true)
		if e.onAutoHalt != nil {
			e.onAutoHalt("CIRCUIT_BREAK", fmt.Sprintf("settlement failed for trade %s: %v", failed.Trade.ID, failed.Err))
		}
	}
}

func (e *Engine) publishActivated(trades []*models.Trade, submittedID string) {
	for _, activated := range e.book.DrainActivated() {
		e.publishTakerResult(activated, trades)
		if activated.SharedProtectionRelease.IsPositive() && activated.GroupID != e.placingProtectionGroup {
			e.release(activated)
		}
		if activated.ID != submittedID && (activated.FuturesHold != nil || activated.SpotHold != nil) && activated.IsTerminal() && !e.halted.Load() {
			e.release(activated)
		}
	}
}

func (e *Engine) publishTakerResult(order *models.Order, trades []*models.Trade) {
	// An order that filled before its reduce-only remainder was cancelled
	// still needs a partial-fill event (for example, for attached orders).
	if order.Status == models.StatusCancelled && order.RejectReason == orderbook.ReduceOnlyCancellationReason {
		for _, t := range trades {
			if t.TakerOrderID == order.ID {
				e.publishReduceOnlyPartial(order)
				break
			}
		}
	}
	switch order.Status {
	case models.StatusOpen:
		e.publishEvent(models.EventOrderOpen, order, nil)
	case models.StatusPartiallyFilled:
		e.publishEvent(models.EventOrderPartial, order, nil)
	case models.StatusFilled:
		e.publishEvent(models.EventOrderFilled, order, nil)
	case models.StatusCancelled:
		e.publishEvent(models.EventOrderCancelled, order, nil)
	case models.StatusRejected:
		e.publishEvent(models.EventOrderRejected, order, nil)
	}
}

func (e *Engine) publishReduceOnlyPartial(order *models.Order) {
	partial := order.Copy()
	partial.Status = models.StatusPartiallyFilled
	partial.RejectReason = ""
	e.publishEvent(models.EventOrderPartial, partial, nil)
}

func (e *Engine) publishBookEvents(trades []*models.Trade, cancelled []*models.Order) {
	// Use each trade's actual maker (including trades created by stop
	// activations) and keep cancellations in chronological order.
	type postItem struct {
		trade *models.Trade
		maker *models.Order
	}
	items := make([]postItem, 0, len(trades)+len(cancelled))
	for _, t := range trades {
		items = append(items, postItem{trade: t})
	}
	for _, c := range cancelled {
		items = append(items, postItem{maker: c})
	}
	timestamp := func(it postItem) time.Time {
		if it.trade != nil {
			return it.trade.ExecutedAt
		}
		return it.maker.UpdatedAt
	}
	sort.SliceStable(items, func(i, j int) bool {
		return timestamp(items[i]).Before(timestamp(items[j]))
	})
	for _, it := range items {
		if it.trade == nil {
			e.publishEvent(models.EventOrderCancelled, it.maker, nil)
			continue
		}
		trade := it.trade
		e.publishEvent(models.EventTrade, nil, trade)
		for _, adj := range trade.PeerReductions {
			if !adj.Order.IsTerminal() {
				e.publishEvent(models.EventOrderOpen, adj.Order, nil)
			}
		}
		maker := trade.SellOrder
		if trade.MakerSide == models.Buy {
			maker = trade.BuyOrder
		}
		switch maker.Status {
		case models.StatusPartiallyFilled:
			e.publishEvent(models.EventOrderPartial, maker, nil)
		case models.StatusFilled:
			e.publishEvent(models.EventOrderFilled, maker, nil)
		case models.StatusCancelled:
			if maker.RejectReason == orderbook.ReduceOnlyCancellationReason {
				e.publishReduceOnlyPartial(maker)
			}
		}
	}
}

func (e *Engine) publishEvent(typ models.EventType, order *models.Order, trade *models.Trade) {
	seq := e.seq.Add(1)
	evt := &models.Event{
		Type:           typ,
		Symbol:         e.symbol,
		Market:         string(e.market),
		SequenceNumber: seq,
		Order:          order.Copy(),
		Trade:          trade.Copy(),
	}
	// Blocking: events.Bus applies backpressure rather than dropping, so
	// downstream sequence numbers stay gapless. A stuck consumer stalls
	// matching for this symbol by design (stall, don't desync).
	e.pub.Publish(evt)
}
