package settlement

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/shopspring/decimal"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/events"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
)

// defaultLeverage is used when an order does not specify one (e.g. legacy
// callers or reduce-only closes), matching the previous hardcoded behaviour.
const defaultLeverage = 10

// Position tracks a single account's open position in a futures market.
type Position struct {
	AccountID  string
	Symbol     string
	Side       models.OrderSide
	Size       fixedpoint.Fixed
	EntryPrice fixedpoint.Fixed // volume-weighted average entry
	Margin     fixedpoint.Fixed // initial margin held in the ledger
	Leverage   int
	MarginMode string // models.MarginIsolated | models.MarginCross
	UpdatedAt  time.Time

	// Generation changes only when the position is opened anew. The same
	// value survives partial closes, additional entries and restart.
	Generation string `json:"generation,omitempty"`
	// LiquidationPending retains quarantined exposure until a confirmed fill or healthy risk check.
	LiquidationPending bool `json:"liquidationPending,omitempty"`
}

// ReduceOnlyGeneration gives pre-upgrade positions a stable binding too.
// An unbound pre-upgrade resting order uses only this legacy generation.
func (p *Position) ReduceOnlyGeneration() string {
	if p.Generation == "" {
		return models.LegacyReduceOnlyGeneration
	}
	return p.Generation
}

// IsCrossMargin reports whether the position uses cross margin.
func (p *Position) IsCrossMargin() bool {
	return p.MarginMode == models.MarginCross
}

// MaintenanceMargin returns the minimum margin (in quote currency) the
// position must retain at the given mark price before liquidation triggers.
func (p *Position) MaintenanceMargin(markPrice, maintenanceMarginRate fixedpoint.Fixed) fixedpoint.Fixed {
	notional := markPrice.Mul(p.Size.Abs())
	return notional.Mul(maintenanceMarginRate)
}

// MarginRatio returns (margin + unrealizedPnL) / notional. Below the
// maintenance margin rate, the position is subject to liquidation.
func (p *Position) MarginRatio(markPrice fixedpoint.Fixed) fixedpoint.Fixed {
	notional := markPrice.Mul(p.Size.Abs())
	if notional.IsZero() {
		return fixedpoint.Zero
	}
	equity := p.Margin.Add(p.PnL(markPrice))
	return equity.Div(notional)
}

// PnL returns unrealised profit/loss given the current mark price.
func (p *Position) PnL(markPrice fixedpoint.Fixed) fixedpoint.Fixed {
	if p.Size.IsZero() {
		return fixedpoint.Zero
	}
	diff := markPrice.Sub(p.EntryPrice).Mul(p.Size)
	if p.Side == models.Sell {
		diff = diff.Neg()
	}
	return diff
}

// FuturesSettlement manages margin and position tracking for futures trades.
// No physical asset is transferred — only margin and position records are updated.
//
// Fields like leverage, mark price, and funding rate are futures-only concerns
// and are deliberately absent from the core Order/Trade structs.
type FuturesSettlement struct {
	ledger           *risk.Ledger
	backend          *backendclient.Client
	bus              *events.Bus
	fees             FeeLookup // maker/taker fee rates, discount-adjusted per account; may be nil (no fees charged)
	mu               sync.RWMutex
	settleMu         sync.Mutex           // serializes Settle, funding snapshots and ClosePosition so position rollback is safe
	positions        map[string]*Position // key: accountID+":"+symbol
	posDirty         map[string]uint64    // positions changed since DrainPositions; guarded by mu
	posVer           uint64
	liquidationHolds map[string]map[string]bool // account → symbol → cross; guarded by mu

	journal             *settlejournal.Store // nil disables journaling (legacy per-effect path)
	blockedMu           sync.Mutex
	blocked             map[string]struct{} // accounts refused until their outcome is reconciled
	restartHeld         map[string]struct{} // forced fills rolled back locally; require state repair
	finalizers          sync.WaitGroup
	openInterestPending atomic.Int64 // journal effects not yet confirmed
}

// NewFuturesSettlement creates a FuturesSettlement backed by the given ledger.
// backend is the shared Postgres balance-lock bridge (may be a disabled
// no-op client); pass the same instance used elsewhere so config is loaded once.
// bus may be nil (e.g. in tests); realized-PnL events are simply not
// published in that case. fees may be nil (no fees charged, e.g. in tests
// that don't care about fee behavior).
func NewFuturesSettlement(ledger *risk.Ledger, backend *backendclient.Client, bus *events.Bus, fees FeeLookup) *FuturesSettlement {
	if backend == nil {
		backend = &backendclient.Client{}
	}
	return &FuturesSettlement{
		ledger:    ledger,
		backend:   backend,
		bus:       bus,
		fees:      fees,
		positions: make(map[string]*Position),
	}
}

// Settle updates positions and margin for both sides of a futures trade,
// charging each side's maker/taker fee (discount-adjusted) out of the
// account's quote-asset balance on top of the margin debit.
func (f *FuturesSettlement) Settle(trade *models.Trade) error {
	_, err := f.SettleBatch([]*models.Trade{trade})
	return err
}

// futuresLegs is the validated, fee-resolved form of one trade, computed
// before any state is touched.
type futuresLegs struct {
	trade                             *models.Trade
	quote                             string
	buyerLeverage                     int
	sellerLeverage                    int
	buyerMarginMode                   string
	sellerMarginMode                  string
	buyerFee                          fixedpoint.Fixed
	sellerFee                         fixedpoint.Fixed
	buyerProtection, sellerProtection models.OpenedProtection
	forced                            bool
}

func (f *FuturesSettlement) prepareLegs(trade *models.Trade) (futuresLegs, error) {
	if trade.BuyOrder == nil || trade.SellOrder == nil {
		return futuresLegs{}, fmt.Errorf("futures settle: missing order references on trade %s", trade.ID)
	}
	_, quote, err := parseSymbol(trade.Symbol)
	if err != nil {
		return futuresLegs{}, err
	}
	notional := trade.Price.Mul(trade.Quantity)
	maker, taker := trade.SellOrder, trade.BuyOrder
	if trade.MakerSide == models.Buy {
		maker, taker = trade.BuyOrder, trade.SellOrder
	}
	var makerFee, takerFee fixedpoint.Fixed
	if f.fees != nil {
		if !maker.TradingFeeExemptMarketMaker() {
			makerRate, _ := f.fees(trade.Symbol, trade.Market, maker.AccountID)
			makerFee = notional.Mul(makerRate)
		}
		if !taker.TradingFeeExemptMarketMaker() {
			_, takerRate := f.fees(trade.Symbol, trade.Market, taker.AccountID)
			takerFee = notional.Mul(takerRate)
		}
	}
	buyerFee, sellerFee := takerFee, makerFee
	if trade.MakerSide == models.Buy {
		buyerFee, sellerFee = makerFee, takerFee
	}
	forced := false
	for _, leg := range []struct {
		order *models.Order
		fee   *fixedpoint.Fixed
	}{{trade.BuyOrder, &buyerFee}, {trade.SellOrder, &sellerFee}} {
		if !leg.order.InternalLiquidation {
			continue
		}
		rate := leg.order.LiquidationFeeRate
		if !leg.order.ReduceOnly || leg.order.ReduceOnlyGeneration == "" ||
			leg.order.ID == "" || leg.order.ID != trade.TakerOrderID || leg.order.Type != models.IOC ||
			rate.IsNegative() || rate.GreaterThan(fixedpoint.FromInt64(1)) {
			return futuresLegs{}, fmt.Errorf("futures settle: invalid forced-reduction terms")
		}
		forced = true
		*leg.fee = notional.Mul(rate)
	}
	return futuresLegs{
		forced:           forced,
		trade:            trade,
		quote:            quote,
		buyerLeverage:    effectiveLeverage(trade.BuyOrder.Leverage),
		sellerLeverage:   effectiveLeverage(trade.SellOrder.Leverage),
		buyerMarginMode:  effectiveMarginMode(trade.BuyOrder.MarginMode),
		sellerMarginMode: effectiveMarginMode(trade.SellOrder.MarginMode),
		buyerFee:         buyerFee,
		sellerFee:        sellerFee,
	}, nil
}

// SettleBatch settles several trades of one symbol as a single all-or-nothing
// unit. It returns the index of the trade that failed (or the last index if
// the final commit failed). On error no ledger change, position change,
// backend write or fee field from the batch is kept. Settlement holds settleMu
// for the whole batch, so no other position reader or writer can observe an
// intermediate state. On an uncertain forced wallet result, the in-memory
// state is rolled back and the durable intent remains held for recovery.
func (f *FuturesSettlement) SettleBatch(trades []*models.Trade) (int, error) {
	if len(trades) == 0 {
		return 0, nil
	}
	if f.backend.Enabled() && f.journal == nil {
		return 0, fmt.Errorf("futures wallet settlement requires a durable journal")
	}
	legs := make([]futuresLegs, len(trades))
	forced := false
	accounts := make([]string, 0, 2*len(trades))
	for i, t := range trades {
		l, err := f.prepareLegs(t)
		if err != nil {
			return i, err
		}
		if t.Symbol != trades[0].Symbol {
			return i, fmt.Errorf("futures settle: batch mixes symbols %s and %s", trades[0].Symbol, t.Symbol)
		}
		legs[i] = l
		forced = forced || l.forced
		accounts = append(accounts, t.BuyOrder.AccountID, t.SellOrder.AccountID)
	}
	symbol := trades[0].Symbol

	// Both sides of every trade apply inside one settlement. Ledger changes
	// are recorded in a delta transaction and positions are captured before
	// the first step. If any step fails, the ledger deltas are reversed and
	// positions restored, and no backend write or event is emitted.
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	journaled := f.journal != nil
	if journaled {
		if err := f.checkNotBlocked(accounts); err != nil {
			return 0, err
		}
	}
	snapshot := f.snapshotPositions(symbol, accounts...)
	tx := &settleTx{txn: f.ledger.Begin(), journaled: journaled}
	for i := range legs {
		l := &legs[i]
		t := l.trade
		buyerID := t.BuyOrder.AccountID
		sellerID := t.SellOrder.AccountID
		if err := f.checkReduceOnlyFill(t.BuyOrder, symbol, models.Buy, t.Quantity); err != nil {
			snapshot.rollback(tx.txn)
			return i, err
		}
		l.buyerProtection.Quantity = f.openedProtectionQuantity(t.BuyOrder, symbol, models.Buy, t.Quantity)
		buyerFee, err := f.applyFill(tx, t.ID, t.BuyOrder, symbol, l.quote, models.Buy, t.Quantity, t.Price, l.buyerLeverage, l.buyerMarginMode, l.buyerFee)
		if err != nil {
			snapshot.rollback(tx.txn)
			return i, fmt.Errorf("futures: apply buyer fill: %w", err)
		}
		l.buyerFee = buyerFee
		if l.buyerProtection.Quantity.IsPositive() {
			l.buyerProtection.Generation = f.position(buyerID, symbol).ReduceOnlyGeneration()
		}
		if settleAfterBuyerHook != nil {
			settleAfterBuyerHook()
		}
		if err := f.checkReduceOnlyFill(t.SellOrder, symbol, models.Sell, t.Quantity); err != nil {
			snapshot.rollback(tx.txn)
			return i, err
		}
		l.sellerProtection.Quantity = f.openedProtectionQuantity(t.SellOrder, symbol, models.Sell, t.Quantity)
		sellerFee, err := f.applyFill(tx, t.ID, t.SellOrder, symbol, l.quote, models.Sell, t.Quantity, t.Price, l.sellerLeverage, l.sellerMarginMode, l.sellerFee)
		if err != nil {
			snapshot.rollback(tx.txn)
			return i, fmt.Errorf("futures: apply seller fill: %w", err)
		}
		l.sellerFee = sellerFee
		if l.sellerProtection.Quantity.IsPositive() {
			l.sellerProtection.Generation = f.position(sellerID, symbol).ReduceOnlyGeneration()
		}
	}
	// The complete intent is persisted before the in-memory commit, so a crash
	// after this point can be replayed under the same effect ID.
	effectID := ""
	taker := trades[0].BuyOrder
	if taker.ID != trades[0].TakerOrderID {
		taker = trades[0].SellOrder
	}
	journalRelease := journaled && taker.Type == models.FOK && taker.FuturesHold == nil && taker.FOKReservation.IsPositive()
	if journalRelease {
		unused, err := decimal.NewFromString(backendclient.ToRawUnits(taker.FOKReservation))
		if err != nil {
			snapshot.rollback(tx.txn)
			return 0, err
		}
		for _, leg := range tx.legs {
			if leg.UserID == taker.AccountID && leg.Asset == taker.FOKReservationAsset && leg.Op == "settle_locked" {
				amount, err := decimal.NewFromString(leg.Amount)
				if err != nil {
					snapshot.rollback(tx.txn)
					return 0, err
				}
				unused = unused.Sub(amount)
			}
		}
		if unused.IsNegative() {
			snapshot.rollback(tx.txn)
			return 0, fmt.Errorf("futures FOK settlement exceeds the taker reservation")
		}
		if unused.IsPositive() {
			tx.legs = append(tx.legs, backendclient.FillLeg{UserID: taker.AccountID, Market: string(models.Futures), Asset: taker.FOKReservationAsset, Op: "unlock", Amount: unused.String()})
		}
	}
	if journaled {
		effectID = batchEffectID(trades)
		tradeIDs := make([]string, 0, len(trades))
		var protection []models.ProtectionIntent
		for _, l := range legs {
			t := l.trade
			tradeIDs = append(tradeIDs, t.ID)
			if item, ok := models.NewProtectionIntent(t.BuyOrder, t.ID, l.buyerProtection); ok {
				protection = append(protection, item)
			}
			if item, ok := models.NewProtectionIntent(t.SellOrder, t.ID, l.sellerProtection); ok {
				protection = append(protection, item)
			}
		}
		post := f.capturePost(trades, accounts, symbol)
		post.ForcedReduction = forced
		for i := range post.Orders {
			for o, remaining := range tx.orderHolds {
				if o.ID == post.Orders[i].ID {
					value := remaining.hold
					post.Orders[i].FuturesHoldRemaining = &value
					break
				}
			}
		}
		if err := f.journalBegin(effectID, accounts, tradeIDs, post, tx.legs, tx.fees, protection); err != nil {
			snapshot.rollback(tx.txn)
			if forced {
				// The insert might have committed before an acknowledgement
				// was lost. Do not allow either account to diverge from the
				// stored intent before recovery can check it.
				f.holdUntilRestart(accounts)
			}
			return 0, err
		}
		if forced {
			// A forced close must not publish trades or erase exposure on
			// an optimistic wallet update. The wallet request never calls
			// into this engine. Keep the transient position and ledger
			// hidden behind the transaction lock until proof is durable.
			if err := f.confirmLiquidationWallet(effectID, tx.legs, tx.fees); err != nil {
				snapshot.rollback(tx.txn)
				f.holdUntilRestart(accounts)
				f.markBlocked(effectID, err.Error())
				return 0, fmt.Errorf("futures liquidation wallet outcome unproven: %w", err)
			}
		}
	}
	// Release the ledger lock before publishing local effects. Voluntary
	// fills use the existing background finalizer; forced fills are already
	// proven. A transaction commit error here is a programming error.
	if err := tx.txn.Commit(); err != nil {
		snapshot.rollback(nil)
		if journaled {
			if forced {
				// A proven wallet effect must not be aborted. Recovery can
				// repair its post-state from the applied journal entry.
				f.holdUntilRestart(accounts)
			} else {
				f.journalAbort(effectID, accounts, err)
			}
		}
		return len(trades) - 1, fmt.Errorf("futures: commit settlement: %w", err)
	}
	for o, remaining := range tx.orderHolds {
		o.FuturesHold.Remaining = remaining.hold
	}
	tx.commit()
	taker.FOKReleaseJournaled = journalRelease
	if journaled && !forced {
		f.finalizeFill(effectID, accounts, tx.legs, tx.fees)
	}

	for _, l := range legs {
		t := l.trade
		t.BuyProtection, t.SellProtection = l.buyerProtection, l.sellerProtection
		if t.MakerSide == models.Buy {
			t.MakerFeePaid, t.TakerFeePaid = l.buyerFee, l.sellerFee
		} else {
			t.MakerFeePaid, t.TakerFeePaid = l.sellerFee, l.buyerFee
		}
	}
	return 0, nil
}

// settleTx collects backend writes and events produced while settling a trade.
// They are only run by commit, so a settlement that fails part-way emits
// nothing. Ledger steps go through txn so they can be reversed. A nil
// *settleTx applies each step directly to the ledger, which is what single-step
// callers like ClosePosition need.
type settleTx struct {
	effects []func()
	txn     *risk.Txn

	// journaled is set for batches that are persisted to the settlement
	// journal before commit. Their backend effects are recorded here and sent
	// as one atomic fill-settlement call instead of per-effect Async calls.
	journaled  bool
	legs       []backendclient.FillLeg
	fees       []backendclient.FillFee
	orderHolds map[*models.Order]fillHoldProgress
}

func (t *settleTx) isJournaled() bool { return t != nil && t.journaled }

// settleAfterBuyerHook is a test seam that runs between the buyer and seller
// steps of Settle, so tests can inject concurrent ledger updates.
var settleAfterBuyerHook func()

func (t *settleTx) add(effect func()) {
	if t == nil {
		effect()
		return
	}
	t.effects = append(t.effects, effect)
}

func (t *settleTx) commit() {
	for _, effect := range t.effects {
		effect()
	}
	t.effects = nil
}

func (t *settleTx) debit(l *risk.Ledger, accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if t == nil || t.txn == nil {
		return l.Debit(accountID, market, asset, amount)
	}
	return t.txn.Debit(accountID, market, asset, amount)
}

func (t *settleTx) credit(l *risk.Ledger, accountID string, market models.MarketType, asset string, amount fixedpoint.Fixed) error {
	if t == nil || t.txn == nil {
		l.Credit(accountID, market, asset, amount)
		return nil
	}
	return t.txn.Credit(accountID, market, asset, amount)
}

// settlementSnapshot captures the position state a trade can change, so a
// failed Settle can restore it. Ledger changes are reversed through risk.Txn.
type settlementSnapshot struct {
	f         *FuturesSettlement
	positions map[string]*Position // nil value means the position did not exist
}

// TakerFeeRate returns the taker fee rate charged on futures trades for
// accountID on symbol. Zero is returned when no fee lookup is configured,
// matching Settle, which then charges no fee.
func (f *FuturesSettlement) TakerFeeRate(symbol string, accountID string) fixedpoint.Fixed {
	if f.fees == nil {
		return fixedpoint.Zero
	}
	_, taker := f.fees(symbol, models.Futures, accountID)
	return taker
}

// snapshotPositions copies the positions of accountIDs on symbol.
// The caller must hold settleMu.
func (f *FuturesSettlement) snapshotPositions(symbol string, accountIDs ...string) *settlementSnapshot {
	s := &settlementSnapshot{
		f:         f,
		positions: make(map[string]*Position),
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, id := range accountIDs {
		key := id + ":" + symbol
		if pos, ok := f.positions[key]; ok {
			cp := *pos
			s.positions[key] = &cp
		} else {
			s.positions[key] = nil
		}
	}
	return s
}

// rollback reverses the ledger steps recorded in txn and restores the
// captured positions. A ledger rollback error is logged; the positions are
// restored regardless.
func (s *settlementSnapshot) rollback(txn *risk.Txn) {
	if txn != nil {
		if err := txn.Rollback(); err != nil {
			slog.Error("settlement rollback: ledger inconsistency", "err", err)
		}
	}
	s.f.mu.Lock()
	defer s.f.mu.Unlock()
	for key, pos := range s.positions {
		if pos == nil {
			delete(s.f.positions, key)
			s.f.touchPosition(key)
			continue
		}
		cp := *pos
		s.f.positions[key] = &cp
		s.f.touchPosition(key)
	}
}

// applyFill realizes closing equity, then charges the fee from funds that
// are actually spendable. Only this order's hold can be freed or spent on
// newly posted margin; an unrelated reservation is never a fee source.
// Returns the amount actually collected, which can be less than the
// calculated penalty on a collateral-solvent isolated forced close.
func (f *FuturesSettlement) applyFill(tx *settleTx, tradeID string, order *models.Order, symbol, quoteAsset string, side models.OrderSide,
	qty, price fixedpoint.Fixed, leverage int, marginMode string, fee fixedpoint.Fixed) (fixedpoint.Fixed, error) {
	accountID := order.AccountID
	existing := f.position(accountID, symbol)
	if existing != nil && existing.Side == side && !sameOpeningTerms(existing, marginMode, leverage) {
		return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "futures position uses different margin mode or leverage; close it before changing those terms"}
	}
	closeQty := fixedpoint.Zero
	if existing != nil && existing.Side != side {
		closeQty = fixedpoint.Min(qty, existing.Size)
	}
	openQty := qty.Sub(closeQty)
	if openQty.IsPositive() && f.liquidationHeld(accountID, symbol) {
		return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "futures liquidation is pending; only reducing existing exposure is allowed"}
	}
	if closeQty.IsPositive() && order.InternalLiquidation && !existing.IsCrossMargin() {
		released, pnl := closingTerms(existing, closeQty, price)
		net := released.Add(pnl)
		// Preserve the forced-close bad-debt guard. Forgoing some or all
		// of the penalty cannot fund a trading loss beyond the collateral.
		if net.IsNegative() {
			return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "isolated liquidation cannot cover its loss from posted collateral"}
		}
		// Do not fund this fee with available funds, remaining position
		// margin, or other holds. The matching journal routes only the
		// actual collectible amount, at the wallet's precision.
		collected, err := toWalletPrecision(fixedpoint.Min(fee, net))
		if err != nil {
			return 0, err
		}
		fee = collected
	}
	margin := risk.MarginRequired(price.Mul(openQty), leverage)
	if openQty.IsPositive() && !margin.IsPositive() {
		return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "futures fill is below the minimum margin precision"}
	}

	if order.FuturesHold != nil {
		if err := tx.applyFuturesHold(order, quoteAsset, qty, margin, fee); err != nil {
			return 0, err
		}
	} else if margin.IsPositive() {
		// Compatibility for old, already-resting orders written before
		// the order-specific hold was introduced. New orders always
		// carry their own hold, and reduce-only orders never post margin.
		if err := tx.debit(f.ledger, accountID, models.Futures, quoteAsset, margin); err != nil {
			return 0, err
		}
		if tx.isJournaled() {
			tx.legs = append(tx.legs, backendclient.FillLeg{UserID: accountID, Market: string(models.Futures), Asset: quoteAsset, Op: "settle_locked", Amount: backendclient.ToRawUnits(margin)})
		}
	}

	if closeQty.IsPositive() {
		if err := f.closePortion(tx, tradeID, accountID, symbol, quoteAsset, price, closeQty, order.InternalLiquidation); err != nil {
			if errors.Is(err, risk.ErrUnreservedBalance) {
				return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "insufficient available funds for the realized futures loss"}
			}
			return 0, err
		}
	}
	if fee.IsPositive() {
		if err := tx.txn.DebitAvailable(accountID, models.Futures, quoteAsset, fee); err != nil {
			return 0, &models.FuturesCapacityUnavailable{OrderID: order.ID, Reason: "insufficient available funds for the futures fee"}
		}
		category := "futures"
		if order.InternalLiquidation {
			category = "liquidation"
		}
		if tx.isJournaled() {
			tx.fees = append(tx.fees, backendclient.FillFee{PayerUserID: accountID, Asset: quoteAsset,
				Amount: backendclient.ToRawUnits(fee), Category: category, TradeRef: tradeID, FromAvailable: true})
		}
	}
	if openQty.IsPositive() {
		f.updatePosition(accountID, symbol, side, openQty, price, margin, leverage, marginMode)
	}
	return fee, nil
}

func closingTerms(p *Position, qty, price fixedpoint.Fixed) (released, pnl fixedpoint.Fixed) {
	return p.Margin.Mul(qty).Div(p.Size), p.PnL(price).Mul(qty).Div(p.Size)
}

// toWalletPrecision keeps the debit, credit and reported fee at the exact
// integer precision supported by Dex-Backend. In particular, a positive
// sub-unit fee must not produce a wallet leg with amount "0".
func toWalletPrecision(amount fixedpoint.Fixed) (fixedpoint.Fixed, error) {
	return backendclient.FromRawUnits(backendclient.ToRawUnits(amount))
}

// closePortion realizes PnL and releases a proportional slice of margin for
// closeQty of accountID's existing position at symbol, crediting the result
// to the ledger and (asynchronously) to Postgres. Deletes the position if it
// is fully closed.
func (f *FuturesSettlement) closePortion(tx *settleTx, tradeID, accountID, symbol, quoteAsset string, price, closeQty fixedpoint.Fixed, isLiquidation bool) error {
	key := accountID + ":" + symbol
	f.mu.Lock()
	pos, ok := f.positions[key]
	if !ok || closeQty.IsZero() || pos.Size.IsZero() {
		// No position to close, nothing to close, or a defensive zero-size
		// position record that would otherwise divide-by-zero below.
		f.mu.Unlock()
		return nil
	}

	releaseMargin, pnl := closingTerms(pos, closeQty, price)
	crossMargin := pos.IsCrossMargin()

	pos.Size = pos.Size.Sub(closeQty)
	pos.Margin = pos.Margin.Sub(releaseMargin)
	fullyClosed := pos.Size.IsZero()
	if fullyClosed {
		delete(f.positions, key)
	}
	f.touchPosition(key)
	f.mu.Unlock()

	if isLiquidation && !crossMargin {
		// applyFill has already proved this slice is not insolvent. Mirror
		// exactly the credit the wallet can store, so a fee never uses
		// another source of collateral, even across multiple partial fills.
		credit, err := toWalletPrecision(releaseMargin.Add(pnl))
		if err != nil {
			return err
		}
		if err := f.applyRealizedSettlement(tx, tradeID, accountID, quoteAsset, credit); err != nil {
			return err
		}
	} else if err := f.realizeAndCredit(tx, tradeID, accountID, quoteAsset, releaseMargin, pnl, !crossMargin); err != nil {
		return err
	}

	if f.bus != nil {
		tx.add(func() {
			f.bus.Publish(&models.Event{
				Type:           models.EventRealizedPnl,
				Symbol:         symbol,
				Market:         string(models.Futures),
				SequenceNumber: f.bus.NextOutOfBandSequence(),
				RealizedPnl: &models.RealizedPnl{
					AccountID: accountID, Symbol: symbol,
					ClosedQty: closeQty, Pnl: pnl, MarginReturned: releaseMargin,
					IsLiquidation: isLiquidation,
				},
			})
		})
	}
	return nil
}

// realizeAndCredit settles a released margin amount plus realized PnL back
// to accountID's balance, in-memory and (best-effort) in Postgres.
//
// For isolated-margin positions the realized loss is capped at the released
// margin: the position's margin is the maximum the trader can lose, so the
// settlement is floored at zero instead of debiting the account beyond the
// posted collateral. The socialised shortfall is logged for reconciliation.
//
// For cross-margin positions the entire account balance is at risk, so a net
// loss beyond the released margin is applied as a real debit. A failed debit
// is logged as a critical error so the ledger divergence is visible for
// reconciliation instead of being silently ignored.
func (f *FuturesSettlement) realizeAndCredit(tx *settleTx, tradeID, accountID, quoteAsset string, margin, pnl fixedpoint.Fixed, isolated bool) error {
	settlement := margin.Add(pnl)
	if isolated && settlement.IsNegative() {
		// Isolated margin: loss is capped at the position's margin.
		// The shortfall (excess loss beyond the margin) is socialised.
		slog.Warn("isolated margin loss exceeds position margin; capping loss at posted margin",
			"account", accountID, "asset", quoteAsset,
			"margin", margin, "pnl", pnl, "shortfall", settlement.Neg())
		settlement = fixedpoint.Zero
	}
	return f.applyRealizedSettlement(tx, tradeID, accountID, quoteAsset, settlement)
}

func (f *FuturesSettlement) applyRealizedSettlement(tx *settleTx, tradeID, accountID, quoteAsset string, settlement fixedpoint.Fixed) error {
	if settlement.IsPositive() {
		if err := tx.credit(f.ledger, accountID, models.Futures, quoteAsset, settlement); err != nil {
			return fmt.Errorf("realize pnl credit: %w", err)
		}
	} else if settlement.IsNegative() {
		var err error
		if tx != nil && tx.txn != nil {
			err = tx.txn.DebitAvailable(accountID, models.Futures, quoteAsset, settlement.Neg())
		} else {
			err = tx.debit(f.ledger, accountID, models.Futures, quoteAsset, settlement.Neg())
		}
		if err != nil {
			return fmt.Errorf("realize pnl debit: %w", err)
		}
	}
	if settlement.IsZero() {
		return nil
	}
	// Idempotency key generated once here, outside Async's retry loop —
	// tradeID+accountID+"credit" is unique per (trade, side), so a retry of
	// this exact credit dedupes correctly even if the original attempt
	// already landed on Dex-Backend before a lost/timed-out response.
	creditKey := tradeID + ":" + accountID + ":credit"
	if tx.isJournaled() {
		// A negative settlement is a net loss: the ledger was debited above,
		// so the backend leg is a debit of the same magnitude.
		op, amount := "credit", backendclient.ToRawUnits(settlement)
		if settlement.IsNegative() {
			op, amount = "debit_free", backendclient.ToRawUnits(settlement.Neg())
		}
		tx.legs = append(tx.legs, backendclient.FillLeg{UserID: accountID, Market: "FUTURES", Asset: quoteAsset, Op: op, Amount: amount})
		return nil
	}
	creditAmount := backendclient.ToRawUnits(settlement)
	tx.add(func() {
		backendclient.Async(backendclient.PendingSync{Op: "credit", AccountID: accountID, Market: "FUTURES", Asset: quoteAsset, Amount: creditAmount, IdempotencyKey: creditKey}, func(ctx context.Context) error {
			return f.backend.CreditMarketIdempotent(ctx, accountID, "FUTURES", quoteAsset, creditAmount, creditKey)
		})
	})
	return nil
}

// effectiveLeverage returns the order's leverage, or the default if unset.
func effectiveLeverage(orderLeverage int) int {
	if orderLeverage < 1 {
		return defaultLeverage
	}
	return orderLeverage
}

// effectiveMarginMode returns the order's margin mode, defaulting to isolated.
func effectiveMarginMode(mode string) string {
	if mode == models.MarginCross {
		return models.MarginCross
	}
	return models.MarginIsolated
}

func (f *FuturesSettlement) updatePosition(accountID, symbol string, side models.OrderSide,
	qty, price, margin fixedpoint.Fixed, leverage int, marginMode string) {
	key := accountID + ":" + symbol
	f.mu.Lock()
	defer f.mu.Unlock()

	pos, ok := f.positions[key]
	if !ok {
		pos = &Position{AccountID: accountID, Symbol: symbol, Side: side, MarginMode: marginMode, Leverage: leverage, Generation: uuid.NewString()}
		f.positions[key] = pos
	}

	// Volume-weighted average entry price.
	if pos.Size.IsZero() {
		pos.EntryPrice = price
	} else {
		totalCost := pos.EntryPrice.Mul(pos.Size).Add(price.Mul(qty))
		pos.EntryPrice = totalCost.Div(pos.Size.Add(qty))
	}
	pos.Size = pos.Size.Add(qty)
	pos.Margin = pos.Margin.Add(margin)
	pos.UpdatedAt = time.Now()
	f.touchPosition(key)
}

// AllPositions returns a snapshot of every open futures position, for the
// liquidation engine and funding scheduler to iterate over. It takes settleMu,
// so it never observes a settlement's intermediate position state.
func (f *FuturesSettlement) AllPositions() []*Position {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]*Position, 0, len(f.positions))
	for _, p := range f.positions {
		cp := *p
		out = append(out, &cp)
	}
	return out
}

// ClosePosition simulates a one-sided close in an offline ledger. Live
// positions close only through matching, where there is a journaled
// counterparty and wallet settlement. Never synthesize a production fill.
func (f *FuturesSettlement) ClosePosition(closeEventID, accountID, symbol, quoteAsset string, markPrice, liquidationFee fixedpoint.Fixed) error {
	if f.backend.Enabled() || f.journal != nil {
		return fmt.Errorf("one-sided futures close requires an offline ledger")
	}
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	pos := f.position(accountID, symbol)
	if pos == nil {
		return nil
	}
	tx := &settleTx{txn: f.ledger.Begin()}
	if err := f.realizeAndCredit(tx, closeEventID, accountID, quoteAsset, pos.Margin, pos.PnL(markPrice).Sub(liquidationFee), !pos.IsCrossMargin()); err != nil {
		_ = tx.txn.Rollback()
		return err
	}
	if err := tx.txn.Commit(); err != nil {
		return err
	}
	key := accountID + ":" + symbol
	f.mu.Lock()
	delete(f.positions, key)
	f.touchPosition(key)
	f.mu.Unlock()
	// No async backend effects are run by this offline simulator.
	return nil
}

func (f *FuturesSettlement) openedProtectionQuantity(o *models.Order, symbol string, side models.OrderSide, qty fixedpoint.Fixed) fixedpoint.Fixed {
	if o.ProtectionPlan == nil {
		return 0
	}
	if p := f.position(o.AccountID, symbol); p != nil && p.Side != side {
		return qty.Sub(fixedpoint.Min(qty, p.Size))
	}
	return qty
}

// ReduceOnlyCapacity is matching's advisory snapshot. The authoritative
// check runs just before each leg, under the settlement transaction lock.
func (f *FuturesSettlement) ReduceOnlyCapacity(o *models.Order) (fixedpoint.Fixed, string) {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	return f.reduceOnlyCapacity(o, o.Symbol, o.Side)
}

func (f *FuturesSettlement) reduceOnlyCapacity(o *models.Order, symbol string, side models.OrderSide) (fixedpoint.Fixed, string) {
	pos := f.position(o.AccountID, symbol)
	if pos == nil || !pos.Size.IsPositive() || pos.Side == side {
		return 0, ""
	}
	generation := pos.ReduceOnlyGeneration()
	if o.ReduceOnlyGeneration != "" && o.ReduceOnlyGeneration != generation {
		return 0, ""
	}
	return pos.Size, generation
}

func (f *FuturesSettlement) checkReduceOnlyFill(o *models.Order, symbol string, side models.OrderSide, qty fixedpoint.Fixed) error {
	if o.ReduceOnly {
		if o.InternalLiquidation {
			position := f.position(o.AccountID, symbol)
			if position == nil || !position.LiquidationPending {
				return &models.ReduceOnlyUnavailable{OrderID: o.ID}
			}
		}
		available, _ := f.reduceOnlyCapacity(o, symbol, side)
		if !qty.IsPositive() || qty.GreaterThan(available) {
			return &models.ReduceOnlyUnavailable{OrderID: o.ID}
		}
	}
	return nil
}

// GetPosition returns a copy of the current position for an account/symbol,
// or nil. A copy is returned (not the live pointer) so callers outside the
// settlement package's own lock (e.g. the HTTP order handler's reduce-only
// check) cannot race a concurrent position update. It takes settleMu so it
// never observes a settlement's intermediate state. Code that runs while
// settleMu is held must use position instead.
func (f *FuturesSettlement) GetPosition(accountID, symbol string) *Position {
	f.settleMu.Lock()
	defer f.settleMu.Unlock()
	return f.position(accountID, symbol)
}

// position is GetPosition without settleMu. The caller must hold settleMu or
// otherwise ensure no settlement is in progress.
func (f *FuturesSettlement) position(accountID, symbol string) *Position {
	f.mu.RLock()
	defer f.mu.RUnlock()
	pos, ok := f.positions[accountID+":"+symbol]
	if !ok {
		return nil
	}
	cp := *pos
	return &cp
}

// CurrentSize returns the account's current absolute position size for
// symbol (zero if there is no open position). Implements
// internal/attached.PositionSizer for the OCO/resize listener, which needs
// exposure magnitude only, not direction.
func (f *FuturesSettlement) CurrentSize(accountID, symbol string) fixedpoint.Fixed {
	pos := f.GetPosition(accountID, symbol)
	if pos == nil {
		return fixedpoint.Zero
	}
	return pos.Size.Abs()
}

var _ Handler = (*FuturesSettlement)(nil)
