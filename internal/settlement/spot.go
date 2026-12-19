package settlement

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlejournal"
)

// FeeLookup returns the maker/taker fee fractions for a symbol/market and
// account, with that account's active fee-tier discount already applied
// (effective_rate = base_rate * (1 - discount) — see
// FEE-TIER-SYSTEM-PLAN.md). Returning zeros means no fees are charged.
// Satisfied by a closure over feeconfig.Registry + discounts.Registry, both
// in-memory-only reads — safe to call on the settlement hot path.
type FeeLookup func(symbol string, market models.MarketType, accountID string) (maker, taker fixedpoint.Fixed)

// SpotSettlement transfers base and quote assets between buyer and seller
// immediately upon trade execution.
//
// For a BTC-USDT trade:
//   - Buyer  pays  price × qty USDT, receives qty BTC.
//   - Seller pays  qty BTC,          receives price × qty USDT.
//
// Fees (when configured) are charged in the quote currency: the maker and
// taker are each debited notional × fee-rate on top of / out of their quote
// flow, recorded on the trade as MakerFeePaid / TakerFeePaid.
type SpotSettlement struct {
	ledger      *risk.Ledger
	backend     *backendclient.Client
	fees        FeeLookup
	feeSnapshot SpotFeeSnapshot
	journal     spotJournal
	guard       *FuturesSettlement
}

// SetFeeSnapshot replaces the legacy fixture lookup with the authoritative
// Spot policy. A failure never becomes an implicit 0% or symbol default.
func (s *SpotSettlement) SetFeeSnapshot(snapshot SpotFeeSnapshot) { s.feeSnapshot = snapshot }

// SetJournal enables durable proof for every Spot fill and its attached exits.
func (s *SpotSettlement) SetJournal(j *settlejournal.Store) {
	s.journal = nil
	if j != nil {
		s.journal = j
	}
}

// SetAccountGuard shares the same reconciliation fence across markets.
func (s *SpotSettlement) SetAccountGuard(f *FuturesSettlement) { s.guard = f }

func (s *SpotSettlement) SpotAccountHeld(id string) bool {
	return s.guard != nil && s.guard.AccountBlocked(id)
}

// HoldSpotWalletUntilRestart is the shared reconciliation fence for an
// unacknowledged replacement of a dedicated Spot desk's wallet locks.
func (f *FuturesSettlement) HoldSpotWalletUntilRestart(account string) {
	f.holdUntilRestart([]string{account})
}

type spotJournal interface {
	BeginWithProtection(context.Context, string, []string, string, string, []models.ProtectionIntent) (bool, string, error)
	MarkApplied(context.Context, string) error
	MarkBlocked(context.Context, string, string) error
}

// ErrSpotUnproven forbids releasing a hold when the ledger may already have
// committed, or recovery may still replay the durable intent.
var ErrSpotUnproven = errors.New("spot wallet outcome unproven; restart for reconciliation")

const atomicSpotPrefix = "spot:"

// NewSpotSettlement constructs a SpotSettlement backed by the given ledger.
// fees may be nil (no fees charged).
func NewSpotSettlement(ledger *risk.Ledger, backend *backendclient.Client, fees FeeLookup) *SpotSettlement {
	if backend == nil {
		backend = &backendclient.Client{}
	}
	return &SpotSettlement{ledger: ledger, backend: backend, fees: fees}
}

// spotLegs is one trade's resolved amounts. It is computed without touching
// any state, so a batch can be validated before the first balance moves.
type spotLegs struct {
	trade               *models.Trade
	base, quote         string
	buyerID, sellerID   string
	notional            fixedpoint.Fixed
	buyerFee, sellerFee fixedpoint.Fixed
	buyerUnlock         fixedpoint.Fixed
}

func (s *SpotSettlement) prepareLegs(trade *models.Trade) (spotLegs, error) {
	return s.prepareLegsFor(trade, nil)
}

func (s *SpotSettlement) prepareLegsFor(trade *models.Trade, snapshot SpotFeeRates) (spotLegs, error) {
	if trade.BuyOrder == nil || trade.SellOrder == nil {
		return spotLegs{}, fmt.Errorf("spot settle: missing order references on trade %s", trade.ID)
	}
	base, quote, err := parseSymbol(trade.Symbol)
	if err != nil {
		return spotLegs{}, err
	}
	notional := risk.SpotWalletAmount(trade.Price.Mul(trade.Quantity))
	if !notional.IsPositive() || !trade.Quantity.IsPositive() || risk.SpotWalletAmount(trade.Quantity) != trade.Quantity {
		return spotLegs{}, &models.SpotCapacityUnavailable{OrderID: trade.TakerOrderID, Reason: "spot settlement: quantity or notional not representable in wallet units"}
	}
	buyerID := trade.BuyOrder.AccountID
	sellerID := trade.SellOrder.AccountID

	// Resolve fees. Maker fee applies to the resting side, taker to the aggressor.
	maker, taker := trade.SellOrder, trade.BuyOrder
	if trade.MakerSide == models.Buy {
		maker, taker = trade.BuyOrder, trade.SellOrder
	}
	var makerFee, takerFee fixedpoint.Fixed
	var makerRate, takerRate fixedpoint.Fixed
	lookup := snapshot
	if lookup == nil && s.fees != nil {
		lookup = func(accountID string) (fixedpoint.Fixed, fixedpoint.Fixed) {
			return s.fees(trade.Symbol, trade.Market, accountID)
		}
	}
	if lookup != nil {
		if !maker.TradingFeeExemptMarketMaker() {
			makerRate, _ = lookup(maker.AccountID)
		}
		if !taker.TradingFeeExemptMarketMaker() {
			_, takerRate = lookup(taker.AccountID)
		}
	}
	if trade.BuyOrder.SpotBudgetBuy {
		if trade.TakerOrderID != trade.BuyOrder.ID || trade.MakerSide != models.Sell ||
			trade.BuyOrder.Type != models.Market || trade.BuyOrder.Market != models.Spot {
			return spotLegs{}, errors.New("invalid Spot budget taker")
		}
		// Use the same authoritative admission snapshot throughout this IOC
		// batch. A fee refresh must not change the arithmetic after planning.
		if !taker.TradingFeeExemptMarketMaker() {
			takerRate = trade.BuyOrder.BudgetFeeRate
		}
		n, fee, ok := risk.SpotBudgetFillCost(trade.Price, trade.Quantity, takerRate)
		if !ok || n != notional || !n.IsPositive() {
			return spotLegs{}, errors.New("invalid Spot budget fill cost")
		}
		takerFee = fee
	} else {
		takerFee = risk.SpotWalletAmount(notional.Mul(takerRate))
	}
	makerFee = risk.SpotWalletAmount(notional.Mul(makerRate))
	buyerFee, sellerFee := takerFee, makerFee
	if trade.MakerSide == models.Buy {
		buyerFee, sellerFee = makerFee, takerFee
	}
	if buyerFee.IsNegative() || sellerFee.IsNegative() || !notional.Sub(sellerFee).IsPositive() || !notional.Add(buyerFee).IsPositive() {
		return spotLegs{}, errors.New("spot settlement: invalid quote or fee")
	}
	return spotLegs{
		trade: trade, base: base, quote: quote,
		buyerID: buyerID, sellerID: sellerID,
		notional: notional, buyerFee: buyerFee, sellerFee: sellerFee,
	}, nil
}

// applyLegs moves both sides of one trade inside txn. The caller must roll
// the transaction back on error; no partial state survives that.
func applyLegs(txn *risk.Txn, l *spotLegs, holds spotHoldProgress) error {
	qty := l.trade.Quantity
	// Buyer: pays quote (notional + fee), receives base.
	var err error
	if l.trade.BuyOrder.SpotBudgetBuy {
		err = txn.DebitAvailable(l.buyerID, models.Spot, l.quote, l.notional.Add(l.buyerFee))
		if errors.Is(err, risk.ErrUnreservedBalance) {
			return &models.SpotCapacityUnavailable{OrderID: l.trade.BuyOrder.ID, Reason: "Insufficient available Spot balance for this budget."}
		}
	} else {
		l.buyerUnlock, err = holds.consume(txn, l.trade.BuyOrder, l.quote, qty, l.notional.Add(l.buyerFee))
	}
	if err != nil {
		return fmt.Errorf("debit buyer quote: %w", err)
	}
	if err := txn.Credit(l.buyerID, models.Spot, l.base, qty); err != nil {
		return fmt.Errorf("credit buyer base: %w", err)
	}
	// Seller: pays base, receives quote net of fee.
	if _, err := holds.consume(txn, l.trade.SellOrder, l.base, qty, qty); err != nil {
		return fmt.Errorf("debit seller base: %w", err)
	}
	if err := txn.Credit(l.sellerID, models.Spot, l.quote, l.notional.Sub(l.sellerFee)); err != nil {
		return fmt.Errorf("credit seller quote: %w", err)
	}
	return nil
}

// setFees records the fee amounts on the trade once its settlement is final.
func setFees(l spotLegs) {
	if l.trade.MakerSide == models.Buy {
		l.trade.MakerFeePaid, l.trade.TakerFeePaid = l.buyerFee, l.sellerFee
	} else {
		l.trade.MakerFeePaid, l.trade.TakerFeePaid = l.sellerFee, l.buyerFee
	}
}

// Settle and SettleBatch share the same protocol. In particular, attached
// exits cannot switch a FOK batch back to per-trade wallet transactions.
func (s *SpotSettlement) Settle(t *models.Trade) error {
	_, err := s.SettleBatch([]*models.Trade{t})
	return err
}

func (s *SpotSettlement) SettleBatch(trades []*models.Trade) (int, error) {
	if len(trades) == 0 {
		return 0, nil
	}
	if s.backend.Enabled() != (s.journal != nil) {
		return 0, errors.New("spot settlement requires both a wallet and a journal, or neither for in-memory matching")
	}
	var feeRates SpotFeeRates
	if s.feeSnapshot != nil {
		var err error
		feeRates, err = s.feeSnapshot()
		if err != nil || feeRates == nil {
			if trades[0] != nil && trades[0].TakerOrderID != "" {
				return 0, &models.SpotCapacityUnavailable{OrderID: trades[0].TakerOrderID, Reason: ErrSpotFeesUnavailable.Error()}
			}
			return 0, ErrSpotFeesUnavailable
		}
	}
	legs := make([]spotLegs, len(trades))
	var accounts []string
	seen := make(map[string]bool, len(trades))
	for i, t := range trades {
		if t == nil || t.ID == "" || seen[t.ID] {
			return i, errors.New("spot settlement requires unique trade IDs")
		}
		seen[t.ID] = true
		if t.Symbol != trades[0].Symbol {
			return i, fmt.Errorf("spot settle: batch mixes symbols %s and %s", trades[0].Symbol, t.Symbol)
		}
		l, err := s.prepareLegsFor(t, feeRates)
		if err != nil {
			return i, err
		}
		legs[i] = l
		accounts = append(accounts, l.buyerID, l.sellerID)
	}
	if err := validateSpotBudgetBatch(legs); err != nil {
		return 0, err
	}
	txn := s.ledger.Begin()
	defer txn.Rollback() // no-op after commit
	if s.guard != nil {
		if err := s.guard.checkNotBlocked(accounts); err != nil {
			return 0, err
		}
	}
	holds := make(spotHoldProgress)
	for i := range legs {
		if err := applyLegs(txn, &legs[i], holds); err != nil {
			return i, fmt.Errorf("spot settle batch: %w", err)
		}
	}
	// As with forced closes, keep unconfirmed balances hidden until the
	// wallet acknowledges one atomic transaction and the journal records it.
	if s.journal != nil {
		if err := s.confirmBatch(trades, legs, accounts, holds); err != nil {
			if errors.Is(err, ErrSpotUnproven) && s.guard != nil {
				s.guard.holdUntilRestart(accounts)
			}
			return 0, err
		}
	}
	if err := txn.Commit(); err != nil {
		if s.guard != nil {
			s.guard.holdUntilRestart(accounts)
		}
		return 0, fmt.Errorf("%w: local commit: %v", ErrSpotUnproven, err)
	}
	for o, state := range holds {
		o.SpotHold.Remaining = state.hold
	}
	for _, l := range legs {
		setFees(l)
	}
	return 0, nil
}

// Independently prove the aggregate spend and quantity before taking the
// wallet lock. This also guards a future planner from accidentally overspending.
func validateSpotBudgetBatch(legs []spotLegs) error {
	var budgetOrder *models.Order
	var spend, qty fixedpoint.Fixed
	for _, l := range legs {
		buyer := l.trade.BuyOrder
		if !buyer.SpotBudgetBuy {
			continue
		}
		if budgetOrder == nil {
			budgetOrder = buyer
		}
		cost := l.notional.Add(l.buyerFee)
		if buyer != budgetOrder || qty > buyer.Quantity || spend > buyer.Budget ||
			l.trade.Quantity > buyer.Quantity-qty || !cost.IsPositive() || cost > buyer.Budget-spend {
			return errors.New("Spot budget fill plan exceeds order budget or quantity")
		}
		spend += cost
		qty += l.trade.Quantity
	}
	if budgetOrder != nil {
		if qty != budgetOrder.Quantity {
			return errors.New("Spot budget fill plan has an incomplete execution quantity")
		}
		for _, l := range legs {
			if l.trade.BuyOrder != budgetOrder {
				return errors.New("Spot budget fill plan mixes takers")
			}
		}
	}
	return nil
}

func (s *SpotSettlement) confirmBatch(trades []*models.Trade, amounts []spotLegs, accounts []string, holds spotHoldProgress) error {
	var p intentPayload
	p.Post = &PostState{Orders: capturePostOrders(trades, nil)}
	byID := make(map[string]fixedpoint.Fixed, len(holds))
	for o, state := range holds {
		byID[o.ID] = state.hold
	}
	for i, post := range p.Post.Orders {
		if value, ok := byID[post.ID]; ok {
			p.Post.Orders[i].SpotHoldRemaining = &value
		}
	}
	for _, l := range amounts {
		t := l.trade
		if t.BuyOrder.ID == "" || t.SellOrder.ID == "" {
			return errors.New("spot settlement requires order IDs for recovery")
		}
		p.TradeIDs = append(p.TradeIDs, t.ID)
		if work, ok := models.NewProtectionIntent(t.BuyOrder, t.ID, models.OpenedProtection{Quantity: t.Quantity}); ok {
			p.Protection = append(p.Protection, work)
		}
		add := func(order *models.Order, asset, op string, value fixedpoint.Fixed) {
			leg := backendclient.FillLeg{UserID: order.AccountID, Market: string(models.Spot), Asset: asset, Op: op, Amount: backendclient.ToRawUnits(value)}
			if order.Type == models.FOK && (op == "settle_locked" || op == "unlock") {
				leg.SpotFOKOrderID = order.ID
			}
			p.Legs = append(p.Legs, leg)
		}
		buyerOp := "settle_locked"
		if t.BuyOrder.SpotBudgetBuy {
			buyerOp = "debit_spot_free"
		}
		add(t.BuyOrder, l.quote, buyerOp, l.notional.Add(l.buyerFee))
		add(t.SellOrder, l.base, "settle_locked", t.Quantity)
		add(t.BuyOrder, l.base, "credit", t.Quantity)
		add(t.SellOrder, l.quote, "credit", l.notional.Sub(l.sellerFee))
		if l.buyerUnlock.IsPositive() {
			add(t.BuyOrder, l.quote, "unlock", l.buyerUnlock)
		}
		// Spot fees were already deducted from the quote flows above. Route
		// them (without another debit) in the same transaction as the fills.
		fee := func(account string, value fixedpoint.Fixed) {
			if value.IsPositive() {
				p.Fees = append(p.Fees, backendclient.FillFee{PayerUserID: account, Asset: l.quote, Amount: backendclient.ToRawUnits(value), Category: "spot", TradeRef: t.ID})
			}
		}
		fee(l.buyerID, l.buyerFee)
		fee(l.sellerID, l.sellerFee)
	}
	key := atomicSpotPrefix + batchEffectID(trades)
	payload, fp, err := encodeIntentWithTrades(p.Legs, p.Fees, p.TradeIDs, p.Post, p.Protection)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	inserted, state, err := s.journal.BeginWithProtection(ctx, key, accounts, fp, payload, p.Protection)
	cancel()
	if err != nil {
		return fmt.Errorf("%w: journal begin: %v", ErrSpotUnproven, err)
	}
	if !inserted {
		return fmt.Errorf("%w: effect %s already %s", ErrSpotUnproven, key, state)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	err = s.backend.SettleFillIdempotent(ctx, p.Legs, p.Fees, key)
	cancel()
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err != nil {
		if marker := s.journal.MarkBlocked(ctx, key, err.Error()); marker != nil {
			return fmt.Errorf("%w: wallet: %v; recording hold: %v", ErrSpotUnproven, err, marker)
		}
		return fmt.Errorf("%w: wallet: %v", ErrSpotUnproven, err)
	}
	if err := s.journal.MarkApplied(ctx, key); err != nil {
		return fmt.Errorf("%w: journal acknowledgement: %v", ErrSpotUnproven, err)
	}
	return nil
}

func parseSymbol(symbol string) (base, quote string, err error) {
	parts := strings.SplitN(symbol, "-", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("invalid symbol format %q: expected BASE-QUOTE", symbol)
	}
	return parts[0], parts[1], nil
}

// Ensure SpotSettlement satisfies the Handler interface.
var _ Handler = (*SpotSettlement)(nil)
