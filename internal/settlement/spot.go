package settlement

import (
	"context"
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
	ledger  *risk.Ledger
	backend *backendclient.Client
	fees    FeeLookup
	journal *settlejournal.Store
}

// SetJournal enables proof for Spot trades involving native attached orders.
func (s *SpotSettlement) SetJournal(j *settlejournal.Store) { s.journal = j }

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
}

func (s *SpotSettlement) prepareLegs(trade *models.Trade) (spotLegs, error) {
	if trade.BuyOrder == nil || trade.SellOrder == nil {
		return spotLegs{}, fmt.Errorf("spot settle: missing order references on trade %s", trade.ID)
	}
	base, quote, err := parseSymbol(trade.Symbol)
	if err != nil {
		return spotLegs{}, err
	}
	notional := trade.Price.Mul(trade.Quantity)
	buyerID := trade.BuyOrder.AccountID
	sellerID := trade.SellOrder.AccountID

	// Resolve fees. Maker fee applies to the resting side, taker to the aggressor.
	makerAccountID, takerAccountID := sellerID, buyerID
	if trade.MakerSide == models.Buy {
		makerAccountID, takerAccountID = buyerID, sellerID
	}
	var makerFee, takerFee fixedpoint.Fixed
	if s.fees != nil {
		makerRate, _ := s.fees(trade.Symbol, trade.Market, makerAccountID)
		_, takerRate := s.fees(trade.Symbol, trade.Market, takerAccountID)
		makerFee = notional.Mul(makerRate)
		takerFee = notional.Mul(takerRate)
	}
	buyerFee, sellerFee := takerFee, makerFee
	if trade.MakerSide == models.Buy {
		buyerFee, sellerFee = makerFee, takerFee
	}
	return spotLegs{
		trade: trade, base: base, quote: quote,
		buyerID: buyerID, sellerID: sellerID,
		notional: notional, buyerFee: buyerFee, sellerFee: sellerFee,
	}, nil
}

// applyLegs moves both sides of one trade inside txn. The caller must roll
// the transaction back on error; no partial state survives that.
func applyLegs(txn *risk.Txn, l spotLegs) error {
	qty := l.trade.Quantity
	// Buyer: pays quote (notional + fee), receives base.
	if err := txn.Debit(l.buyerID, models.Spot, l.quote, l.notional.Add(l.buyerFee)); err != nil {
		return fmt.Errorf("debit buyer quote: %w", err)
	}
	if err := txn.Credit(l.buyerID, models.Spot, l.base, qty); err != nil {
		return fmt.Errorf("credit buyer base: %w", err)
	}
	// Seller: pays base, receives quote net of fee.
	if err := txn.Debit(l.sellerID, models.Spot, l.base, qty); err != nil {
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

// persist writes both legs of a trade to the backend as one transaction.
func (s *SpotSettlement) persist(l spotLegs) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The trade ID is the idempotency unit: a retry of this trade reuses it,
	// so the backend applies the legs at most once. IDs are per-process UUIDs,
	// so this does not protect against re-matching after an engine restart.
	return s.backend.SettleSpot(ctx, "spot-trade:"+l.trade.ID, l.buyerID, l.sellerID, l.base, l.quote,
		backendclient.ToRawUnits(l.trade.Quantity),
		backendclient.ToRawUnits(l.notional.Add(l.buyerFee)),
		backendclient.ToRawUnits(l.notional.Sub(l.sellerFee)),
		backendclient.ToRawUnits(l.buyerFee),
		backendclient.ToRawUnits(l.sellerFee))
}

// Settle debits and credits both sides of the trade atomically in the ledger.
// It is called inside the matching goroutine — no external locking needed.
//
// The backend write happens first, so a backend failure leaves the in-memory
// ledger untouched. The ledger steps run in one Txn, so a failure part-way
// through is rolled back instead of leaving one side applied.
func (s *SpotSettlement) Settle(trade *models.Trade) error {
	if s.journal != nil && spotProtectionTrade(trade) {
		_, err := s.settleProtectionBatch([]*models.Trade{trade})
		return err
	}
	l, err := s.prepareLegs(trade)
	if err != nil {
		return err
	}
	if err := s.persist(l); err != nil {
		return fmt.Errorf("spot settle backend: %w", err)
	}
	txn := s.ledger.Begin()
	if err := applyLegs(txn, l); err != nil {
		_ = txn.Rollback()
		return fmt.Errorf("spot settle: %w", err)
	}
	if err := txn.Commit(); err != nil {
		return fmt.Errorf("spot settle commit: %w", err)
	}
	setFees(l)
	return nil
}

// SettleBatch settles several fills of one symbol as a unit, for a multi-fill
// FOK order. All legs are validated first. Then every trade's ledger steps run
// in a single Txn, so a failure in any trade leaves no balance changed.
//
// Backend writes run after the ledger commit, because a backend call cannot be
// rolled back. If a backend write fails here, the ledger stays committed and
// the function returns that trade's index with the error. The caller halts the
// symbol. This durability gap is documented and is not crash-safe.
func (s *SpotSettlement) SettleBatch(trades []*models.Trade) (int, error) {
	if len(trades) == 0 {
		return 0, nil
	}
	if s.journal != nil {
		for _, t := range trades {
			if spotProtectionTrade(t) {
				return s.settleProtectionBatch(trades)
			}
		}
	}
	legs := make([]spotLegs, len(trades))
	for i, t := range trades {
		if t.Symbol != trades[0].Symbol {
			return i, fmt.Errorf("spot settle: batch mixes symbols %s and %s", trades[0].Symbol, t.Symbol)
		}
		l, err := s.prepareLegs(t)
		if err != nil {
			return i, err
		}
		legs[i] = l
	}

	txn := s.ledger.Begin()
	for i, l := range legs {
		if err := applyLegs(txn, l); err != nil {
			_ = txn.Rollback()
			return i, fmt.Errorf("spot settle batch: %w", err)
		}
	}
	if err := txn.Commit(); err != nil {
		return len(trades) - 1, fmt.Errorf("spot settle commit: %w", err)
	}
	for _, l := range legs {
		setFees(l)
	}
	for i, l := range legs {
		if err := s.persist(l); err != nil {
			return i, fmt.Errorf("spot settle backend after ledger commit: %w", err)
		}
	}
	return 0, nil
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
