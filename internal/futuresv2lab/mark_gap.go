//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"math/big"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/models"
	"github.com/google/uuid"
)

var ErrMarkedGapDenied = errors.New("fresh mark and a wallet-backed exact forced reduction could not be established")

// MarkRiskApproval is a server-owned, time-limited maintenance decision for
// an exact symbol and the owned lot's already frozen policy. It grants no cash.
type MarkRiskApproval struct {
	Symbol, PolicyID string
	MaintenanceRate  int64
	ExpiresAt        time.Time
}

type MarkRiskReader interface {
	ReadMarkRisk(context.Context, string, string) (MarkRiskApproval, error)
}

// MarkedGapPlan is selected inside the trusted tagged matcher coordinator,
// not exposed to the web or customer. It holds no price or money.
type MarkedGapPlan struct {
	ForcedLotID, RestingOrderID, IncidentID string
}

type markedGapIntent struct {
	maker, taker, forcedLot, oppositeLot, mode, incident string
	side                                                 models.OrderSide
	actualPrice, quantity                                fixedpoint.Fixed
	expires                                              time.Time
	markPrice                                            fixedpoint.Fixed
	observed                                             time.Time
	policy                                               string
}

// ExecuteMarkedGap reads the actual marketdata ticker, evaluates MMR, and
// sends a bounded reduce-only IOC against a real native resting reduction.
// An index/mark, liquidity indication, canceled order or rejected settlement
// is never reconstructed as a historical execution. The genuine signed
// wallet must derive and fund any eligible gap in its own transaction.
// Caller must already have exclusive ownership of this Book and writer.
// This scoped mode does not bypass a halted matcher or invent counterparties.
func (b *RecoveredBook) ExecuteMarkedGap(ctx context.Context, market *marketdata.Service, policy MarkRiskReader, plan MarkedGapPlan) ([]*models.Trade, error) {
	if b == nil || b.Engine == nil || b.Settlement == nil || ctx == nil || market == nil || policy == nil ||
		!recoveryID(plan.IncidentID) || !recoveryID(plan.RestingOrderID) || !recoveryID(plan.ForcedLotID) {
		return nil, ErrMarkedGapDenied
	}
	b.markedMu.Lock()
	defer b.markedMu.Unlock()
	if b.Engine.IsHalted() || ctx.Err() != nil {
		return nil, ErrMarkedGapDenied
	}
	s := b.Settlement
	l, ok := b.RecoveredLot(plan.ForcedLotID)
	if !ok {
		return nil, ErrMarkedGapDenied
	}
	p, e := policy.ReadMarkRisk(ctx, s.symbol, l.PolicyID)
	now := time.Now()
	if e != nil || p.Symbol != s.symbol || p.PolicyID != l.PolicyID || !p.ExpiresAt.After(now) ||
		p.ExpiresAt.Sub(now) > time.Minute || p.MaintenanceRate <= 0 || p.MaintenanceRate >= releaseRateScale {
		return nil, ErrMarkedGapDenied
	}
	tick, e := market.Ticker(s.symbol, models.Futures)
	if e != nil || tick == nil || tick.Symbol != s.symbol || tick.Market != models.Futures || tick.MarkPrice <= 0 ||
		tick.LastTradeAt.IsZero() || tick.LastTradeAt.After(now) || now.Sub(tick.LastTradeAt) > 30*time.Second {
		return nil, ErrMarkedGapDenied
	}
	// Use monotonically observed trade timestamps within this exact owned
	// Book. A late earlier tick cannot regain authority merely because its
	// timestamp is still within the maximum age. This is not yet a durable
	// external-feed source sequence across matcher restarts.
	if tick.LastTradeAt.Before(b.markedLatest) || (tick.LastTradeAt.Equal(b.markedLatest) && tick.MarkPrice != b.markedPrice) {
		return nil, ErrMarkedGapDenied
	}
	b.markedLatest, b.markedPrice = tick.LastTradeAt, tick.MarkPrice
	n, e := releaseProduct(l.QuantityRaw, int64(tick.MarkPrice), releaseNotionalDen, false, false)
	if e != nil || n <= 0 {
		return nil, ErrMarkedGapDenied
	}
	mmr, e := releaseProduct(n, p.MaintenanceRate, releaseRateScale, false, true)
	equity := markedEquity(l, n)
	if e != nil || equity == nil || equity.Cmp(big.NewInt(mmr)) > 0 {
		return nil, ErrMarkedGapDenied
	}
	sell := l.Side == "LONG"
	side := models.Buy
	tol := fixedpoint.MustFromString("1.01")
	if sell {
		side = models.Sell
		tol = fixedpoint.MustFromString("0.99")
	}
	bound := tick.MarkPrice.Mul(tol)
	if bound <= 0 {
		return nil, ErrMarkedGapDenied
	}
	var crossing int
	for _, o := range b.Engine.AllOrders() {
		if o == nil || o.Side == side || o.Symbol != s.symbol || o.Market != models.Futures {
			continue
		}
		if (sell && o.Price >= bound) || (!sell && o.Price <= bound) {
			crossing++
			if o.ID != plan.RestingOrderID || !o.ReduceOnly || o.Type != models.Limit {
				return nil, ErrMarkedGapDenied
			}
		}
	}
	if crossing != 1 {
		return nil, ErrMarkedGapDenied
	}
	maker, ok := b.Engine.OrderByID(plan.RestingOrderID)
	if !ok || maker == nil || maker.Price <= 0 || maker.AccountID == l.UserID ||
		int64(maker.Quantity.Sub(maker.Filled)) != l.QuantityRaw {
		return nil, ErrMarkedGapDenied
	}
	other, ok := b.RecoveredLot(maker.ReduceOnlyGeneration)
	if !ok || other.UserID != maker.AccountID || other.Side == l.Side || other.QuantityRaw != l.QuantityRaw || other.EntryNotionalRaw != l.EntryNotionalRaw {
		return nil, ErrMarkedGapDenied
	}
	priceNotional, e := releaseProduct(l.QuantityRaw, int64(maker.Price), releaseNotionalDen, true, false)
	if e != nil || priceNotional <= 0 {
		return nil, ErrMarkedGapDenied
	}
	// At an actual bankruptcy-or-worse normal execution the tagged wallet
	// gap bridge is the only added lane. Solvent ordinary liquidation fee
	// economics are a separate policy; don't silently route this to it.
	atFill := markedEquity(l, priceNotional)
	if atFill == nil || atFill.Sign() >= 0 {
		return nil, ErrMarkedGapDenied
	}
	oid := uuid.NewString()
	order, binding, e := b.RecoveredReduceOnly(oid, l.UserID, l.LotID, fixedpoint.Fixed(l.QuantityRaw), bound)
	if e != nil || order.Side != side {
		return nil, ErrMarkedGapDenied
	}
	s.mu.Lock()
	a, ok := s.bound[maker.ID]
	if !ok || !a.Reduce || a.LotID != other.LotID || a.Version != other.Version || a.Account != other.UserID ||
		a.Remaining != fixedpoint.Fixed(other.QuantityRaw) || a.Side != maker.Side || s.markIntent != nil || s.force != nil {
		s.mu.Unlock()
		return nil, ErrMarkedGapDenied
	}
	s.markIntent = &markedGapIntent{maker: maker.ID, taker: oid, forcedLot: l.LotID, oppositeLot: other.LotID, mode: "bankruptcy-gap",
		incident: plan.IncidentID, side: side, actualPrice: maker.Price, quantity: order.Quantity, expires: minTime(p.ExpiresAt, tick.LastTradeAt.Add(30*time.Second)),
		markPrice: tick.MarkPrice, observed: tick.LastTradeAt, policy: p.PolicyID}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.markIntent = nil; s.mu.Unlock() }()
	if e = s.Bind(binding); e != nil {
		return nil, e
	}
	trades, _, e := b.Engine.SubmitSnapshot(order)
	if e != nil {
		// The wallet outcome can be unknown. Existing native matching
		// halts and guards publication; never synthesize another trade.
		return trades, e
	}
	if len(trades) != 1 || trades[0] == nil || trades[0].MakerOrderID != maker.ID || trades[0].TakerOrderID != oid ||
		trades[0].Price != maker.Price || trades[0].Quantity != order.Quantity {
		b.Engine.Halt()
		return nil, ErrMarkedGapDenied
	}
	// Wallet committed the genuine execution plus a pending gap. Explicitly
	// quarantine this native contract before another coordinator pass.
	b.Engine.Halt()
	return trades, nil
}

func markedEquity(l RecoveryLot, n int64) *big.Int {
	if n <= 0 {
		return nil
	}
	p := new(big.Int).Sub(big.NewInt(n), big.NewInt(l.EntryNotionalRaw))
	switch l.Side {
	case "LONG":
	case "SHORT":
		p.Neg(p)
	default:
		return nil
	}
	return p.Add(p, big.NewInt(l.RiskRaw))
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
