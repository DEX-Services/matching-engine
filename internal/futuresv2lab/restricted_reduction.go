//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/google/uuid"
)

type restrictedReductionIntent struct {
	window                        RestrictedWindow
	maker, taker, buyLot, sellLot string
	qty, price                    fixedpoint.Fixed
}

// RestrictedClose is a trusted local coordinator request. Account comes
// from the authenticated owner, not a caller-supplied order account field.
// The maker is an already genuine, owned, generation-bound resting order.
type RestrictedClose struct {
	Symbol, Account, Lot, RestingOrder string
	LimitPrice                         fixedpoint.Fixed
}

// CommitFundedReduction reconciles just one narrow, scoped mutually reducing
// pair in the halted market. Ordinary order entry stays halted. The exact
// visible native maker is the only order in this supported fixture lane; it
// is neither repriced nor replaced with a synthetic order. If more depth or
// unrelated exposure exists, this candidate must not skip queued orders.
//
// The disposable internal matcher never publishes; a signed wallet commit
// (including window-version CAS, owned same-contract lots, and cash) is
// required before removing the real maker and returning any actual fill.
func (m *RestrictedMarket) CommitFundedReduction(ctx context.Context, req RestrictedClose) ([]*models.Trade, error) {
	if m == nil || ctx == nil || req.Symbol != m.symbol || !recoveryID(req.Account) || !recoveryID(req.Lot) || !recoveryID(req.RestingOrder) || req.LimitPrice <= 0 {
		return nil, ErrMarketScope
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.recovered == nil || !m.engine.IsHalted() {
		return nil, ErrMarketFundingHalt
	}
	w, e := m.wallet.CurrentRestrictedWindow(ctx, m.symbol)
	if e != nil || !m.validWindow(w, time.Now()) {
		return nil, ErrMarketWindowProof
	}
	m.known = &w
	orders := m.engine.AllOrders()
	if len(orders) != 1 || orders[0] == nil {
		return nil, ErrMarketFundingHalt
	}
	maker := orders[0]
	if !maker.ReduceOnly || maker.ID != req.RestingOrder || maker.AccountID == req.Account || maker.Symbol != m.symbol || maker.Market != models.Futures ||
		maker.Type != models.Limit || maker.TimeInForce != models.GTC || maker.Filled != 0 || maker.Price <= 0 {
		return nil, ErrMarketFundingHalt
	}
	a, ok := m.recovered.RecoveredLot(req.Lot)
	b, other := m.recovered.RecoveredLot(maker.ReduceOnlyGeneration)
	if !ok || !other || a.UserID != req.Account || b.UserID != maker.AccountID || a.Side == b.Side || a.QuantityRaw != b.QuantityRaw ||
		a.QuantityRaw != int64(maker.Quantity) || a.EntryNotionalRaw != b.EntryNotionalRaw {
		return nil, ErrMarketFundingHalt
	}
	taker, bind, e := m.recovered.RecoveredReduceOnly(uuid.NewString(), a.UserID, a.LotID, maker.Quantity, req.LimitPrice)
	if e != nil || taker.Side == maker.Side || (taker.Side == models.Buy && maker.Price > req.LimitPrice) || (taker.Side == models.Sell && maker.Price < req.LimitPrice) {
		return nil, ErrMarketFundingHalt
	}
	s := m.settlement
	s.mu.Lock()
	old, has := s.bound[maker.ID]
	if !has || !old.Reduce || old.LotID != b.LotID || old.Version != b.Version || old.Remaining != maker.Quantity || old.Side != maker.Side ||
		s.windowIntent != nil || s.markIntent != nil || s.force != nil {
		s.mu.Unlock()
		return nil, ErrMarketFundingHalt
	}
	buy, sell := a.LotID, b.LotID
	if taker.Side == models.Sell {
		buy, sell = sell, buy
	}
	s.windowIntent = &restrictedReductionIntent{window: w, maker: maker.ID, taker: taker.ID, buyLot: buy, sellLot: sell, qty: maker.Quantity, price: maker.Price}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.windowIntent = nil; s.mu.Unlock() }()
	if e = s.Bind(bind); e != nil {
		return nil, e
	}
	shadow := s.NewBook()
	defer shadow.Stop()
	makerCopy := maker.Copy()
	makerCopy.Status = models.StatusPending
	if t, o, e := shadow.SubmitSnapshot(makerCopy); e != nil || len(t) != 0 || o == nil || o.Status != models.StatusOpen {
		return nil, ErrMarketFundingHalt
	}
	t, _, e := shadow.SubmitSnapshot(taker)
	if e != nil {
		return nil, e
	}
	if len(t) != 1 || t[0] == nil || t[0].MakerOrderID != maker.ID || t[0].TakerOrderID != taker.ID || t[0].Price != maker.Price || t[0].Quantity != maker.Quantity {
		return nil, ErrMarketFundingHalt
	}
	if gone, e := m.engine.Cancel(maker.ID); gone == nil || e != nil {
		// Wallet was already committed. Do not hide the execution or
		// resume the original Book; the caller must reconcile ownership.
		return t, ErrMarketCancellationPending
	}
	return t, nil
}
