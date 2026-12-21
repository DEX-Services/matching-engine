package main

import (
	"context"
	"errors"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// Dedicated bounded paired-close input, not a generic reduction placed in the
// normal order dispatcher. The canonical wallet must independently issue it
// for two exact, distinct owned lots and full-lot voluntary closing only.
type standardV2CloseLeg struct {
	LotID, Account, OrderID string
	Version                 int64
	LimitRaw                int64
}
type standardV2ClosePair struct {
	Scope       futuresV2Scope
	Long, Short standardV2CloseLeg
	QtyRaw      int64
	// The operator's admitted order order fixes the resting maker. Economics
	// still use the actual native Book execution, not a requested price.
	LongMaker bool
}
type standardV2PairedCloseCandidate struct {
	Pair                  standardV2ClosePair
	TradeID, ExecutedAt   string
	PriceRaw, QuantityRaw int64
}

func (p standardV2ClosePair) effectID() string {
	// One effect identity per pair of owned lot versions, regardless of a
	// changed price, close order ref, transient trade ID or writer restart.
	return "close-" + standardV2Hash(struct {
		Version                              int
		Release, Contract, LongLot, ShortLot string
		LongVersion, ShortVersion            int64
	}{1, p.Scope.Release, p.Scope.Symbol, p.Long.LotID, p.Short.LotID, p.Long.Version, p.Short.Version})
}
func (p standardV2ClosePair) valid(scope futuresV2Scope) bool {
	return futuresv2scope.EligibleContract(scope.Symbol) && p.validExact(scope)
}

func (p standardV2ClosePair) validExact(scope futuresV2Scope) bool {
	if p.Scope != scope || scope.Epoch < 1 || scope.DrainOnly ||
		!v2DispatchID.MatchString(scope.Release) || !v2DispatchID.MatchString(scope.Writer) || !v2DispatchID.MatchString(scope.Checkpoint) ||
		p.QtyRaw <= 0 || p.Long.LotID == p.Short.LotID || p.Long.Account == p.Short.Account || p.Long.OrderID == p.Short.OrderID ||
		p.Long.LimitRaw > p.Short.LimitRaw {
		return false
	}
	for _, l := range []standardV2CloseLeg{p.Long, p.Short} {
		if l.Version != 1 || l.LimitRaw <= 0 || !v2DispatchID.MatchString(l.LotID) || !v2DispatchID.MatchString(l.Account) ||
			!v2DispatchID.MatchString(l.OrderID) {
			return false
		}
	}
	return true
}

type standardV2PairedCloseAuthority interface {
	AssertCurrent(context.Context, futuresV2Scope) error
	PreparePairedClose(context.Context, standardV2PairedCloseCandidate, string) (standardV2PreparedExecution, error)
	ConfirmPairedClose(context.Context, futuresV2Scope, string) (standardV2CommittedExecution, error)
}
type standardV2PairedCloseGate struct {
	ctx       context.Context
	authority standardV2PairedCloseAuthority
	execute   func(context.Context, wallet.Command) (wallet.Receipt, error)
	p         standardV2ClosePair
	closed    bool
}

func (g *standardV2PairedCloseGate) ReduceOnlyCapacity(o *models.Order) (fp.Fixed, string) {
	if g.closed || o == nil || !o.ReduceOnly || o.Symbol != g.p.Scope.Symbol {
		return 0, ""
	}
	for _, l := range []standardV2CloseLeg{g.p.Long, g.p.Short} {
		if o.ID == l.OrderID && o.AccountID == l.Account && o.ReduceOnlyGeneration == l.LotID {
			return fp.Fixed(g.p.QtyRaw), l.LotID
		}
	}
	return 0, ""
}
func (g *standardV2PairedCloseGate) Settle(t *models.Trade) error {
	p := g.p
	if g.closed || t == nil || t.BuyOrder == nil || t.SellOrder == nil || t.Symbol != p.Scope.Symbol || t.Market != models.Futures ||
		int64(t.Quantity) != p.QtyRaw || len(t.PeerReductions) != 0 || t.ExecutedAt.IsZero() || !v2DispatchID.MatchString(t.ID) {
		return errV2Conflict
	}
	for _, q := range []struct {
		o    *models.Order
		l    standardV2CloseLeg
		side models.OrderSide
	}{
		{t.SellOrder, p.Long, models.Sell}, {t.BuyOrder, p.Short, models.Buy},
	} {
		if q.o.ID != q.l.OrderID || q.o.AccountID != q.l.Account || q.o.Side != q.side || q.o.Market != models.Futures ||
			q.o.Symbol != t.Symbol || q.o.Type != models.Limit || q.o.TimeInForce != models.GTC ||
			q.o.MarginMode != models.MarginIsolated || !q.o.ReduceOnly || q.o.ReduceOnlyGeneration != q.l.LotID ||
			int64(q.o.Price) != q.l.LimitRaw || int64(q.o.Quantity) != p.QtyRaw || q.o.Filled != 0 || q.o.Budget != 0 {
			return errV2Conflict
		}
	}
	maker, taker, makerSide, makerPx := p.Short.OrderID, p.Long.OrderID, models.Buy, p.Short.LimitRaw
	if p.LongMaker {
		maker, taker, makerSide, makerPx = p.Long.OrderID, p.Short.OrderID, models.Sell, p.Long.LimitRaw
	}
	if t.MakerOrderID != maker || t.TakerOrderID != taker || t.MakerSide != makerSide || int64(t.Price) != makerPx {
		return errV2Conflict
	}
	if e := g.authority.AssertCurrent(g.ctx, p.Scope); e != nil {
		return errV2LaneAuthority
	}
	c := standardV2PairedCloseCandidate{Pair: p, TradeID: t.ID, ExecutedAt: t.ExecutedAt.UTC().Format(time.RFC3339Nano),
		PriceRaw: int64(t.Price), QuantityRaw: int64(t.Quantity)}
	digest := standardV2Hash(c)
	proof, e := g.authority.PreparePairedClose(g.ctx, c, digest)
	if e != nil {
		if wallet.IsOwnedCancelDenied(e) {
			return errV2Conflict
		}
		if errors.Is(e, wallet.ErrUnknown) {
			return wallet.ErrUnknown
		}
		return errV2LaneAuthority
	}
	if proof.Fence != p.Scope || proof.CandidateDigest != digest || proof.EffectID != p.effectID() ||
		!v2DispatchID.MatchString(proof.EvidenceID) {
		return errV2LaneAuthority
	}
	cmd := wallet.Command{Version: wallet.Version, Kind: "execute", EffectID: proof.EffectID, Symbol: p.Scope.Symbol, EvidenceID: proof.EvidenceID}
	r, e := g.execute(g.ctx, cmd)
	if e != nil {
		var rejected *wallet.Rejected
		if errors.As(e, &rejected) {
			return errV2Conflict
		}
		return wallet.ErrUnknown
	}
	if r.EffectID != cmd.EffectID || r.Kind != cmd.Kind || r.Symbol != cmd.Symbol || r.EvidenceID != cmd.EvidenceID ||
		r.Status != "applied" || r.Version < 1 || r.RevenueRaw != 0 || r.UnfundedRaw != 0 || r.TreasuryRaw != 0 || r.RecoveredProfitRaw != 0 ||
		r.IncidentID != "" || r.WindowID != "" {
		return wallet.ErrUnknown
	}
	a, e := g.authority.ConfirmPairedClose(g.ctx, p.Scope, cmd.EffectID)
	if e != nil || a.Fence != p.Scope || a.CandidateDigest != digest || a.EffectID != cmd.EffectID || a.EvidenceID != cmd.EvidenceID ||
		a.TradeID != t.ID || g.authority.AssertCurrent(g.ctx, p.Scope) != nil {
		return wallet.ErrUnknown
	}
	g.closed = true
	return nil
}

// An unmounted standard component: a private one-pair native Book mirror.
// Its only allowed publisher is the canonical wallet outbox; it never emits a
// public trade itself, reuses V1, or represents authority to activate V2.
func matchStandardV2PairedClose(ctx context.Context, legacy *matching.Registry, p standardV2ClosePair,
	a standardV2PairedCloseAuthority, client *wallet.Client, lease wallet.Lease) (*models.Trade, error) {
	if client == nil || !lease.Matches(p.Scope.Symbol, p.Scope.Writer, p.Scope.Epoch) {
		return nil, errV2LaneAuthority
	}
	return rehearseStandardV2PairedClose(ctx, legacy, p, a, client, lease, standardV2MirrorEvents{})
}
func rehearseStandardV2PairedClose(ctx context.Context, legacy *matching.Registry, p standardV2ClosePair,
	a standardV2PairedCloseAuthority, client standardV2WalletExecutor, lease wallet.Lease, pub matching.EventPublisher) (*models.Trade, error) {
	if client == nil || !p.valid(p.Scope) {
		return nil, errV2LaneAuthority
	}
	return matchExactHeldPairedBook(ctx, legacy, p, a, func(c context.Context, cmd wallet.Command) (wallet.Receipt, error) {
		return client.Execute(c, lease, cmd)
	}, pub)
}

func matchExactHeldPairedBook(ctx context.Context, legacy *matching.Registry, p standardV2ClosePair, a standardV2PairedCloseAuthority,
	execute func(context.Context, wallet.Command) (wallet.Receipt, error), pub matching.EventPublisher) (*models.Trade, error) {
	if ctx == nil || legacy == nil || a == nil || execute == nil || pub == nil || !p.validExact(p.Scope) ||
		!errors.Is(legacy.CheckLegacyBook(p.Scope.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
		return nil, errV2LaneAuthority
	}
	ctx, stop := context.WithTimeout(ctx, 7*time.Second)
	defer stop()
	if a.AssertCurrent(ctx, p.Scope) != nil {
		return nil, errV2LaneAuthority
	}
	g := &standardV2PairedCloseGate{ctx: ctx, authority: a, execute: execute, p: p}
	book := matching.NewEngine(p.Scope.Symbol, models.Futures, pub, g, nil, 0)
	defer book.Stop()
	order := func(l standardV2CloseLeg, side models.OrderSide) *models.Order {
		return &models.Order{ID: l.OrderID, AccountID: l.Account, Symbol: p.Scope.Symbol, Market: models.Futures, Side: side,
			Type: models.Limit, TimeInForce: models.GTC, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD",
			Price: fp.Fixed(l.LimitRaw), Quantity: fp.Fixed(p.QtyRaw), ReduceOnly: true, ReduceOnlyGeneration: l.LotID,
			Status: models.StatusPending, CreatedAt: time.Now().UTC()}
	}
	maker, taker := order(p.Short, models.Buy), order(p.Long, models.Sell)
	if p.LongMaker {
		maker, taker = taker, maker
	}
	if fills, m, e := book.SubmitSnapshot(maker); e != nil || m == nil || m.Status != models.StatusOpen || len(fills) != 0 {
		return nil, errV2LaneAuthority
	}
	fills, t, e := book.SubmitSnapshot(taker)
	if e != nil {
		return nil, e
	}
	if !g.closed || len(fills) != 1 || t == nil || t.Status != models.StatusFilled || len(book.AllOrders()) != 0 || book.IsHalted() {
		return nil, wallet.ErrUnknown
	}
	return fills[0], nil
}
