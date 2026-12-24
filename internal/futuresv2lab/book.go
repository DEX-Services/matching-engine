//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type MatchEvidence struct {
	Symbol                   string `json:"symbol"`
	BuyOrderID               string `json:"buyOrderId"`
	SellOrderID              string `json:"sellOrderId"`
	BuyLotID                 string `json:"buyLotId"`
	SellLotID                string `json:"sellLotId"`
	QtyRaw                   int64  `json:"qtyRaw"`
	PriceRaw                 int64  `json:"priceRaw"`
	MakerSide                string `json:"makerSide"`
	BuyVersion               int64  `json:"buyVersion"`
	SellVersion              int64  `json:"sellVersion"`
	BuyReduce                bool   `json:"buyReduce"`
	SellReduce               bool   `json:"sellReduce"`
	Mode                     string `json:"mode,omitempty"`
	ForcedSide               string `json:"forcedSide,omitempty"`
	NormalExecutionExhausted bool   `json:"normalExecutionExhausted,omitempty"`
	IncidentID               string `json:"incidentId,omitempty"`
	MarkPriceRaw             int64  `json:"markPriceRaw,omitempty"`
	ObservedAtUnixNano       int64  `json:"observedAtUnixNano,omitempty"`
	PolicyID                 string `json:"policyId,omitempty"`
}

// EvidenceWriter is a trusted matcher fixture channel separate from the
// settlement HTTP route. There is no HTTP request that accepts wallet amounts
// or registers matching proofs. Writer must commit immutable storage first.
type EvidenceWriter interface {
	RecordMatch(context.Context, string, MatchEvidence) error
}

type Binding struct {
	OrderID, Account, LotID string
	Side                    models.OrderSide
	Version                 int64
	Remaining               fixedpoint.Fixed
	Reduce                  bool
}

// Settlement only holds native order metadata. All money and durable lot
// transitions occur in the real V2 standard wallet, not a matching-side ledger.
type Settlement struct {
	ctx          context.Context
	symbol       string
	writer       EvidenceWriter
	wallet       *Client
	mu           sync.Mutex
	bound        map[string]Binding
	markIntent   *markedGapIntent
	windowIntent *restrictedReductionIntent
	force        *struct {
		incident, buy, sell string
		side                models.OrderSide
	}
}

func NewSettlement(ctx context.Context, symbol string, w EvidenceWriter, c *Client) (*Settlement, error) {
	if ctx == nil || !id.MatchString(symbol) || w == nil || c == nil {
		return nil, errors.New("matching proof runtime incomplete")
	}
	return &Settlement{ctx: ctx, symbol: symbol, writer: w, wallet: c, bound: make(map[string]Binding)}, nil
}
func (s *Settlement) Bind(b Binding) error {
	if !id.MatchString(b.OrderID) || !id.MatchString(b.Account) || !id.MatchString(b.LotID) ||
		(b.Side != models.Buy && b.Side != models.Sell) || b.Version < 1 || b.Version >= math.MaxInt64 || b.Remaining <= 0 {
		return errors.New("invalid V2 fixture order binding")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.bound[b.OrderID]; ok {
		return errors.New("order binding immutable")
	}
	s.bound[b.OrderID] = b
	return nil
}
func (e MatchEvidence) Marshal() ([]byte, error) { return json.Marshal(e) }
func (s *Settlement) Size(o *models.Order) (fixedpoint.Fixed, string) {
	if o == nil {
		return 0, ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.bound[o.ID]
	if !ok || !b.Reduce || !o.ReduceOnly || o.AccountID != b.Account || o.Market != models.Futures || o.Symbol != s.symbol || o.Side != b.Side {
		return 0, ""
	}
	return b.Remaining, b.LotID
}
func (s *Settlement) ReduceOnlyCapacity(o *models.Order) (fixedpoint.Fixed, string) { return s.Size(o) }

func (s *Settlement) match(t *models.Trade) (MatchEvidence, error) {
	if t == nil || t.BuyOrder == nil || t.SellOrder == nil || !id.MatchString(t.ID) || t.Market != models.Futures || t.Symbol != s.symbol ||
		t.Quantity <= 0 || t.Price <= 0 || t.ExecutedAt.IsZero() || t.BuyOrder.AccountID == t.SellOrder.AccountID ||
		t.BuyOrder.Side != models.Buy || t.SellOrder.Side != models.Sell ||
		t.BuyOrder.ID == t.SellOrder.ID || t.MakerSide != models.Buy && t.MakerSide != models.Sell {
		return MatchEvidence{}, errors.New("malformed native matching fill")
	}
	maker, taker := t.BuyOrder, t.SellOrder
	if t.MakerSide == models.Sell {
		maker, taker = taker, maker
	}
	if t.MakerOrderID != maker.ID || t.TakerOrderID != taker.ID {
		return MatchEvidence{}, errors.New("inconsistent matching roles")
	}
	read := func(o *models.Order) (Binding, error) {
		b, ok := s.bound[o.ID]
		if !ok || o.AccountID != b.Account || o.Market != t.Market || o.Symbol != t.Symbol || o.Side != b.Side ||
			o.ReduceOnly != b.Reduce || b.Remaining < t.Quantity || b.Version >= math.MaxInt64 ||
			(b.Reduce && b.LotID != o.ReduceOnlyGeneration) {
			return Binding{}, errors.New("matching trade not bound to a V2 funded fixture order or lot")
		}
		return b, nil
	}
	b, e := read(t.BuyOrder)
	if e != nil {
		return MatchEvidence{}, e
	}
	l, e := read(t.SellOrder)
	if e != nil {
		return MatchEvidence{}, e
	}
	if b.LotID == l.LotID {
		return MatchEvidence{}, errors.New("matching legs must correspond to distinct lots")
	}
	x := MatchEvidence{Symbol: t.Symbol, BuyOrderID: b.OrderID, SellOrderID: l.OrderID, BuyLotID: b.LotID, SellLotID: l.LotID,
		QtyRaw: int64(t.Quantity), PriceRaw: int64(t.Price), MakerSide: string(t.MakerSide), BuyVersion: b.Version, SellVersion: l.Version, BuyReduce: b.Reduce, SellReduce: l.Reduce}
	if b.Reduce {
		x.BuyOrderID = ""
	}
	if l.Reduce {
		x.SellOrderID = ""
	}
	// Each partial opening gets an owned lot derived from the actual
	// immutable trade ID, not a mutable fill counter or an existing lot.
	if !b.Reduce {
		x.BuyLotID = allocatedLot(b.LotID, t.ID)
	}
	if !l.Reduce {
		x.SellLotID = allocatedLot(l.LotID, t.ID)
	}
	if !id.MatchString(x.BuyLotID) || !id.MatchString(x.SellLotID) || x.BuyLotID == x.SellLotID {
		return MatchEvidence{}, errors.New("invalid per-execution lot identity")
	}

	return x, nil
}

func allocatedLot(base, trade string) string { return base + ":" + trade }
func effectFor(tradeID string) string        { return "v2-fill:" + tradeID }
func (s *Settlement) Settle(t *models.Trade) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, e := s.match(t)
	if e != nil {
		return e
	}
	incident := ""
	var windowID string
	var windowVersion int64
	if a := s.windowIntent; a != nil {
		if s.markIntent != nil || s.force != nil || !a.window.ExpiresAt.After(time.Now()) || a.window.Symbol != s.symbol ||
			t.MakerOrderID != a.maker || t.TakerOrderID != a.taker || t.Quantity != a.qty || t.Price != a.price ||
			!x.BuyReduce || !x.SellReduce || x.BuyLotID != a.buyLot || x.SellLotID != a.sellLot {
			return ErrMarketFundingHalt
		}
		windowID, windowVersion = a.window.ID, a.window.Revision
	} else if a := s.markIntent; a != nil {
		if s.force != nil || t.MakerOrderID != a.maker || t.TakerOrderID != a.taker ||
			t.Quantity != a.quantity || t.Price != a.actualPrice || !x.BuyReduce || !x.SellReduce ||
			!id.MatchString(a.incident) || !a.expires.After(time.Now()) ||
			(a.side == models.Sell && (x.SellLotID != a.forcedLot || x.BuyLotID != a.oppositeLot)) ||
			(a.side == models.Buy && (x.BuyLotID != a.forcedLot || x.SellLotID != a.oppositeLot)) {
			return ErrMarkedGapDenied
		}
		x.Mode, x.ForcedSide = a.mode, string(a.side)
		x.NormalExecutionExhausted = a.mode == "bankruptcy-adl"
		x.IncidentID, incident = a.incident, a.incident
		x.MarkPriceRaw, x.ObservedAtUnixNano, x.PolicyID = int64(a.markPrice), a.observed.UnixNano(), a.policy
	} else if a := s.force; a != nil {
		if !id.MatchString(a.incident) || a.buy != t.BuyOrder.ID || a.sell != t.SellOrder.ID ||
			!x.BuyReduce || !x.SellReduce || (a.side != models.Buy && a.side != models.Sell) {
			return errors.New("unexpected fill in the armed bankruptcy fixture")
		}
		x.Mode, x.ForcedSide, x.NormalExecutionExhausted = "bankruptcy-adl", string(a.side), true
		incident, x.IncidentID = a.incident, a.incident
	}

	ctx, cancel := context.WithTimeout(s.ctx, 12*time.Second)
	defer cancel()
	writeCtx := ctx
	if a := s.markIntent; a != nil {
		// The existing min(mark, policy) expiry fences the tagged write.
		// Recording immutable evidence may block until after that expiry.
		var stop context.CancelFunc
		writeCtx, stop = context.WithDeadline(ctx, a.expires)
		defer stop()
	}
	if e = s.writer.RecordMatch(writeCtx, t.ID, x); e != nil {
		return e
	}
	if a := s.markIntent; a != nil && (writeCtx.Err() != nil || !a.expires.After(time.Now())) {
		// Keep the original immutable evidence for reconciliation, but do
		// not dispatch an effect after the marked authorization expired.
		return ErrMarkedGapDenied
	}
	effect := effectFor(t.ID)
	if _, e = s.wallet.Execute(writeCtx, Command{Version: 2, Kind: "execute", EffectID: effect, Symbol: s.symbol, EvidenceID: t.ID, IncidentID: incident, WindowID: windowID, WindowVersion: windowVersion}); e != nil {
		return e
	}
	if s.wallet.writerLease != nil {
		p, e := s.wallet.CommitWriterPublication(ctx, s.symbol, effect, t.ID)
		if e != nil {
			return e
		}
		// A true successor can reconcile a committed outbox independently
		// from matching. Never apply that read to a new in-memory match.
		if p.Replayed {
			return ErrWriterPublication
		}
	}
	for _, key := range []string{t.BuyOrder.ID, t.SellOrder.ID} {
		b := s.bound[key]
		b.Version++
		b.Remaining -= t.Quantity
		s.bound[key] = b
	}
	return nil
}

type discard struct{}

func (discard) Publish(*models.Event) {}

// NewBook is the same matching.Engine used by the standard matching service,
// with only the candidate's proof and signed wallet route attached.
func (s *Settlement) NewBook() *matching.Engine {
	return matching.NewEngine(s.symbol, models.Futures, discard{}, s, nil, 0)
}
