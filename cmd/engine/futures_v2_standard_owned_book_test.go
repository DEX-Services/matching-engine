package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"

	fp "github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

type ownedFixtureDisk struct {
	Orders                map[string]standardV2OwnedOrder
	Placed                map[string]futuresV2Outcome
	Cancels               map[string]standardV2CancelRecord
	Applied               map[string]standardV2CommittedExecution
	Commands              map[string]wallet.Command
	Released, PositionRaw int64
}
type ownedFixture struct {
	path  string
	epoch futuresV2Scope
	t     *testing.T
	ownedFixtureDisk
	proof                                                         standardV2ExecutionCandidate
	digest                                                        string
	releaseTooMuch, lostCancel, lostReserve, lostFillConfirmation bool
}

func newOwnedFixture(t *testing.T, path string, scope futuresV2Scope) *ownedFixture {
	m := &ownedFixture{t: t, path: path, epoch: scope, ownedFixtureDisk: ownedFixtureDisk{Orders: map[string]standardV2OwnedOrder{}, Placed: map[string]futuresV2Outcome{}, Cancels: map[string]standardV2CancelRecord{}, Applied: map[string]standardV2CommittedExecution{}, Commands: map[string]wallet.Command{}}}
	if raw, e := os.ReadFile(path); e == nil {
		if e := json.Unmarshal(raw, &m.ownedFixtureDisk); e != nil {
			t.Fatal(e)
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	return m
}
func (m *ownedFixture) save() error {
	raw, e := json.Marshal(m.ownedFixtureDisk)
	if e != nil {
		return e
	}
	tmp := m.path + ".next"
	if e = os.WriteFile(tmp, raw, 0600); e != nil {
		return e
	}
	return os.Rename(tmp, m.path)
}
func (m *ownedFixture) AssertCurrent(_ context.Context, s futuresV2Scope) error {
	if s != m.epoch {
		return errV2LaneAuthority
	}
	return nil
}
func (m *ownedFixture) ReadBook(_ context.Context, s futuresV2Scope) (standardV2OwnedSnapshot, error) {
	out := standardV2OwnedSnapshot{Scope: s}
	for _, r := range m.Orders {
		if r.Status == models.StatusPending {
			out.UnresolvedEffects++
		}
		if restingFuturesV2(r.Status) {
			out.Orders = append(out.Orders, r)
		}
	}
	sort.Slice(out.Orders, func(i, j int) bool { return out.Orders[i].ID < out.Orders[j].ID })
	return out, m.AssertCurrent(context.Background(), s)
}
func (m *ownedFixture) RecoverCutover(ctx context.Context, s futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	snap, e := m.ReadBook(ctx, s)
	out := standardExecutionCheckpoint()
	out.Scope = s
	out.CanonicalBookDigest = standardV2Hash(snap.Orders)
	return out, e
}
func (m *ownedFixture) AuthorizeGateway(_ context.Context, s futuresV2Scope, r futuresV2Request, proof string) error {
	if s != m.epoch || proof != "local-account:"+r.Account {
		return errV2LaneAuthority
	}
	return nil
}
func (m *ownedFixture) ReadPlacement(_ context.Context, s futuresV2Scope, id string) (futuresV2Outcome, bool, error) {
	got, ok := m.Placed[id]
	if ok {
		got.Scope = s
	} // new generation, original durable outcome
	return got, ok, nil
}
func (m *ownedFixture) ReservePolicy(_ context.Context, s futuresV2Scope, r futuresV2Request) (standardV2ReservePolicy, error) {
	// Synthetic risk only: 100 BI2XUSD price, 10x, exact cash atoms.
	return standardV2ReservePolicy{ID: "fixture-isolated-v1", RiskRaw: int64(r.Qty) / 10, MaxPriceRaw: int64(r.Price)}, nil
}
func (m *ownedFixture) ReadOwnedOrder(_ context.Context, s futuresV2Scope, account, id string) (standardV2OwnedOrder, bool, error) {
	// Deliberately give the matcher the row even for a wrong owner so its own
	// output cannot leak or release another account's balance.
	r, ok := m.Orders[id]
	return r, ok, nil
}
func (m *ownedFixture) SealPlacement(_ context.Context, s futuresV2Scope, out futuresV2Outcome) (futuresV2Outcome, error) {
	r, ok := m.Orders[out.OrderID]
	if !ok || r.Filled != out.Filled || r.Place != out.Request {
		return out, errV2LaneAuthority
	}
	if r.Status == models.StatusPending && out.Status == models.StatusOpen {
		r.Status = out.Status
	}
	if r.Status != out.Status {
		return out, errV2LaneAuthority
	}
	m.Orders[out.OrderID], m.Placed[out.OrderID] = r, out
	return out, m.save()
}
func (m *ownedFixture) PrepareExecution(_ context.Context, c standardV2ExecutionCandidate, d string) (standardV2PreparedExecution, error) {
	m.proof, m.digest = c, d
	return standardV2PreparedExecution{Fence: c.Scope, CandidateDigest: d, EffectID: c.effectID(), EvidenceID: "fixture-book-proof"}, nil
}
func (m *ownedFixture) ConfirmExecution(_ context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	f, ok := m.Applied[id]
	if m.lostFillConfirmation {
		return standardV2CommittedExecution{}, wallet.ErrUnknown
	}
	if !ok {
		return f, errV2LaneAuthority
	}
	return f, nil
}
func (m *ownedFixture) ConfirmCancel(_ context.Context, s futuresV2Scope, id string) (standardV2CancelRecord, error) {
	r, ok := m.Cancels[id]
	if !ok {
		return r, errV2LaneAuthority
	}
	if m.releaseTooMuch {
		r.ReleasedRaw++
	}
	return r, nil
}
func (m *ownedFixture) Execute(_ context.Context, _ wallet.Lease, c wallet.Command) (wallet.Receipt, error) {
	r := wallet.Receipt{EffectID: c.EffectID, Symbol: c.Symbol, Kind: c.Kind, EvidenceID: c.EvidenceID, Status: "applied", Version: 1}
	if c.ValidateEnvelope() != nil || c.Symbol != m.epoch.Symbol {
		return r, &wallet.Rejected{Status: 409}
	}
	if previous, ok := m.Commands[c.EffectID]; ok {
		if previous != c {
			return r, &wallet.Rejected{Status: 409}
		}
		r.Replayed = true
		return r, nil
	}
	switch c.Kind {
	case "reserve":
		side := models.Buy
		if c.Side == "SHORT" {
			side = models.Sell
		}
		// The fixture's client identifiers are deliberately independent of the
		// order hash; simulate canonical application-policy proof, not parsing
		// an untrusted client identifier out of the money request.
		client := "maker"
		if c.UserID == "seller" {
			client = "taker"
		}
		p := futuresV2Request{Operation: futuresV2Place, Symbol: c.Symbol, Account: c.UserID, ClientID: client,
			Side: side, Price: fp.Fixed(c.LimitPriceRaw), Qty: fp.Fixed(c.QtyRaw), Leverage: int(c.Leverage)}
		if standardV2OrderID(m.epoch, p) != c.OrderID || c.RiskRaw != c.QtyRaw/10 {
			return r, &wallet.Rejected{Status: 409}
		}
		m.Orders[c.OrderID] = standardV2OwnedOrder{ID: c.OrderID, Place: p, CreatedNS: time.Now().UnixNano(), HeldRaw: c.RiskRaw, Version: r.Version, Status: models.StatusPending}
	case "execute":
		if c.EffectID != m.proof.effectID() || c.EvidenceID != "fixture-book-proof" {
			return r, &wallet.Rejected{Status: 409}
		}
		terms := []standardV2OrderTerms{m.proof.Buyer, m.proof.Seller}
		for _, term := range terms {
			o, ok := m.Orders[term.ID]
			if !ok || o.Place.Account != term.Account || int64(o.Filled) != term.FillRaw || o.HeldRaw < m.proof.QtyRaw/10 {
				return r, &wallet.Rejected{Status: 409}
			}
		}
		for _, term := range terms {
			o := m.Orders[term.ID]
			o.Version++
			o.Filled += fp.Fixed(m.proof.QtyRaw)
			o.HeldRaw -= m.proof.QtyRaw / 10
			m.PositionRaw += m.proof.QtyRaw / 10
			o.Status = models.StatusPartiallyFilled
			if o.Filled == o.Place.Qty {
				o.Status = models.StatusFilled
			}
			m.Orders[o.ID] = o
		}
		m.Applied[c.EffectID] = standardV2CommittedExecution{Fence: m.epoch, CandidateDigest: m.digest, EffectID: c.EffectID, EvidenceID: c.EvidenceID, TradeID: m.proof.TradeID}
	case "cancel":
		o, ok := m.Orders[c.OrderID]
		if !ok || o.Place.Account != c.UserID || o.Version != c.ExpectedVersion || !restingFuturesV2(o.Status) {
			return r, &wallet.Rejected{Status: 409}
		}
		o.Version++
		r.Version = o.Version
		m.Released += o.HeldRaw
		cancel := standardV2CancelRecord{ReleasedRaw: o.HeldRaw}
		o.HeldRaw, o.Status = 0, models.StatusCancelled
		cancel.Order = o
		m.Orders[c.OrderID], m.Cancels[c.EffectID] = o, cancel
	default:
		return r, &wallet.Rejected{Status: 409}
	}
	m.Commands[c.EffectID] = c
	if e := m.save(); e != nil {
		return r, e
	}
	if (m.lostCancel && c.Kind == "cancel") || (m.lostReserve && c.Kind == "reserve") {
		return r, wallet.ErrUnknown
	}
	return r, nil
}

func TestStandardV2OwnedBookNativeReservePartialCancelAndRecovery(t *testing.T) {
	for _, scenario := range []string{"normal", "lost cancel reply", "over-release evidence", "lost reserve reply"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "canonical-fixture.json")
			s := standardExecutionScope()
			b := newOwnedFixture(t, path, s)
			var lane *standardV2OwnedBook
			open := func() *futuresV2OrderDispatch {
				t.Helper()
				lane = &standardV2OwnedBook{ctx: ctx, scope: s, a: b, exec: b}
				t.Cleanup(lane.Close)
				d, e := recoverFuturesV2OrderDispatch(ctx, dispatchRegistry(t), map[string]futuresV2OrderLane{s.Symbol: lane})
				if e != nil {
					t.Fatal(e)
				}
				return d
			}
			d := open()
			legacy := 0
			send := func(op futuresV2Operation, q url.Values, want int) OrderResponse {
				t.Helper()
				r := dispatchHTTP(d, op, q.Encode(), true, &legacy)
				if r.Code != want {
					t.Fatalf("HTTP %d not %d: %s", r.Code, want, r.Body)
				}
				var got OrderResponse
				if want == 200 && op != futuresV2Status {
					if e := json.Unmarshal(r.Body.Bytes(), &got); e != nil {
						t.Fatal(e)
					}
				}
				return got
			}
			if scenario == "lost reserve reply" {
				b.lostReserve = true
				send(futuresV2Place, dispatchParams("buyer", "maker"), 503)
				if len(b.Commands) != 1 || len(lane.ref.AllOrders()) != 0 {
					t.Fatal("ambiguous reserve entered the Book")
				}
				send(futuresV2Place, dispatchParams("buyer", "maker"), 503)
				lane.Close()
				b = newOwnedFixture(t, path, s)
				blocked := &standardV2OwnedBook{ctx: ctx, scope: s, a: b, exec: b}
				if _, e := blocked.Recover(ctx, s.Symbol); !errors.Is(e, errV2LaneAuthority) || legacy != 0 {
					t.Fatal("restart opened an unresolved reserve")
				}
				return
			}
			maker := send(futuresV2Place, dispatchParams("buyer", "maker"), 200)
			self := dispatchParams("buyer", "self-cross")
			self.Set("side", "SELL")
			send(futuresV2Place, self, 409)
			if len(b.Commands) != 1 || len(lane.ref.AllOrders()) != 1 || b.Orders[maker.OrderID].HeldRaw != 10_000_000 {
				t.Fatal("native legacy self-trade handling changed canonically owned state")
			}
			q := dispatchParams("seller", "taker")
			q.Set("side", "SELL")
			q.Set("qty", "0.25")
			taker := send(futuresV2Place, q, 200)
			if taker.Status != "FILLED" || taker.Filled != "0.25" || len(taker.TradeIDs) != 1 ||
				b.Orders[maker.OrderID].Version != 2 || b.Orders[maker.OrderID].HeldRaw != 7_500_000 || b.PositionRaw != 5_000_000 ||
				len(b.Commands) != 3 || len(b.Applied) != 1 {
				t.Fatal("native partial did not leave exact remaining custody")
			}
			lane.Close()
			s.Epoch++
			s.Writer = "writer-b"
			b = newOwnedFixture(t, path, s)
			d = open()
			if r := send(futuresV2Place, q, 200); r.Status != taker.Status || len(r.TradeIDs) != 1 || r.TradeIDs[0] != taker.TradeIDs[0] || len(b.Commands) != 3 {
				t.Fatal("changed-generation exact replay submitted again")
			}
			q.Set("qty", "0.5")
			send(futuresV2Place, q, 409)
			cancel := url.Values{"market": {"FUTURES"}, "symbol": {s.Symbol}, "account": {"seller"}, "order_id": {maker.OrderID}}
			send(futuresV2Cancel, cancel, 404)
			if len(b.Commands) != 3 || b.Released != 0 {
				t.Fatal("foreign account attempted a wallet write")
			}
			cancel.Set("account", "buyer")
			b.lostCancel = scenario == "lost cancel reply"
			b.releaseTooMuch = scenario == "over-release evidence"
			want := 200
			if b.lostCancel || b.releaseTooMuch {
				want = 503
			}
			send(futuresV2Cancel, cancel, want)
			if b.Commands["cancel-"+maker.OrderID].ExpectedVersion != 2 || b.Released != 7_500_000 || b.PositionRaw != 5_000_000 ||
				len(b.Commands) != 4 || len(lane.ref.AllOrders()) != map[bool]int{true: 0, false: 1}[want == 200] {
				t.Fatal("incorrect cancel custody or unsafe mirror mutation")
			}
			lane.Close()
			s.Epoch++
			s.Writer = "writer-c"
			b = newOwnedFixture(t, path, s)
			d = open()
			again := send(futuresV2Cancel, cancel, 200)
			if again.Status != "CANCELLED" || again.Filled != "0.25" || b.Released != 7_500_000 || len(b.Commands) != 4 ||
				len(lane.ref.AllOrders()) != 0 || len(b.Applied) != 1 || legacy != 0 {
				t.Fatal("restart repeated settlement/release or fell back")
			}
		})
	}
}

func TestStandardV2OwnedBookRejectsCrossedAuthoritativeSnapshot(t *testing.T) {
	ctx := context.Background()
	s := standardExecutionScope()
	b := newOwnedFixture(t, filepath.Join(t.TempDir(), "canonical-fixture.json"), s)
	for _, side := range []models.OrderSide{models.Buy, models.Sell} {
		r := futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: "account-" + string(side), ClientID: "order", Side: side,
			Price: fp.FromInt64(100), Qty: fp.FromInt64(1), Leverage: 10}
		id := standardV2OrderID(s, r)
		b.Orders[id] = standardV2OwnedOrder{ID: id, Place: r, Version: 1, HeldRaw: 10_000_000, CreatedNS: time.Now().UnixNano(), Status: models.StatusOpen}
	}
	lane := &standardV2OwnedBook{ctx: ctx, scope: s, a: b, exec: b}
	if _, e := lane.Recover(ctx, s.Symbol); !errors.Is(e, errV2LaneAuthority) || lane.ref != nil || len(b.Commands) != 0 {
		t.Fatal("restored a crossed canonical book or ran a recovery match")
	}
}

func TestStandardV2OwnedBookBoundsReceiptBeforeReserve(t *testing.T) {
	ctx := context.Background()
	scope := standardExecutionScope()
	f := newOwnedFixture(t, filepath.Join(t.TempDir(), "canonical-fixture.json"), scope)
	for i := 0; i < 65; i++ {
		r := futuresV2Request{Operation: futuresV2Place, Symbol: scope.Symbol, Account: "fixture-maker-" + strconv.Itoa(i), ClientID: "maker", Side: models.Buy,
			Price: fp.FromInt64(100), Qty: fp.FromInt64(1), Leverage: 10}
		id := standardV2OrderID(scope, r)
		f.Orders[id] = standardV2OwnedOrder{ID: id, Place: r, Version: 1, HeldRaw: 10_000_000, CreatedNS: int64(i + 1), Status: models.StatusOpen}
	}
	lane := &standardV2OwnedBook{ctx: ctx, scope: scope, a: f, exec: f}
	defer lane.Close()
	if _, e := lane.Recover(ctx, scope.Symbol); e != nil {
		t.Fatal("synthetic exact book restore", e)
	}
	r := futuresV2Request{Operation: futuresV2Place, Symbol: scope.Symbol, Account: "seller", ClientID: "taker", Side: models.Sell,
		Price: fp.FromInt64(100), Qty: fp.FromInt64(65), Leverage: 10}
	if _, e := lane.Dispatch(ctx, scope, r); !errors.Is(e, errV2Conflict) || len(f.Commands) != 0 || len(f.Applied) != 0 ||
		len(lane.ref.AllOrders()) != 65 || f.PositionRaw != 0 || f.Released != 0 || lane.blocked {
		t.Fatal("over-capacity fresh request wrote or changed state")
	}
	for _, order := range f.Orders {
		if order.Filled != 0 || order.Version != 1 || order.HeldRaw != 10_000_000 {
			t.Fatal("refusal modified canonical synthetic maker")
		}
	}
	r.Qty = fp.FromInt64(64)
	got, e := lane.Dispatch(ctx, scope, r)
	if e != nil || got.Status != models.StatusFilled || got.Filled != r.Qty || len(got.TradeIDs) != 64 ||
		len(f.Commands) != 65 || len(f.Applied) != 64 || f.Released != 0 {
		t.Fatal("exact receipt-capacity placement failed", e)
	}
	remaining := lane.ref.AllOrders()
	if len(remaining) != 1 || remaining[0].AccountID != "fixture-maker-64" || remaining[0].Filled != 0 {
		t.Fatal("price-time maker priority changed")
	}
	replay, e := lane.Dispatch(ctx, scope, r)
	if e != nil || len(replay.TradeIDs) != 64 || len(f.Commands) != 65 || len(f.Applied) != 64 {
		t.Fatal("same exact placement did not replay before preview", e)
	}
	for i, id := range replay.TradeIDs {
		if id != got.TradeIDs[i] {
			t.Fatal("replay trade identity changed")
		}
	}
}

func TestStandardV2OwnedBookExactFillCorrelation(t *testing.T) {
	s := standardExecutionScope()
	r := futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: "taker", ClientID: "intent", Side: models.Buy,
		Price: fp.FromInt64(101), Qty: fp.FromInt64(2), Leverage: 10}
	id := standardV2OrderID(s, r)
	p := orderbook.V2OwnedLimitPreview{Fills: []orderbook.V2OwnedLimitFill{
		{MakerOrderID: "maker-1", MakerAccountID: "owner-1", MakerSide: models.Sell, Price: fp.FromInt64(100), Qty: fp.FromInt64(1)},
		{MakerOrderID: "maker-2", MakerAccountID: "owner-2", MakerSide: models.Sell, Price: fp.FromInt64(101), Qty: fp.FromInt64(1)},
	}}
	fresh := func() []*models.Trade {
		rows := make([]*models.Trade, 0, len(p.Fills))
		for _, f := range p.Fills {
			rows = append(rows, &models.Trade{Symbol: s.Symbol, Market: models.Futures, MakerOrderID: f.MakerOrderID,
				TakerOrderID: id, MakerSide: f.MakerSide, Price: f.Price, Quantity: f.Qty,
				BuyOrder:  &models.Order{ID: id, AccountID: r.Account},
				SellOrder: &models.Order{ID: f.MakerOrderID, AccountID: f.MakerAccountID}})
		}
		return rows
	}
	if !exactOwnedBookFills(p, s, r, id, fresh()) {
		t.Fatal("exact observation refused")
	}
	for _, tc := range []struct {
		name   string
		mutate func([]*models.Trade)
	}{
		{"reordered", func(f []*models.Trade) { f[0], f[1] = f[1], f[0] }},
		{"maker", func(f []*models.Trade) { f[0].MakerOrderID = "wrong" }},
		{"owner", func(f []*models.Trade) { f[0].SellOrder.AccountID = "wrong" }},
		{"qty", func(f []*models.Trade) { f[0].Quantity++ }},
		{"price", func(f []*models.Trade) { f[0].Price++ }},
		{"scope", func(f []*models.Trade) { f[0].Symbol = "wrong" }},
		{"taker", func(f []*models.Trade) { f[0].TakerOrderID = "wrong" }},
		{"side", func(f []*models.Trade) { f[0].MakerSide = models.Buy }},
		{"missing maker", func(f []*models.Trade) { f[0].SellOrder = nil }},
		{"missing trade", func(f []*models.Trade) { f[0] = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := fresh()
			tc.mutate(rows)
			if exactOwnedBookFills(p, s, r, id, rows) {
				t.Fatal("same-count incorrect trade observation accepted")
			}
		})
	}
	if exactOwnedBookFills(p, s, r, id, fresh()[:1]) {
		t.Fatal("missing trade accepted")
	}
}

func TestStandardV2OwnedBookRetainsUnresolvedReceipt(t *testing.T) {
	ctx := context.Background()
	s := standardExecutionScope()
	f := newOwnedFixture(t, filepath.Join(t.TempDir(), "unresolved-fixture.json"), s)
	lane := &standardV2OwnedBook{ctx: ctx, scope: s, a: f, exec: f}
	defer lane.Close()
	if _, e := lane.Recover(ctx, s.Symbol); e != nil {
		t.Fatal("synthetic recovery", e)
	}
	maker := futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: "buyer", ClientID: "maker", Side: models.Buy,
		Price: fp.FromInt64(100), Qty: fp.FromInt64(1), Leverage: 10}
	if _, e := lane.Dispatch(ctx, s, maker); e != nil || lane.unresolvedPlacement != nil {
		t.Fatal("exact resting placement didn't seal", e)
	}
	taker := maker
	taker.Account, taker.ClientID, taker.Side = "seller", "taker", models.Sell
	taker.Qty = fp.FromInt64(1) / 4
	f.lostFillConfirmation = true
	if _, e := lane.Dispatch(ctx, s, taker); !errors.Is(e, wallet.ErrUnknown) || !lane.blocked {
		t.Fatal("unconfirmed actual committed fixture effect did not hold", e)
	}
	p := lane.unresolvedPlacement
	id := standardV2OrderID(s, taker)
	if p == nil || p.Scope != s || p.Request != taker || p.OrderID != id ||
		p.Reserve.EffectID != "reserve-"+id || len(p.Fills) != 1 ||
		p.Fills[0].Confirmed || p.Fills[0].Receipt.Kind != "execute" || p.Fills[0].Receipt.Status != "applied" ||
		len(f.Commands) != 3 || len(f.Applied) != 1 || f.Released != 0 {
		t.Fatal("lost actual observed receipt identity or misclaimed confirmation")
	}
	a, ok := f.Applied[p.Fills[0].Receipt.EffectID]
	if !ok || a.TradeID != p.Fills[0].TradeID || a.EvidenceID != p.Fills[0].Receipt.EvidenceID {
		t.Fatal("retained receipt not the original fixture effect")
	}
	f.lostFillConfirmation = false
	if _, e := lane.Dispatch(ctx, s, taker); e == nil || lane.unresolvedPlacement != p ||
		len(f.Commands) != 3 || len(f.Applied) != 1 || f.Released != 0 {
		t.Fatal("held lane retried or discarded original evidence")
	}
}

func TestStandardV2OwnedBookReceiptCaptureCorrelation(t *testing.T) {
	s := standardExecutionScope()
	fresh := func() (*standardV2PlacementEvidence, []*models.Trade) {
		p := &standardV2PlacementEvidence{Scope: s}
		var fills []*models.Trade
		for _, id := range []string{"trade-1", "trade-2"} {
			effect, evidence := "effect-"+id, "evidence-"+id
			p.Fills = append(p.Fills, standardV2ObservedFillReceipt{
				TradeID: id, Confirmed: true,
				Receipt: wallet.Receipt{EffectID: effect, EvidenceID: evidence, Symbol: s.Symbol, Kind: "execute", Status: "applied", Version: 1},
				Commit:  standardV2CommittedExecution{Fence: s, CandidateDigest: standardV2Hash(id), EffectID: effect, EvidenceID: evidence, TradeID: id},
			})
			fills = append(fills, &models.Trade{ID: id})
		}
		return p, fills
	}
	p, fills := fresh()
	if !exactOwnedBookReceiptCapture(p, fills) {
		t.Fatal("exact confirmed capture refused")
	}
	for _, mutate := range []func(*standardV2PlacementEvidence){
		func(p *standardV2PlacementEvidence) { p.Fills = p.Fills[:1] },
		func(p *standardV2PlacementEvidence) { p.Fills[0].Confirmed = false },
		func(p *standardV2PlacementEvidence) { p.Fills[0].TradeID = "wrong" },
		func(p *standardV2PlacementEvidence) { p.Fills[0].Commit.TradeID = "wrong" },
		func(p *standardV2PlacementEvidence) { p.Fills[0].Commit.EffectID = "wrong" },
		func(p *standardV2PlacementEvidence) { p.Fills[0].Commit.EvidenceID = "wrong" },
		func(p *standardV2PlacementEvidence) { p.Fills[0].Commit.Fence.Epoch++ },
		func(p *standardV2PlacementEvidence) { p.Fills[0], p.Fills[1] = p.Fills[1], p.Fills[0] },
	} {
		p, fills = fresh()
		mutate(p)
		if exactOwnedBookReceiptCapture(p, fills) {
			t.Fatal("incomplete or mismatched receipt capture accepted")
		}
	}
}

func TestStandardV2OwnedBookRefusesAboveCanonicalRecoveryCapacity(t *testing.T) {
	ctx := context.Background()
	scope := standardExecutionScope()
	f := newOwnedFixture(t, filepath.Join(t.TempDir(), "oversize-recovery.json"), scope)
	for i := 0; i <= orderbook.V2OwnedRestoredOrderCapacity; i++ {
		r := futuresV2Request{Operation: futuresV2Place, Symbol: scope.Symbol, Account: "fixture-maker-" + strconv.Itoa(i), ClientID: "maker",
			Side: models.Buy, Price: fp.FromInt64(100), Qty: fp.FromInt64(1), Leverage: 10}
		id := standardV2OrderID(scope, r)
		f.Orders[id] = standardV2OwnedOrder{ID: id, Place: r, Version: 1, HeldRaw: 10_000_000, CreatedNS: int64(i + 1), Status: models.StatusOpen}
	}
	lane := &standardV2OwnedBook{ctx: ctx, scope: scope, a: f, exec: f}
	defer lane.Close()
	if _, e := lane.Recover(ctx, scope.Symbol); !errors.Is(e, errV2LaneAuthority) || lane.ref != nil || len(f.Commands) != 0 || len(f.Applied) != 0 {
		t.Fatal("out-of-contract recovery installed a mirror or changed fixture custody", e)
	}
}
