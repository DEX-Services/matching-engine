package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

// This implementation keeps an in-memory Book mirror. Order/fill/lock state
// and public events belong to the canonical authority, never the mirror.
type standardV2OwnedBook struct {
	mu                  sync.Mutex
	ctx                 context.Context
	scope               futuresV2Scope
	a                   standardV2OwnedBookAuthority
	exec                standardV2WalletExecutor
	lease               wallet.Lease
	ref                 *matching.Engine
	gate                *standardV2BookSettlement
	unresolvedPlacement *standardV2PlacementEvidence
	blocked             bool
	recoveryPin         *standardV2LaneRecoveryPin
	ownedAdmission      *standardV2PrivateOwnedAdmission
}

// Retained only until the exact canonical placement is sealed. This is
// lane-local evidence of actual returned receipts, not a new durable store
// or authority. Canonical wallet/effect records remain the recovery source.
type standardV2PlacementEvidence struct {
	Scope   futuresV2Scope
	Request futuresV2Request
	OrderID string
	Reserve wallet.Receipt
	Fills   []standardV2ObservedFillReceipt
}
type standardV2ObservedFillReceipt struct {
	TradeID   string
	Receipt   wallet.Receipt
	Confirmed bool
	Commit    standardV2CommittedExecution
}

type standardV2OwnedOrder struct {
	ID        string
	Place     futuresV2Request
	Version   int64
	Filled    fixedpoint.Fixed
	HeldRaw   int64
	CreatedNS int64
	Status    models.OrderStatus
}
type standardV2OwnedSnapshot struct {
	Scope             futuresV2Scope
	Orders            []standardV2OwnedOrder // resting only, in canonical recovery order
	UnresolvedEffects int64
}
type standardV2ReservePolicy struct {
	ID                                       string
	RiskRaw, FeeRaw, OpeningRaw, MaxPriceRaw int64
}
type standardV2CancelRecord struct {
	Order       standardV2OwnedOrder
	ReleasedRaw int64
}

type standardV2OwnedBookAuthority interface {
	standardV2ExecutionAuthority
	ReadBook(context.Context, futuresV2Scope) (standardV2OwnedSnapshot, error)
	AuthorizeGateway(context.Context, futuresV2Scope, futuresV2Request, string) error
	ReadPlacement(context.Context, futuresV2Scope, string) (futuresV2Outcome, bool, error)
	ReservePolicy(context.Context, futuresV2Scope, futuresV2Request) (standardV2ReservePolicy, error)
	ReadOwnedOrder(context.Context, futuresV2Scope, string, string) (standardV2OwnedOrder, bool, error)
	// SealPlacement and ConfirmCancel must query exact durable canonical state;
	// they are not permission to trust arbitrary matcher-reported cash.
	SealPlacement(context.Context, futuresV2Scope, futuresV2Outcome) (futuresV2Outcome, error)
	ConfirmCancel(context.Context, futuresV2Scope, string) (standardV2CancelRecord, error)
}

type standardV2MirrorEvents struct{}

func (standardV2MirrorEvents) Publish(*models.Event) {} // single authority outbox owns external publication

func newStandardV2OwnedBook(ctx context.Context, scope futuresV2Scope, a standardV2OwnedBookAuthority,
	client *wallet.Client, lease wallet.Lease) (*standardV2OwnedBook, error) {
	if ctx == nil || a == nil || client == nil || !futuresv2scope.EligibleContract(scope.Symbol) ||
		scope.DrainOnly || !lease.Matches(scope.Symbol, scope.Writer, scope.Epoch) {
		return nil, errV2LaneAuthority
	}
	return &standardV2OwnedBook{ctx: ctx, scope: scope, a: a, exec: client, lease: lease}, nil
}

// The normal matcher can construct this lane from approved staged recovery.
// Public and private V2 mutation entry points remain unserved until later release.
var _ futuresV2OrderLane = (*standardV2OwnedBook)(nil)

func standardV2Hash(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func standardV2OrderID(scope futuresV2Scope, r futuresV2Request) string {
	return "v2-" + standardV2Hash([4]string{scope.Symbol, scope.Release, r.Account, r.ClientID})
}
func standardV2PlaceSupported(scope futuresV2Scope, r futuresV2Request) bool {
	return !scope.DrainOnly && r.Operation == futuresV2Place && r.Symbol == scope.Symbol &&
		v2DispatchID.MatchString(r.Account) && clientOrderIDPattern.MatchString(r.ClientID) && r.ID == "" &&
		(r.Side == models.Buy || r.Side == models.Sell) && r.Price > 0 && r.Qty > 0 && r.QuoteBudget == 0 &&
		!r.ReduceOnly && r.Leverage >= 1 && r.Leverage <= 100
}
func (s standardV2OwnedOrder) valid(scope futuresV2Scope) bool {
	if !standardV2PlaceSupported(scope, s.Place) || s.ID != standardV2OrderID(scope, s.Place) || s.Version < 1 ||
		s.CreatedNS <= 0 || s.Filled < 0 || s.Filled > s.Place.Qty || s.HeldRaw < 0 {
		return false
	}
	switch s.Status {
	case models.StatusPending, models.StatusOpen:
		return s.Filled == 0 && s.HeldRaw > 0
	case models.StatusPartiallyFilled:
		return s.Filled > 0 && s.Filled < s.Place.Qty && s.HeldRaw > 0
	case models.StatusFilled:
		return s.Filled == s.Place.Qty && s.HeldRaw == 0
	case models.StatusCancelled:
		return s.Filled < s.Place.Qty && s.HeldRaw == 0
	default:
		return false
	}
}
func (s standardV2OwnedOrder) mirror() *models.Order {
	r := s.Place
	return &models.Order{ID: s.ID, ClientOrderID: r.ClientID, AccountID: r.Account, Symbol: r.Symbol, Market: models.Futures,
		Type: models.Limit, Side: r.Side, TimeInForce: models.GTC, Price: r.Price, Quantity: r.Qty, Filled: s.Filled,
		Leverage: r.Leverage, MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD",
		Status: s.Status, CreatedAt: time.Unix(0, s.CreatedNS).UTC()}
}

func (b *standardV2OwnedBook) Recover(ctx context.Context, symbol string) (futuresV2Scope, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ref != nil || b.blocked || symbol != b.scope.Symbol || !futuresv2scope.EligibleContract(symbol) || b.scope.DrainOnly {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	snap, e := b.a.ReadBook(ctx, b.scope)
	if e != nil || snap.Scope != b.scope || snap.UnresolvedEffects != 0 ||
		len(snap.Orders) > orderbook.V2OwnedRestoredOrderCapacity {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	cp, e := b.a.RecoverCutover(ctx, b.scope)
	digest := standardV2Hash(snap.Orders)
	if e != nil || verifyStandardV2Cutover(b.scope, cp, digest) != nil || b.a.AssertCurrent(ctx, b.scope) != nil {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	if b.recoveryPin != nil && (cp.ApprovalRef != b.recoveryPin.approvalRef || digest != b.recoveryPin.bookDigest) {
		return futuresV2Scope{}, errV2LaneAuthority
	}
	// Once recovered the lane has proved this exact signed checkpoint. Any
	// later recovery requires constructing a fresh, newly attested lane.
	seen := map[string]bool{}
	var rows []*models.Order
	var bestBid, bestAsk fixedpoint.Fixed
	for _, s := range snap.Orders {
		if !s.valid(b.scope) || !restingFuturesV2(s.Status) || seen[s.ID] {
			return futuresV2Scope{}, errV2LaneAuthority
		}
		seen[s.ID] = true
		o := s.mirror()
		if o.Side == models.Buy && o.Price > bestBid {
			bestBid = o.Price
		}
		if o.Side == models.Sell && (bestAsk == 0 || o.Price < bestAsk) {
			bestAsk = o.Price
		}
		rows = append(rows, o)
	}
	if bestAsk > 0 && bestBid >= bestAsk {
		// Restore does not cross-check price levels. Never install an
		// inconsistent authority mirror (or run recovery matches).
		return futuresV2Scope{}, errV2LaneAuthority
	}
	gate := &standardV2BookSettlement{ctx: b.ctx, scope: b.scope, authority: b.a, client: b.exec, lease: b.lease}
	book := matching.NewEngine(symbol, models.Futures, standardV2MirrorEvents{}, gate, nil, 0)
	if e := book.Restore(rows); e != nil || book.VerifyV2OwnedRestoredProjection(rows) != nil ||
		b.a.AssertCurrent(ctx, b.scope) != nil {
		book.Stop()
		return futuresV2Scope{}, errV2LaneAuthority
	}
	b.ref = book
	b.gate = gate
	return b.scope, nil
}
func (b *standardV2OwnedBook) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ref != nil {
		b.ref.Stop()
		b.ref = nil
	}
	b.blocked = true
}
func (b *standardV2OwnedBook) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	if s != b.scope {
		return errV2LaneAuthority
	}
	return b.a.AssertCurrent(ctx, s)
}
func (b *standardV2OwnedBook) AuthorizeGateway(ctx context.Context, s futuresV2Scope, r futuresV2Request, proof string) error {
	if s != b.scope || r.Symbol != s.Symbol {
		return errV2LaneAuthority
	}
	return b.a.AuthorizeGateway(ctx, s, r, proof)
}
func (b *standardV2OwnedBook) Dispatch(ctx context.Context, s futuresV2Scope, r futuresV2Request) (futuresV2Outcome, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := futuresV2Outcome{Scope: s, Request: r, OrderID: r.ID}
	if b.ref == nil || b.blocked || b.ref.IsHalted() || r.Symbol != s.Symbol || b.AssertCurrent(ctx, s) != nil {
		return out, errV2LaneAuthority
	}
	switch r.Operation {
	case futuresV2Place:
		return b.place(ctx, out)
	case futuresV2Cancel, futuresV2Status:
		if b.ownedAdmission != nil && r.Operation == futuresV2Cancel {
			return out, errV2LaneAuthority
		}
		return b.owned(ctx, out)
	default:
		return out, errV2Conflict
	}
}
func (b *standardV2OwnedBook) hold() error {
	b.blocked = true
	return wallet.ErrUnknown
}
func exactOwnedWalletReceipt(cmd wallet.Command, r wallet.Receipt) bool {
	return r.Status == "applied" && r.Version > 0 && r.EffectID == cmd.EffectID && r.Symbol == cmd.Symbol &&
		r.Kind == cmd.Kind && r.EvidenceID == "" && r.IncidentID == "" && r.WindowID == "" && r.UnfundedRaw == 0
}
func (b *standardV2OwnedBook) write(ctx context.Context, cmd wallet.Command) (wallet.Receipt, error) {
	rec, e := b.exec.Execute(ctx, b.lease, cmd)
	var denied *wallet.Rejected
	switch {
	case errors.As(e, &denied):
		return rec, errV2Conflict
	case e != nil || !exactOwnedWalletReceipt(cmd, rec):
		return rec, b.hold()
	default:
		return rec, nil
	}
}

func (b *standardV2OwnedBook) place(ctx context.Context, out futuresV2Outcome) (futuresV2Outcome, error) {
	r, s := out.Request, out.Scope
	if !standardV2PlaceSupported(s, r) {
		return out, errV2Conflict
	}
	id := standardV2OrderID(s, r)
	if b.ownedAdmission != nil {
		v, ok := ctx.Value(standardV2OwnedAdmissionContextKey{}).(standardV2OwnedAdmissionContext)
		if !ok || v.Scope != s || v.Request != r || v.Resolved.Command.OrderID != id {
			return out, errV2LaneAuthority
		}
	}
	if existing, ok, e := b.readExactPlacement(ctx, s, r, id); e != nil {
		if _, concrete := b.a.(*standardV2SignedBookAuthority); concrete && wallet.IsOwnedCancelDenied(e) {
			// A known but unsealed exact admission is not absence; refuse
			// this Book until independently reconciled instead of rematching.
			return out, b.hold()
		}
		return out, errV2LaneAuthority
	} else if ok {
		if existing.Request != r {
			return out, errV2Conflict
		}
		if existing.OrderID != id || !validFuturesV2Outcome(s, r, existing) {
			return out, b.hold()
		}
		return existing, nil
	}
	// Native Book's legacy self-trade behavior cancels its maker before
	// invoking the settlement hook. A V2 mirror must never implicitly
	// cancel a canonically owned order or strand its locked funds. With
	// one serialized lane and no other Book mutation path, reject any
	// self-cross before a new reservation instead.
	for _, open := range b.ref.AllOrders() {
		if open.AccountID != r.Account || open.Side == r.Side {
			continue
		}
		if (r.Side == models.Buy && r.Price >= open.Price) || (r.Side == models.Sell && r.Price <= open.Price) {
			return out, errV2Conflict
		}
	}
	// The held gateway has a fixed current receipt capacity. Refuse a
	// new crossing that could not be represented by that authoritative
	// response before the wallet is touched. Existing exact replay above
	// never repeats a reservation or Book submission.
	preview := standardV2OwnedOrder{ID: id, Place: r}.mirror()
	expectedFills, e := b.ref.V2OwnedLimitPreview(preview)
	if errors.Is(e, orderbook.ErrV2OwnedLimitReceiptCapacity) {
		return out, errV2Conflict
	}
	if e != nil {
		return out, b.hold()
	}
	if b.gate == nil || b.unresolvedPlacement != nil || b.gate.capture != nil {
		return out, b.hold()
	}
	rec, e := b.reservePlacement(ctx, s, r, id)
	if e != nil {
		return out, e
	}
	b.unresolvedPlacement = &standardV2PlacementEvidence{Scope: s, Request: r, OrderID: id, Reserve: rec}
	row, found, e := b.readExactOwnedOrder(ctx, s, r, id)
	if e != nil || !found || row.Place != r || row.ID != id || row.Status != models.StatusPending ||
		row.Version != rec.Version || !row.valid(s) || b.a.AssertCurrent(ctx, s) != nil {
		return out, b.hold()
	}
	// An old committed reservation cannot be treated as a new order after a
	// lost response. Only canonical placement recovery can re-open that lane.
	if rec.Replayed {
		return out, b.hold()
	}
	b.gate.capture = b.unresolvedPlacement
	fills, after, e := b.ref.SubmitSnapshot(row.mirror())
	b.gate.capture = nil
	var expectedQty fixedpoint.Fixed
	for _, f := range expectedFills.Fills {
		expectedQty += f.Qty // the preview consumes at most the original requested quantity
	}
	if e != nil || after == nil || b.ref.IsHalted() || after.ID != id || after.Filled != expectedQty ||
		!exactOwnedBookFills(expectedFills, s, r, id, fills) ||
		!exactOwnedBookReceiptCapture(b.unresolvedPlacement, fills) {
		return out, b.hold()
	}
	out.OrderID, out.Status, out.Found, out.Quantity, out.Filled = after.ID, after.Status, true, after.Quantity, after.Filled
	for _, f := range fills {
		out.TradeIDs = append(out.TradeIDs, f.ID)
	}
	if !validFuturesV2Outcome(s, r, out) || (!restingFuturesV2(out.Status) && out.Status != models.StatusFilled) {
		return out, b.hold()
	}
	sealed, e := b.a.SealPlacement(ctx, s, out)
	sealedIDs, gotIDs := sealed.TradeIDs, out.TradeIDs
	sealed.TradeIDs, out.TradeIDs = nil, nil
	equal := sealed.Scope == out.Scope && sealed.Request == out.Request && sealed.OrderID == out.OrderID &&
		sealed.Status == out.Status && sealed.Found == out.Found && sealed.Quantity == out.Quantity &&
		sealed.Filled == out.Filled && slices.Equal(sealedIDs, gotIDs)
	out.TradeIDs = gotIDs
	if e != nil || !equal || b.a.AssertCurrent(ctx, s) != nil {
		return out, b.hold()
	}
	b.unresolvedPlacement = nil // exact canonical outcome observed
	return out, nil
}

// The same serialized mirror was observed before reservation. Count alone
// cannot detect a wrong maker, price or quantity. A disagreement after native
// settlement is an unresolved lane, not permission to repeat or roll it back.
func exactOwnedBookFills(p orderbook.V2OwnedLimitPreview, s futuresV2Scope, r futuresV2Request, id string, fills []*models.Trade) bool {
	if len(p.Fills) != len(fills) {
		return false
	}
	for i, expected := range p.Fills {
		f := fills[i]
		if f == nil || f.Symbol != s.Symbol || f.Market != models.Futures || f.TakerOrderID != id ||
			f.MakerOrderID != expected.MakerOrderID || f.MakerSide != expected.MakerSide ||
			f.Price != expected.Price || f.Quantity != expected.Qty {
			return false
		}
		maker, taker := f.SellOrder, f.BuyOrder
		if r.Side == models.Sell {
			maker, taker = f.BuyOrder, f.SellOrder
		}
		if maker == nil || taker == nil || maker.ID != expected.MakerOrderID ||
			maker.AccountID != expected.MakerAccountID || taker.ID != id || taker.AccountID != r.Account {
			return false
		}
	}
	return true
}

// Never seal a mirror outcome if the exact independently confirmed actual
// receipt observations are incomplete or disagree with its Book trade order.
func exactOwnedBookReceiptCapture(p *standardV2PlacementEvidence, fills []*models.Trade) bool {
	if p == nil || len(p.Fills) != len(fills) {
		return false
	}
	for j, f := range fills {
		observed := p.Fills[j]
		c, rec := observed.Commit, observed.Receipt
		if f == nil || !observed.Confirmed || observed.TradeID != f.ID || c.TradeID != f.ID ||
			c.Fence != p.Scope || c.EffectID != rec.EffectID || c.EvidenceID != rec.EvidenceID ||
			!validStandardV2Digest(c.CandidateDigest) || !v2DispatchID.MatchString(rec.EffectID) ||
			!v2DispatchID.MatchString(rec.EvidenceID) || rec.Symbol != p.Scope.Symbol ||
			rec.Kind != "execute" || rec.Status != "applied" || rec.Version < 1 {
			return false
		}
	}
	return true
}

func (b *standardV2OwnedBook) reservePlacement(ctx context.Context, s futuresV2Scope, r futuresV2Request, id string) (wallet.Receipt, error) {
	if b.ownedAdmission != nil {
		verified, ok := ctx.Value(standardV2OwnedAdmissionContextKey{}).(standardV2OwnedAdmissionContext)
		if !ok || verified.Scope != s || verified.Request != r || verified.Resolved.Command.OrderID != id ||
			!verified.Resolved.ExpiresAt.After(time.Now().UTC()) {
			return wallet.Receipt{}, errV2LaneAuthority
		}
		rec, e := b.ownedAdmission.Authority.Admit(ctx, b.lease, verified.Ticket, verified.Resolved.ApprovalID, r.ClientID, verified.Resolved.Command)
		var denied *wallet.Rejected
		switch {
		case errors.As(e, &denied):
			return wallet.Receipt{}, errV2Conflict
		case e != nil || !exactOwnedWalletReceipt(verified.Resolved.Command, rec):
			return wallet.Receipt{}, b.hold()
		default:
			return rec, nil
		}
	}
	p, e := b.a.ReservePolicy(ctx, s, r)
	if e != nil {
		return wallet.Receipt{}, errV2LaneAuthority
	}
	side := "LONG"
	if r.Side == models.Sell {
		side = "SHORT"
	}
	cmd := wallet.Command{Version: wallet.Version, Kind: "reserve", EffectID: "reserve-" + id, Symbol: s.Symbol,
		UserID: r.Account, OrderID: id, PolicyID: p.ID, QtyRaw: int64(r.Qty), LimitPriceRaw: int64(r.Price), MaxPriceRaw: p.MaxPriceRaw,
		RiskRaw: p.RiskRaw, FeeRaw: p.FeeRaw, OpeningRaw: p.OpeningRaw, Leverage: int64(r.Leverage), Side: side, TimeInForce: "GTC"}
	if cmd.ValidateEnvelope() != nil || cmd.RiskRaw < 1 {
		return wallet.Receipt{}, errV2LaneAuthority
	}
	return b.write(ctx, cmd)
}

func (b *standardV2OwnedBook) owned(ctx context.Context, out futuresV2Outcome) (futuresV2Outcome, error) {
	r, s := out.Request, out.Scope
	if !v2DispatchID.MatchString(r.ID) || !v2DispatchID.MatchString(r.Account) {
		return out, errV2Conflict
	}
	prior, found, e := b.a.ReadOwnedOrder(ctx, s, r.Account, r.ID)
	if e != nil {
		return out, errV2LaneAuthority
	}
	if !found || prior.Place.Account != r.Account || prior.ID != r.ID {
		if r.Operation == futuresV2Status {
			return out, nil
		}
		return out, errV2NotFound
	}
	if !prior.valid(s) || prior.Status == models.StatusPending {
		return out, b.hold()
	}
	out.Found, out.Quantity, out.Filled, out.Status = true, prior.Place.Qty, prior.Filled, prior.Status
	if r.Operation == futuresV2Status || prior.Status == models.StatusCancelled {
		return out, nil
	}
	if !restingFuturesV2(prior.Status) {
		return out, errV2Conflict
	}
	mirrored, ok := b.ref.OrderByID(prior.ID)
	if !ok || mirrored.AccountID != r.Account || mirrored.Filled != prior.Filled || mirrored.Quantity != prior.Place.Qty {
		return out, b.hold()
	}
	cmd := wallet.Command{Version: wallet.Version, Kind: "cancel", EffectID: "cancel-" + prior.ID, Symbol: s.Symbol,
		UserID: r.Account, OrderID: prior.ID, ExpectedVersion: prior.Version}
	rec, e := b.write(ctx, cmd)
	if e != nil {
		return out, e
	}
	confirmed, e := b.a.ConfirmCancel(ctx, s, cmd.EffectID)
	if e != nil || confirmed.Order.ID != prior.ID || confirmed.Order.Place != prior.Place ||
		confirmed.Order.CreatedNS != prior.CreatedNS || confirmed.Order.Status != models.StatusCancelled ||
		confirmed.Order.Version != rec.Version || confirmed.Order.Version <= prior.Version ||
		confirmed.Order.Filled != prior.Filled || confirmed.Order.HeldRaw != 0 ||
		confirmed.ReleasedRaw != prior.HeldRaw || b.a.AssertCurrent(ctx, s) != nil {
		return out, b.hold()
	}
	after, e := b.ref.Cancel(r.ID) // no local wallet release callback; canonical already moved funds
	if e != nil || after == nil || after.Status != models.StatusCancelled || after.Filled != prior.Filled {
		return out, b.hold()
	}
	out.Status = models.StatusCancelled
	return out, nil
}

func (b *standardV2OwnedBook) readExactPlacement(ctx context.Context, s futuresV2Scope, r futuresV2Request, id string) (futuresV2Outcome, bool, error) {
	if a, ok := b.a.(*standardV2SignedBookAuthority); ok {
		return a.scopedPlacement(ctx, s, r, id)
	}
	return b.a.ReadPlacement(ctx, s, id)
}
func (b *standardV2OwnedBook) readExactOwnedOrder(ctx context.Context, s futuresV2Scope, r futuresV2Request, id string) (standardV2OwnedOrder, bool, error) {
	if a, ok := b.a.(*standardV2SignedBookAuthority); ok {
		return a.scopedOwnedOrder(ctx, s, r, id)
	}
	return b.a.ReadOwnedOrder(ctx, s, r.Account, id)
}
