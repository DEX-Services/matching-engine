package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/orderbook"
)

// The cutover verifier consumes a checkpoint returned by the independently
// authenticated canonical wallet/book authority, not a flag or user input.
// The initial lane does not import V1 positions; it requires a drained V1
// checkpoint. Do not turn any of these checks into server-side env switches.
type standardV2CutoverCheckpoint struct {
	Scope                      futuresV2Scope
	ApprovalRef, Product, Cash string
	CanonicalBookDigest        string
	V1Orders, V1Positions      int64
	V1OrderLocks, V1CashLocks  int64
	V1UnreconciledEffects      int64
	V1Drained, Sealed          bool
}

func verifyStandardV2Cutover(expected futuresV2Scope, p standardV2CutoverCheckpoint, recoveredBookDigest string) error {
	if expected != p.Scope || !futuresv2scope.EligibleContract(expected.Symbol) || expected.Epoch < 1 ||
		!v2DispatchID.MatchString(expected.Release) || !v2DispatchID.MatchString(expected.Writer) ||
		!v2DispatchID.MatchString(expected.Checkpoint) || !v2DispatchID.MatchString(p.ApprovalRef) ||
		p.Product != "LIMIT_GTC" || p.Cash != "BI2XUSD" || !validStandardV2Digest(p.CanonicalBookDigest) || recoveredBookDigest != p.CanonicalBookDigest ||
		!p.Sealed || !p.V1Drained || p.V1Orders != 0 || p.V1Positions != 0 || p.V1OrderLocks != 0 ||
		p.V1CashLocks != 0 || p.V1UnreconciledEffects != 0 {
		return errV2LaneAuthority
	}
	return nil
}

func validStandardV2Digest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return value != "0000000000000000000000000000000000000000000000000000000000000000"
}

// The candidate is deliberately not a wallet transfer, command or event. It
// identifies what two authorized resting/entering orders would execute against
// their exact pre-fill versions. The authority independently verifies these
// terms against owned and locked ledger rows before preparing a durable proof.
type standardV2ExecutionCandidate struct {
	Scope                      futuresV2Scope
	TradeID, Currency          string
	Buyer, Seller              standardV2OrderTerms
	MakerOrderID, TakerOrderID string
	PriceRaw, QtyRaw           int64
	ExecutedAt                 string
}

type standardV2OrderTerms struct {
	ID, Account, ClientID     string
	Side                      models.OrderSide
	PriceRaw, QtyRaw, FillRaw int64
	Leverage                  int
}

func standardV2ExecutionCandidateFor(scope futuresV2Scope, t *models.Trade) (standardV2ExecutionCandidate, error) {
	var c standardV2ExecutionCandidate
	if t == nil || t.BuyOrder == nil || t.SellOrder == nil || scope.DrainOnly ||
		!futuresv2scope.EligibleContract(scope.Symbol) || t.Symbol != scope.Symbol || t.Market != models.Futures ||
		!v2DispatchID.MatchString(t.ID) || !t.Price.IsPositive() ||
		!t.Quantity.IsPositive() || t.ExecutedAt.IsZero() || len(t.PeerReductions) != 0 {
		return c, errV2Conflict
	}
	pair := func(o *models.Order, side models.OrderSide) (standardV2OrderTerms, bool) {
		valid := o.Symbol == t.Symbol && o.Market == models.Futures && o.Type == models.Limit &&
			o.TimeInForce == models.GTC && o.Budget == 0 && o.MarginMode == models.MarginIsolated && !o.ReduceOnly &&
			o.QuoteCurrency == "BI2XUSD" && o.Leverage >= 1 && o.Leverage <= 999 &&
			v2DispatchID.MatchString(o.ID) && v2DispatchID.MatchString(o.AccountID) && clientOrderIDPattern.MatchString(o.ClientOrderID) &&
			o.Side == side && o.Price.IsPositive() && o.Quantity.IsPositive() && o.Filled >= 0 &&
			o.Filled < o.Quantity && t.Quantity <= o.Quantity-o.Filled
		return standardV2OrderTerms{ID: o.ID, Account: o.AccountID, ClientID: o.ClientOrderID, Side: side,
			PriceRaw: int64(o.Price), QtyRaw: int64(o.Quantity), FillRaw: int64(o.Filled), Leverage: o.Leverage}, valid
	}
	buy, bOK := pair(t.BuyOrder, models.Buy)
	sell, sOK := pair(t.SellOrder, models.Sell)
	if !bOK || !sOK || buy.ID == sell.ID || buy.Account == sell.Account || buy.PriceRaw < int64(t.Price) || sell.PriceRaw > int64(t.Price) {
		return c, errV2Conflict
	}
	switch {
	case t.MakerSide == models.Buy && t.MakerOrderID == buy.ID && t.TakerOrderID == sell.ID && t.Price == t.BuyOrder.Price:
	case t.MakerSide == models.Sell && t.MakerOrderID == sell.ID && t.TakerOrderID == buy.ID && t.Price == t.SellOrder.Price:
	default:
		return c, errV2Conflict
	}
	return standardV2ExecutionCandidate{Scope: scope, TradeID: t.ID, Currency: "BI2XUSD",
		Buyer: buy, Seller: sell, MakerOrderID: t.MakerOrderID, TakerOrderID: t.TakerOrderID,
		PriceRaw: int64(t.Price), QtyRaw: int64(t.Quantity), ExecutedAt: t.ExecutedAt.UTC().Format(time.RFC3339Nano)}, nil
}

// Identity deliberately excludes the writer generation, random Book trade ID
// and time. Changing those at restart cannot create a second economic effect
// for the same owned orders and durable pre-fill counters. The separate exact
// candidate digest still binds that writer, original trade ID and time.
func (c standardV2ExecutionCandidate) effectID() string {
	// Price, size and maker/taker choice belong to the immutable proof, not
	// the identity: changed terms at the same pair/version must conflict.
	id := struct {
		Version                                  int
		Release, Symbol, BuyerOrder, SellerOrder string
		BuyerFilled, SellerFilled                int64
	}{1, c.Scope.Release, c.Scope.Symbol, c.Buyer.ID, c.Seller.ID, c.Buyer.FillRaw, c.Seller.FillRaw}
	b, _ := json.Marshal(id) // only integers and strings
	sum := sha256.Sum256(b)
	return "book-" + hex.EncodeToString(sum[:])
}

// A real authority must persist the exact proof and validate its canonical
// digest, before the wallet serializes custody. It must persist an immutable
// publication receipt in that same wallet transaction. No in-process Book
// entry or pubsub event substitutes for either.
type standardV2PreparedExecution struct {
	Fence                                 futuresV2Scope
	CandidateDigest, EffectID, EvidenceID string
}
type standardV2CommittedExecution struct {
	Fence                                 futuresV2Scope
	CandidateDigest, EffectID, EvidenceID string
	TradeID                               string
}

type standardV2ExecutionAuthority interface {
	// RecoverCutover reads independently signed/reconciled V1/V2 evidence
	// from the canonical wallet/book authority, not local configuration.
	RecoverCutover(context.Context, futuresV2Scope) (standardV2CutoverCheckpoint, error)
	// AssertCurrent must use the authority's clock and exact lease/fence.
	AssertCurrent(context.Context, futuresV2Scope) error
	PrepareExecution(context.Context, standardV2ExecutionCandidate, string) (standardV2PreparedExecution, error)
	// ConfirmExecution reads the audited cash/effect and durable outbox after
	// commit and revalidates the *same* writer. A dispatcher may use the real
	// Book as a mirror only after this succeeds. Never publish independently.
	ConfirmExecution(context.Context, futuresV2Scope, string) (standardV2CommittedExecution, error)
}

type standardV2WalletExecutor interface {
	Execute(context.Context, wallet.Lease, wallet.Command) (wallet.Receipt, error)
}

type standardV2BookSettlement struct {
	ctx       context.Context
	scope     futuresV2Scope
	authority standardV2ExecutionAuthority
	client    standardV2WalletExecutor
	lease     wallet.Lease
	// matching.Engine serializes settlement. Persisted recovery must resolve
	// a halted/ambiguous lane before it may be instantiated again.
	failed bool
	// The private owned lane sets this before its serialized Submit and
	// reads it only after Submit returns. Generic settlement has no capture.
	capture *standardV2PlacementEvidence
}

// recoveredBookDigest is computed from the canonical materialized order
// recovery snapshot. It is compared to the independent cutover checkpoint,
// never taken from environment/configuration. Keep the public publisher
// disconnected here; the authoritative settlement outbox must own delivery.
func newStandardV2BookSettlement(ctx context.Context, expected futuresV2Scope, recoveredBookDigest string,
	authority standardV2ExecutionAuthority, client *wallet.Client, lease wallet.Lease) (*standardV2BookSettlement, error) {
	if ctx == nil || authority == nil || client == nil || !validStandardV2Digest(recoveredBookDigest) ||
		!futuresv2scope.EligibleContract(expected.Symbol) || expected.DrainOnly ||
		!lease.Matches(expected.Symbol, expected.Writer, expected.Epoch) {
		return nil, errV2LaneAuthority
	}
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	checkpoint, err := authority.RecoverCutover(probe, expected)
	if err != nil || verifyStandardV2Cutover(expected, checkpoint, recoveredBookDigest) != nil ||
		authority.AssertCurrent(probe, expected) != nil {
		return nil, errV2LaneAuthority
	}
	return &standardV2BookSettlement{ctx: ctx, scope: expected, authority: authority, client: client, lease: lease}, nil
}

// Settle runs in the real Book's pre-apply hook, never on a public listener.
// Boot does not install this component until canonical reserve/cancel/recover,
// independently fenced owned-book authority and one outbox publisher exist.
func (g *standardV2BookSettlement) Settle(t *models.Trade) (err error) {
	if g == nil || g.failed {
		return errV2LaneAuthority
	}
	defer func() {
		if err != nil {
			g.failed = true
		}
	}()
	if g.capture != nil && len(g.capture.Fills) >= orderbook.V2OwnedLimitReceiptTradeCapacity {
		// Earlier effects may already exist. No extra effect is authorized
		// once the admitted bounded receipt capacity has been exhausted.
		return wallet.ErrUnknown
	}
	ctx, cancel := context.WithTimeout(g.ctx, 6*time.Second)
	defer cancel()
	c, err := standardV2ExecutionCandidateFor(g.scope, t)
	if err != nil {
		return err
	}
	if err := g.authority.AssertCurrent(ctx, g.scope); err != nil {
		return errV2LaneAuthority
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return errV2LaneAuthority
	}
	digestBytes := sha256.Sum256(raw)
	digest := hex.EncodeToString(digestBytes[:])
	if canonical, ok := g.authority.(*standardV2SignedBookAuthority); ok {
		digest = standardV2Hash(standardV2OwnedProofWire(c, canonical.expect.ReleaseEpoch))
	}
	if !validStandardV2Digest(digest) {
		return errV2LaneAuthority
	}
	proof, err := g.authority.PrepareExecution(ctx, c, digest)
	if err != nil || proof.Fence != g.scope || proof.CandidateDigest != digest || proof.EffectID != c.effectID() || !v2DispatchID.MatchString(proof.EvidenceID) {
		return errV2LaneAuthority
	}
	cmd := wallet.Command{Version: wallet.Version, Kind: "execute", Symbol: c.Scope.Symbol,
		EffectID: proof.EffectID, EvidenceID: proof.EvidenceID}
	receipt, err := g.client.Execute(ctx, g.lease, cmd)
	if err != nil {
		var rejected *wallet.Rejected
		if errors.As(err, &rejected) {
			return errV2Conflict
		}
		return wallet.ErrUnknown
	}
	if receipt.EffectID != cmd.EffectID || receipt.Kind != cmd.Kind || receipt.Symbol != cmd.Symbol ||
		receipt.EvidenceID != cmd.EvidenceID || receipt.Status != "applied" || receipt.Version < 1 ||
		receipt.IncidentID != "" || receipt.WindowID != "" || receipt.UnfundedRaw != 0 {
		return wallet.ErrUnknown
	}
	var observed *standardV2ObservedFillReceipt
	if g.capture != nil {
		g.capture.Fills = append(g.capture.Fills, standardV2ObservedFillReceipt{TradeID: c.TradeID, Receipt: receipt})
		observed = &g.capture.Fills[len(g.capture.Fills)-1]
	}
	applied, err := g.authority.ConfirmExecution(ctx, g.scope, cmd.EffectID)
	if err != nil || applied.Fence != g.scope || applied.CandidateDigest != digest ||
		applied.EvidenceID != proof.EvidenceID || applied.EffectID != cmd.EffectID || applied.TradeID != c.TradeID ||
		g.authority.AssertCurrent(ctx, g.scope) != nil {
		// Cash may already be committed: do not advance the local Book or
		// submit any new effect. Reconcile this same immutable proof.
		return wallet.ErrUnknown
	}
	if observed != nil {
		observed.Confirmed, observed.Commit = true, applied
	}
	return nil
}
