package main

import (
	"context"
	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
	"slices"
)

// Project only already verified signed wallet recovery into the internal
// Book mirror's owned order shape. The surrounding provider still must
// require a current canonical fence, reconcile position and outbox state,
// and bind this projection's Book digest to the approved cutover record.
func standardV2OwnedRecoveryProjection(s futuresV2Scope, in wallet.RecoverySnapshot) (standardV2OwnedSnapshot, error) {
	out := standardV2OwnedSnapshot{Scope: s}
	if in.Symbol != s.Symbol || in.ReleaseRef != s.Release || in.CheckpointRef != s.Checkpoint ||
		in.Writer != s.Writer || in.WriterGeneration != s.Epoch || in.Sequence < 1 ||
		!validStandardV2Digest(in.SnapshotSHA256) || in.Orders == nil {
		return standardV2OwnedSnapshot{}, errV2LaneAuthority
	}
	for _, w := range in.Orders {
		side := models.Buy
		switch w.Side {
		case "LONG":
		case "SHORT":
			side = models.Sell
		default:
			return standardV2OwnedSnapshot{}, errV2LaneAuthority
		}
		status := models.StatusOpen
		if w.FilledRaw > 0 {
			status = models.StatusPartiallyFilled
		}
		row := standardV2OwnedOrder{ID: w.ID, Version: w.Version, Filled: fixedpoint.Fixed(w.FilledRaw), HeldRaw: w.HeldRaw, CreatedNS: w.CreatedNS, Status: status,
			Place: futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: w.Account, ClientID: w.ClientID,
				Price: fixedpoint.Fixed(w.PriceRaw), Qty: fixedpoint.Fixed(w.QtyRaw), Side: side, Leverage: int(w.Leverage)}}
		if !row.valid(s) {
			return standardV2OwnedSnapshot{}, errV2LaneAuthority
		}
		out.Orders = append(out.Orders, row)
	}
	return out, nil
}

// The composed authority takes both recovery and V1-drained checkpoint
// projection from the real independently sealed wallet over pinned mTLS.
// The wrapped execution/owner operations still require their own canonical
// typed authority. No test SQL bridge supplies a production implementation.
type standardV2SignedBookAuthority struct {
	client   *wallet.Client
	owned    *wallet.OwnedAuthorityClient
	lease    wallet.Lease
	expect   wallet.RecoveryExpectation
	approved standardV2ProviderRequest
}

func (a *standardV2SignedBookAuthority) ReadBook(ctx context.Context, s futuresV2Scope) (standardV2OwnedSnapshot, error) {
	if a == nil || a.client == nil || s != a.approved.Scope || !a.lease.Matches(s.Symbol, s.Writer, s.Epoch) {
		return standardV2OwnedSnapshot{}, errV2LaneAuthority
	}
	v, e := a.client.ReadRecovery(ctx, a.lease, a.expect)
	if e != nil || int64(len(v.Effects)) != a.approved.Receipts || int64(len(v.Outbox)) != a.approved.OutboxCursor {
		return standardV2OwnedSnapshot{}, errV2LaneAuthority
	}
	p, e := standardV2OwnedRecoveryProjection(s, v)
	if e != nil || standardV2Hash(p.Orders) != a.approved.BookDigest {
		return standardV2OwnedSnapshot{}, errV2LaneAuthority
	}
	return p, nil
}

func (a *standardV2SignedBookAuthority) RecoverCutover(ctx context.Context, s futuresV2Scope) (standardV2CutoverCheckpoint, error) {
	// ReadRecovery verifiably binds signature, exact latest approved snapshot
	// and all zero V1 counts. Re-read at the barrier to preclude stale proof.
	v, e := a.ReadBook(ctx, s)
	if e != nil {
		return standardV2CutoverCheckpoint{}, e
	}
	return standardV2CutoverCheckpoint{Scope: s, ApprovalRef: a.approved.ApprovalRef, Product: "LIMIT_GTC", Cash: "BI2XUSD",
		CanonicalBookDigest: standardV2Hash(v.Orders), V1Drained: true, Sealed: true}, nil
}

// Direct legacy HTTP never acquires the separately pinned held-only gateway.
func (a *standardV2SignedBookAuthority) AuthorizeGateway(context.Context, futuresV2Scope, futuresV2Request, string) error {
	return errV2LaneAuthority
}

func (a *standardV2SignedBookAuthority) PrepareExecution(ctx context.Context, c standardV2ExecutionCandidate, d string) (standardV2PreparedExecution, error) {
	var zero standardV2PreparedExecution
	if a == nil || a.owned == nil || c.Scope != a.approved.Scope || !a.lease.Matches(c.Scope.Symbol, c.Scope.Writer, c.Scope.Epoch) {
		return zero, errV2LaneAuthority
	}
	w := standardV2OwnedProofWire(c, a.expect.ReleaseEpoch)
	if standardV2Hash(w) != d || a.AssertCurrent(ctx, c.Scope) != nil {
		return zero, errV2LaneAuthority
	}
	p, e := a.owned.PrepareOpening(ctx, a.lease, w)
	if e != nil || p.EffectID != c.effectID() || p.CandidateDigest != d || p.EvidenceID != "own-fill-"+d {
		return zero, errV2LaneAuthority
	}
	return standardV2PreparedExecution{Fence: c.Scope, CandidateDigest: d, EffectID: p.EffectID, EvidenceID: p.EvidenceID}, nil
}

func (a *standardV2SignedBookAuthority) ConfirmExecution(ctx context.Context, s futuresV2Scope, effect string) (standardV2CommittedExecution, error) {
	var zero standardV2CommittedExecution
	if a == nil || a.owned == nil || s != a.approved.Scope || !a.lease.Matches(s.Symbol, s.Writer, s.Epoch) {
		return zero, errV2LaneAuthority
	}
	q, e := a.owned.ConfirmOpening(ctx, a.lease, s.Checkpoint, effect)
	if e != nil || q.EffectID != effect || q.WriterGeneration != s.Epoch {
		return zero, wallet.ErrUnknown
	}
	return standardV2CommittedExecution{Fence: s, CandidateDigest: q.CandidateDigest, EffectID: q.EffectID, EvidenceID: q.EvidenceID, TradeID: q.TradeID}, nil
}

func (a *standardV2SignedBookAuthority) AssertCurrent(ctx context.Context, s futuresV2Scope) error {
	if a == nil || a.owned == nil || s != a.approved.Scope || !a.lease.Matches(s.Symbol, s.Writer, s.Epoch) {
		return errV2LaneAuthority
	}
	return a.owned.AssertCurrent(ctx, a.lease, s.Checkpoint)
}

func (a *standardV2SignedBookAuthority) scopedOwnedOrder(ctx context.Context, s futuresV2Scope, r futuresV2Request, id string) (standardV2OwnedOrder, bool, error) {
	var zero standardV2OwnedOrder
	if a == nil || a.owned == nil || s != a.approved.Scope || !standardV2PlaceSupported(s, r) || id != standardV2OrderID(s, r) {
		return zero, false, errV2LaneAuthority
	}
	q, e := a.owned.ReadOwnedOrder(ctx, a.lease, s.Checkpoint, id, r.Account, r.ClientID)
	if e != nil || !q.Present {
		return zero, false, e
	}
	side := models.Buy
	if q.Side == "SHORT" {
		side = models.Sell
	}
	row := standardV2OwnedOrder{ID: q.OrderID, Version: q.Version, Filled: fixedpoint.Fixed(q.FilledRaw), HeldRaw: q.HeldRaw, CreatedNS: q.CreatedNS,
		Status: models.OrderStatus(q.Status), Place: futuresV2Request{Operation: futuresV2Place, Symbol: s.Symbol, Account: q.Account, ClientID: q.ClientID,
			Price: fixedpoint.Fixed(q.PriceRaw), Qty: fixedpoint.Fixed(q.QtyRaw), Side: side, Leverage: int(q.Leverage)}}
	if !row.valid(s) || row.Place != r {
		return zero, false, errV2Conflict
	}
	return row, true, nil
}

func (a *standardV2SignedBookAuthority) scopedPlacement(ctx context.Context, s futuresV2Scope, r futuresV2Request, id string) (futuresV2Outcome, bool, error) {
	var zero futuresV2Outcome
	if a == nil || a.owned == nil || s != a.approved.Scope || !standardV2PlaceSupported(s, r) || id != standardV2OrderID(s, r) {
		return zero, false, errV2LaneAuthority
	}
	q, e := a.owned.ReadPlacement(ctx, a.lease, s.Checkpoint, id, r.Account, r.ClientID)
	if e != nil || !q.Present {
		return zero, false, e
	}
	row, found, e := a.scopedOwnedOrder(ctx, s, r, id)
	if e != nil || !found || row.Version < q.Version || q.QtyRaw != int64(r.Qty) || q.FilledRaw > int64(row.Filled) {
		return zero, false, errV2Conflict
	}
	result := futuresV2Outcome{Scope: s, Request: r, OrderID: q.OrderID, Status: models.OrderStatus(q.Status), Found: true,
		Quantity: fixedpoint.Fixed(q.QtyRaw), Filled: fixedpoint.Fixed(q.FilledRaw), TradeIDs: q.TradeIDs}
	if !validFuturesV2Outcome(s, r, result) {
		return zero, false, errV2LaneAuthority
	}
	return result, true, nil
}

func (a *standardV2SignedBookAuthority) SealPlacement(ctx context.Context, s futuresV2Scope, out futuresV2Outcome) (futuresV2Outcome, error) {
	var zero futuresV2Outcome
	if !out.Found || !validFuturesV2Outcome(s, out.Request, out) || out.OrderID != standardV2OrderID(s, out.Request) {
		return zero, errV2LaneAuthority
	}
	row, ok, e := a.scopedOwnedOrder(ctx, s, out.Request, out.OrderID)
	if e != nil || !ok || row.Filled != out.Filled || row.Place.Qty != out.Quantity {
		return zero, wallet.ErrUnknown
	}
	seal, e := a.owned.Seal(ctx, a.lease, out.Request.Account, out.Request.ClientID, row.Version)
	if e != nil || seal.OrderID != out.OrderID || seal.Version != row.Version ||
		(out.Status == models.StatusFilled) != (seal.Outcome == "FILLED") {
		return zero, wallet.ErrUnknown
	}
	got, ok, e := a.scopedPlacement(ctx, s, out.Request, out.OrderID)
	if e != nil || !ok || got.Status != out.Status || got.Quantity != out.Quantity || got.Filled != out.Filled || !slices.Equal(got.TradeIDs, out.TradeIDs) {
		return zero, wallet.ErrUnknown
	}
	return got, nil
}

// Compatibility requirements are intentionally denied. The recovered Book
// selected by the concrete builder uses exact owner/client reads, canonical
// private cancellation, and independent admission rather than these probes.
func (*standardV2SignedBookAuthority) ReadPlacement(context.Context, futuresV2Scope, string) (futuresV2Outcome, bool, error) {
	return futuresV2Outcome{}, false, errV2LaneAuthority
}
func (*standardV2SignedBookAuthority) ReadOwnedOrder(context.Context, futuresV2Scope, string, string) (standardV2OwnedOrder, bool, error) {
	return standardV2OwnedOrder{}, false, errV2LaneAuthority
}
func (*standardV2SignedBookAuthority) ReservePolicy(context.Context, futuresV2Scope, futuresV2Request) (standardV2ReservePolicy, error) {
	return standardV2ReservePolicy{}, errV2LaneAuthority
}
func (*standardV2SignedBookAuthority) ConfirmCancel(context.Context, futuresV2Scope, string) (standardV2CancelRecord, error) {
	return standardV2CancelRecord{}, errV2LaneAuthority
}
