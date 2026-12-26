//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"time"
)

// Separate actual BI2X-only protected role. Never receives a stock lease,
// stock plan, or V1 wallet fallback. No runtime mounting or self-approval.
type standardBI2XProtectedTransport struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.BI2XAtomicRecoveryLeaseV1
	client       *wallet.AtomicBI2XV4Client
}

func newStandardBI2XProtectedTransport(s futuresV2Scope, epoch int64, l wallet.BI2XAtomicRecoveryLeaseV1, c *wallet.AtomicBI2XV4Client) (*standardBI2XProtectedTransport, error) {
	b := &standardBI2XProtectedTransport{s, epoch, l, c}
	if !b.valid() {
		return nil, errV2LaneAuthority
	}
	return b, nil
}
func (b *standardBI2XProtectedTransport) valid() bool {
	return b != nil && b.client != nil && !b.scope.DrainOnly && b.scope.Symbol == "BI2X-BI2XUSD" && b.scope.Checkpoint != "" && b.releaseEpoch > 0 && b.client.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.releaseEpoch) && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch)
}
func (b *standardBI2XProtectedTransport) headMatches(s wallet.BI2XAtomicRecoveryManifestV1) bool {
	return b.valid() && s.Version == 4 && s.CustodyLane == wallet.BI2XAtomicCustodyLaneV1 && s.Symbol == b.scope.Symbol && s.ReleaseRef == b.scope.Release && s.ReleaseEpoch == b.releaseEpoch && s.WriterID == b.scope.Writer && s.WriterGeneration == b.scope.Epoch && s.CurrentCheckpointRef == b.scope.Checkpoint && s.CurrentSourceSequence > 0 && s.CurrentBookSequence > 0 && validStandardV2Digest(s.CurrentSourceSHA256) && validStandardV2Digest(s.CurrentBookSHA256) && s.ExpiresUnix > time.Now().Unix()
}

// The actual dedicated restored private mirror has no settler. Check only
// real price/FIFO traversal and plan correlation, never assign lots, effect
// IDs, or custody versions on the matcher. Native independently validates
// current authoritative source, versions, consent, funding and mark expiry.
func checkBI2XAtomicOpeningMirror(ref *matching.Engine, s futuresV2Scope, epoch int64, marked wallet.BI2XAtomicPlanV1, now int64) error {
	p, i := marked.Plan, marked.Plan.Intent
	if ref == nil || ref.IsHalted() || s.DrainOnly || marked.ValidateEnvelope() != nil || i.ReduceOnly || i.Symbol != "BI2X-BI2XUSD" || i.Symbol != s.Symbol || i.ReleaseRef != s.Release || i.ReleaseEpoch != epoch || p.WriterID != s.Writer || p.WriterGeneration != s.Epoch || p.CheckpointRef != s.Checkpoint || p.ObservedUnix > now || p.ExpiresUnix <= now {
		return errV2LaneAuthority
	}
	side := models.Buy
	if i.Side == "SHORT" {
		side = models.Sell
	}
	bound := i.LimitPriceRaw
	if i.OrderType == "MARKET" {
		bound = i.MarketWorstPriceRaw
	}
	// Value-only projection through unchanged shared price/FIFO walk; this
	// temporary order is never submitted or used as a stock authority.
	o := &models.Order{ID: i.OrderID, AccountID: i.OwnerID, ClientOrderID: i.ClientID, Symbol: i.Symbol, Market: models.Futures, Type: models.Limit, Side: side, TimeInForce: models.GTC, Price: fixedpoint.Fixed(bound), Quantity: fixedpoint.Fixed(i.QtyRaw), MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD", Leverage: int(i.Leverage)}
	if i.TimeInForce == "GTC" {
		preview, e := ref.V2OwnedPostOnlyPreview(o)
		if e != nil || int64(preview.BestOpposingPrice) != p.BestOpposingPriceRaw {
			return errV2LaneAuthority
		}
		return nil
	}
	preview, e := ref.V2OwnedLimitPreview(o)
	if e != nil {
		return errV2LaneAuthority
	}
	remaining := i.QtyRaw
	for _, f := range preview.Fills {
		q, price := int64(f.Qty), int64(f.Price)
		if q <= 0 || q > remaining || price <= 0 || price > i.MaxPriceRaw {
			return errV2LaneAuthority
		}
		remaining -= q
	}
	if p.MatchableQtyRaw != i.QtyRaw-remaining {
		return errV2LaneAuthority
	}
	if p.RefusalReason == "FOK_UNFILLABLE" {
		return nil
	}
	if len(preview.Fills) != len(p.Fills) {
		return errV2LaneAuthority
	}
	for j, f := range preview.Fills {
		w := p.Fills[j]
		makerSide := "LONG"
		if f.MakerSide == models.Sell {
			makerSide = "SHORT"
		}
		if w.MakerOrderID != f.MakerOrderID || w.MakerOwnerID != f.MakerAccountID || w.MakerSide != makerSide || w.MakerAvailableQtyRaw != int64(f.MakerAvailableQty) || w.PriceRaw != int64(f.Price) || w.QtyRaw != int64(f.Qty) {
			return errV2LaneAuthority
		}
	}
	return nil
}

// Pending exact original identity only, never a positive effect. The owner
// must use signed native observation and independent current checkpoint
// to reconcile, not replay the mark or release funds again.
type standardBI2XPendingNativeOpening struct {
	plan      []byte
	submitted wallet.AtomicBI2XV4SubmittedOriginal
}

// A previously recovered private mirror is evidence of the old/current
// readback, not a fresh dispatch authorization. Every new V4 opening via
// this path must use the SAME concrete protected consumer and independently
// pre-provisioned durable fresh gate. Never derive a new order from history.
func (b *standardBI2XProtectedTransport) submitOpen(ctx context.Context, mirror *standardBI2XRecoveredMirror, observation *standardBI2XAtomicObservation, r wallet.AtomicBI2XV4OpenRequest, gate *standardFreshNativeOpening, fresh standardNativePlanPreparationInput) (*standardFreshNativePending, error) {
	if !b.valid() || ctx == nil || ctx.Err() != nil || mirror == nil || observation == nil || gate == nil || gate.bi2xJournal == nil || gate.bi2x != b.client || gate.bi2xLease != b.lease ||
		gate.binding.scope != b.scope || gate.binding.epoch != b.releaseEpoch || fresh.observation != observation || len(r.Plan) == 0 || len(r.Plan) > 128<<10 || r.ReaderLeaseBytes != nil {
		return nil, errV2LaneAuthority
	}
	if r.Makers == nil || !freshOpeningWireBounds(r.Plan, r.OwnerSignature, r.PolicySignature, r.CheckpointManifest, r.CheckpointSignature, len(r.Makers)) {
		return nil, errV2LaneAuthority
	}
	for _, m := range r.Makers {
		if len(m.Signature) != 64 || !v2DispatchID.MatchString(m.EffectID) {
			return nil, errV2LaneAuthority
		}
	}
	body, e := json.Marshal(r)
	if e != nil || len(body) > 256<<10 {
		return nil, errV2LaneAuthority
	}
	var own wallet.AtomicBI2XV4OpenRequest
	if json.Unmarshal(body, &own) != nil {
		return nil, errV2LaneAuthority
	}
	r = own
	marked, e := wallet.DecodeBI2XAtomicPlanV1(r.Plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	p := marked.Plan
	mirror.mu.Lock()
	defer mirror.mu.Unlock()
	s := mirror.signed
	fp := gate.binding.pin
	if mirror.ref == nil || len(mirror.original) == 0 || standardV2PreflightDigest(mirror.original) != s.OutcomeSHA256 || !validStandardV2Digest(s.PlanSHA256) || standardV2PreflightDigest(r.Plan) == s.PlanSHA256 || !b.headMatches(s) ||
		p.SourceHeadSHA256 != s.CurrentSourceSHA256 || p.BookHeadSHA256 != s.CurrentBookSHA256 || p.CheckpointSequence != s.CurrentSourceSequence || p.BookSequence != s.CurrentBookSequence ||
		fp.Version != 4 || fp.Lane != wallet.BI2XAtomicCustodyLaneV1 || fp.CheckpointRef != s.CurrentCheckpointRef || fp.SourceSequence != s.CurrentSourceSequence || fp.BookSequence != s.CurrentBookSequence ||
		fp.SourceSHA256 != s.CurrentSourceSHA256 || fp.BookSHA256 != s.CurrentBookSHA256 ||
		checkBI2XAtomicOpeningMirror(mirror.ref, b.scope, b.releaseEpoch, marked, time.Now().Unix()) != nil || ctx.Err() != nil || !b.headMatches(s) {
		return nil, errV2LaneAuthority
	}
	// The existing fresh gate now verifies final signatures, actual two
	// protected V4 prestate reads (native excludes persistent V8), exact
	// observed mark/issuer, then fsyncs the pending marker before one send.
	// The independently signed mirror's CURRENT freshness horizon applies
	// through both actual native reads, journal fsync and potential send.
	// Expiry after a durable claim holds the original without a send.
	bounded, finish := context.WithDeadline(ctx, time.Unix(s.ExpiresUnix, 0))
	defer finish()
	pending, e := gate.submitBI2X(bounded, fresh, r)
	gate.mu.Lock()
	held := gate.used
	gate.mu.Unlock()
	if held {
		// Even physical-write ambiguity or cancellation after fsync is a hold,
		// never a reason to keep the old mirror available for another dispatch.
		mirror.ref.Stop()
		mirror.ref = nil
		if pending == nil || pending.version != 4 || pending.bi2xJournal != gate.bi2xJournal || !bytes.Equal(pending.plan, r.Plan) || pending.digest != standardV2PreflightDigest(r.Plan) {
			return nil, wallet.ErrUnknown
		}
		return verifiedFreshBI2XPendingIdentity(pending), wallet.ErrUnknown
	}
	return nil, e
}
func (b *standardBI2XProtectedTransport) openRecovery(ctx context.Context, r wallet.AtomicBI2XV4ObservationRequest, pending *standardBI2XPendingNativeOpening) (*standardBI2XRecoveryAttempt, error) {
	if !b.valid() || ctx == nil || ctx.Err() != nil || len(r.Plan) == 0 || len(r.Plan) > 128<<10 {
		return nil, errV2LaneAuthority
	}
	r.Plan = bytes.Clone(r.Plan)
	if pending != nil && (!bytes.Equal(pending.plan, r.Plan) || pending.submitted.PlanSHA256() != standardV2PreflightDigest(r.Plan)) {
		return nil, wallet.ErrUnknown
	}
	observed, e := b.client.ObserveOpen(ctx, b.lease, r)
	if e != nil {
		return nil, e
	}
	pin, reply, ok := observed.Evidence()
	binding := standardBI2XRecoveryBinding{b.scope, b.releaseEpoch, b.lease, b.client}
	if !ok || !validStandardBI2XRecoveryBinding(binding, pin) || pending != nil && !observed.MatchesSubmitted(pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	return newStandardBI2XRecoveryAttempt(binding, pin, r.Plan, reply.Manifest, reply.Signature)
}
