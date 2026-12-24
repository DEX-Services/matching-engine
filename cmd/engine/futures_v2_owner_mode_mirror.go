package main

import (
	"context"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// The V3 plan may be structurally valid while describing a different Book.
// This observation compares only what the actual owned mirror can prove:
// order identity, best opposing price, ordered makers and quantities. It is
// not admission, a current authoritative Book/custody head, a lot CAS, a
// receipt, or permission to execute. No V3 mutation handler is mounted.
func checkStandardV2OwnerModeMirror(ref *matching.Engine, s futuresV2Scope, releaseEpoch int64, p wallet.OwnerModePlanV3, now int64) error {
	i := p.Intent
	if ref == nil || ref.IsHalted() || s.DrainOnly ||
		p.ValidateEnvelope() != nil || p.ObservedUnix > now || now >= p.ExpiresUnix ||
		i.Symbol != s.Symbol || i.ReleaseRef != s.Release || i.ReleaseEpoch != releaseEpoch ||
		p.WriterID != s.Writer || p.WriterGeneration != s.Epoch || p.CheckpointRef != s.Checkpoint {
		return wallet.ErrOwnerModeInvalidV3
	}
	side := models.Buy
	if i.Side == "SHORT" {
		side = models.Sell
	}
	bound := i.LimitPriceRaw
	if i.OrderType == "MARKET" {
		// Only the explicit, externally approved directional price bound is
		// used. Never query an unbounded market Book or skip an over-cap bid.
		bound = i.MarketWorstPriceRaw
	}
	r := futuresV2Request{Operation: futuresV2Place, Symbol: i.Symbol, Account: i.OwnerID,
		ClientID: i.ClientID, Side: side, Price: fixedpoint.Fixed(bound),
		Qty: fixedpoint.Fixed(i.QtyRaw), Leverage: int(i.Leverage)}
	if !standardV2PlaceSupported(s, r) || i.OrderID != standardV2OrderID(s, r) {
		return wallet.ErrOwnerModeInvalidV3
	}
	// A temporary value-only projection to the ordinary price/FIFO
	// traversal, never submitted. In particular this does NOT represent
	// settlement of a reduce-only lot or release of an immediate remainder.
	o := standardV2OwnedOrder{ID: i.OrderID, Place: r}.mirror()
	if i.PostOnly {
		preview, err := ref.V2OwnedPostOnlyPreview(o)
		if err != nil || int64(preview.BestOpposingPrice) != p.BestOpposingPriceRaw {
			return wallet.ErrOwnerModeInvalidV3
		}
		// The envelope already enforces cross/no-cross and zero effects on
		// crossing refusal. No crossing maker is actually consumed.
		return nil
	}
	preview, err := ref.V2OwnedLimitPreview(o)
	if err != nil {
		return wallet.ErrOwnerModeInvalidV3
	}
	remaining := i.QtyRaw
	for _, f := range preview.Fills {
		qty, price := int64(f.Qty), int64(f.Price)
		if qty < 1 || qty > remaining || price < 1 || price > i.MaxPriceRaw {
			return wallet.ErrOwnerModeInvalidV3
		}
		remaining -= qty
	}
	if p.MatchableQtyRaw != i.QtyRaw-remaining {
		return wallet.ErrOwnerModeInvalidV3
	}
	if p.RefusalReason == "FOK_UNFILLABLE" {
		// The independently validated plan has no effects, and the actual
		// mirror must show the same insufficient matchable quantity.
		return nil
	}
	if len(preview.Fills) != len(p.Fills) {
		return wallet.ErrOwnerModeInvalidV3
	}
	for j, f := range preview.Fills {
		want := p.Fills[j]
		makerSide := "LONG"
		if f.MakerSide == models.Sell {
			makerSide = "SHORT"
		}
		if want.MakerOrderID != f.MakerOrderID || want.MakerOwnerID != f.MakerAccountID ||
			want.MakerSide != makerSide || want.MakerAvailableQtyRaw != int64(f.MakerAvailableQty) ||
			want.PriceRaw != int64(f.Price) || want.QtyRaw != int64(f.Qty) {
			return wallet.ErrOwnerModeInvalidV3
		}
	}
	return nil
}

// A protected lane can make this mirror-only observation under its existing
// serialization and current writer check. The caller cannot turn success
// into execution; once this lock is released the observation can be stale.
// A separately authorized actual atomic wallet executor must bind and
// revalidate the heads, intent, maker/lot versions and policy under the
// commit fence, then compare original canonical receipts without replaying
// already committed effects. No such V3 runtime is installed by this method.
func (b *standardV2OwnedBook) observeOwnerModeMirror(ctx context.Context, p wallet.OwnerModePlanV3) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	a := b.ownedAdmission
	if ctx == nil || b.blocked || b.ref == nil || b.unresolvedPlacement != nil ||
		a == nil || a.Authority == nil || !b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) ||
		a.ExpiresUnix <= time.Now().UTC().Unix() || b.AssertCurrent(ctx, b.scope) != nil {
		return errV2LaneAuthority
	}
	if err := checkStandardV2OwnerModeMirror(b.ref, b.scope, a.ReleaseEpoch, p, time.Now().UTC().Unix()); err != nil {
		return err
	}
	if b.AssertCurrent(ctx, b.scope) != nil {
		return errV2LaneAuthority
	}
	now := time.Now().UTC().Unix()
	if a.ExpiresUnix <= now || now >= p.ExpiresUnix {
		return errV2LaneAuthority
	}
	return nil
}
