package main

import (
	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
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
