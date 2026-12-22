package main

import (
	"context"
	"errors"
	"net/http"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

const standardV2PrivateHeldCancelStatePath = "/internal/v2/futures/held/cancel-state"

// Operation-scoped native owner inquiry, not a general positions or wallet
// API. Nothing mounts this endpoint in standard startup.
type standardV2OwnedCancelState struct {
	ReleaseRef       string             `json:"releaseRef"`
	ReleaseEpoch     int64              `json:"releaseEpoch"`
	WriterGeneration int64              `json:"writerGeneration"`
	Symbol           string             `json:"symbol"`
	Account          string             `json:"account"`
	OrderID          string             `json:"orderId"`
	IntentID         string             `json:"intentId"`
	Version          int64              `json:"version"`
	Status           models.OrderStatus `json:"status"`
	QuantityRaw      int64              `json:"quantityRaw"`
	FilledRaw        int64              `json:"filledRaw"`
	OpenHoldRaw      int64              `json:"openHoldRaw"`
	PositionHoldRaw  int64              `json:"positionHoldRaw"`
	EffectID         string             `json:"effectId,omitempty"`
}

func (v standardV2OwnedCancelState) validFor(in wallet.OwnedCancelRequest, current int64) bool {
	c := in.Command
	if v.ReleaseRef != in.ReleaseRef || v.ReleaseEpoch != in.ReleaseEpoch || v.Symbol != c.Symbol ||
		v.Account != c.UserID || v.OrderID != c.OrderID || v.IntentID != in.IntentID ||
		v.WriterGeneration < 1 || v.WriterGeneration > current || v.QuantityRaw <= 0 ||
		v.FilledRaw < 0 || v.FilledRaw >= v.QuantityRaw || v.PositionHoldRaw < 0 {
		return false
	}
	switch v.Status {
	case models.StatusOpen, models.StatusPartiallyFilled:
		return v.WriterGeneration == current && v.Version == c.ExpectedVersion && v.EffectID == "" &&
			v.OpenHoldRaw > 0 && (v.FilledRaw == 0) == (v.Status == models.StatusOpen)
	case models.StatusCancelled:
		return v.Version == c.ExpectedVersion+1 && v.EffectID == c.EffectID && v.OpenHoldRaw == 0
	default:
		return false
	}
}

type v2CancelReadAuthority interface {
	ResolveOwnedCancel(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error)
}

func readPrivateOwnedCancelState(ctx context.Context, s futuresV2Scope, in wallet.OwnedCancelRequest, w v2CancelReadAuthority, lease wallet.Lease,
	fence func() error) (standardV2OwnedCancelState, error) {
	var zero standardV2OwnedCancelState
	if ctx == nil || w == nil || fence == nil || !in.Valid() || in.ReleaseRef != s.Release || in.Command.Symbol != s.Symbol ||
		!lease.Matches(s.Symbol, s.Writer, s.Epoch) || fence() != nil {
		return zero, errV2LaneAuthority
	}
	got, settled, err := w.ResolveOwnedCancel(ctx, lease, in)
	if wallet.IsOwnedCancelDenied(err) {
		return zero, errV2Conflict
	}
	if err != nil || fence() != nil {
		return zero, errV2LaneAuthority
	}
	result := standardV2OwnedCancelState{ReleaseRef: in.ReleaseRef, ReleaseEpoch: in.ReleaseEpoch, WriterGeneration: got.WriterGeneration,
		Symbol: in.Command.Symbol, Account: in.Command.UserID, OrderID: in.Command.OrderID, IntentID: in.IntentID,
		Version: in.Command.ExpectedVersion, Status: models.StatusOpen, QuantityRaw: got.QtyRaw, FilledRaw: got.FilledAfterRaw,
		OpenHoldRaw: got.OpenHoldAfterRaw, PositionHoldRaw: got.PositionHoldAfterRaw}
	if settled {
		if !got.Receipt.Replayed || !got.ValidFor(in, s.Epoch) {
			return zero, errV2LaneAuthority
		}
		result.Status, result.Version, result.EffectID = models.StatusCancelled, got.Receipt.Version, got.Receipt.EffectID
	} else {
		if !got.ValidFresh(in, s.Epoch) {
			return zero, errV2LaneAuthority
		}
		if result.FilledRaw > 0 {
			result.Status = models.StatusPartiallyFilled
		}
	}
	return result, nil
}

type standardV2PrivateCancelStateLane struct {
	Epoch int64
	Read  func(context.Context, futuresV2Scope, wallet.OwnedCancelRequest) (standardV2OwnedCancelState, error)
}

func standardV2PrivateHeldCancelStateHTTP(d *futuresV2OrderDispatch, pin standardV2PrivateGatewayIdentity, lanes map[string]standardV2PrivateCancelStateLane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		entry, in, ok := readExactPrivateHeldCancelInput(w, r, standardV2PrivateHeldCancelStatePath, d, pin)
		if !ok {
			return
		}
		l, ok := lanes[in.Command.Symbol]
		if !ok || l.Read == nil || l.Epoch != in.ReleaseEpoch {
			http.Error(w, "owned inquiry unavailable", http.StatusServiceUnavailable)
			return
		}
		out, err := l.Read(r.Context(), entry.scope, in)
		if errors.Is(err, errV2Conflict) {
			http.Error(w, "exact owner inquiry refused", http.StatusConflict)
			return
		}
		if err != nil || !out.validFor(in, entry.scope.Epoch) {
			http.Error(w, "exact owner inquiry unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, out)
	}
}
