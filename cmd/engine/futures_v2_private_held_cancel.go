package main

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const standardV2PrivateHeldCancelPath = "/internal/v2/futures/held/cancel"

type v2CancelCanonical interface {
	ResolveOwnedCancel(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, bool, error)
	ExecuteOwnedCancel(context.Context, wallet.Lease, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error)
}

func (b *standardV2OwnedBook) dispatchPrivateOwnedCancel(ctx context.Context, s futuresV2Scope, in wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	open := b.ownedAdmission
	if open == nil || open.Authority == nil || s != b.scope || open.ReleaseEpoch != in.ReleaseEpoch || b.ref == nil ||
		b.blocked || b.ref.IsHalted() || open.ExpiresUnix <= time.Now().UTC().Unix() || b.AssertCurrent(ctx, s) != nil {
		return wallet.OwnedCancelResult{}, errV2LaneAuthority
	}
	fence := func() error {
		if open.ExpiresUnix <= time.Now().UTC().Unix() {
			return errV2LaneAuthority
		}
		return b.AssertCurrent(ctx, s)
	}
	return applyPrivateOwnedCancel(ctx, s, in, b.ref, open.Authority, b.lease, fence, b.hold)
}

type privateCancelBook interface {
	OrderByID(string) (*models.Order, bool)
	Cancel(string) (*models.Order, error)
}

func sameV2CancelReceipt(a, b wallet.OwnedCancelResult) bool {
	a.Receipt.Replayed, b.Receipt.Replayed = false, false
	return a == b
}

// The protected matcher lock covers this entire function. Canonical wallet
// intent/owner/version and immutable replay state, not a local cancellation,
// drive the result. Do not mutate the mirror on an uncertain wallet outcome.
func applyPrivateOwnedCancel(ctx context.Context, s futuresV2Scope, in wallet.OwnedCancelRequest, book privateCancelBook,
	w v2CancelCanonical, lease wallet.Lease, fence func() error, hold func() error) (wallet.OwnedCancelResult, error) {
	var zero wallet.OwnedCancelResult
	c := in.Command
	if ctx == nil || !in.Valid() || c.Symbol != s.Symbol || in.ReleaseRef != s.Release || book == nil || w == nil || fence == nil || hold == nil ||
		!lease.Matches(s.Symbol, s.Writer, s.Epoch) || fence() != nil {
		return zero, errV2LaneAuthority
	}
	check, terminal, e := w.ResolveOwnedCancel(ctx, lease, in)
	if wallet.IsOwnedCancelDenied(e) {
		return zero, errV2Conflict
	}
	if e != nil {
		return zero, errV2LaneAuthority
	}
	row, exists := book.OrderByID(c.OrderID)
	sameMirror := exists && row != nil && row.ID == c.OrderID && row.AccountID == c.UserID && row.Symbol == s.Symbol && row.Market == models.Futures &&
		restingFuturesV2(row.Status) && int64(row.Quantity) == check.QtyRaw && int64(row.Filled) == check.FilledBeforeRaw
	if terminal {
		// A restored Book has no canceled remainder. An original open mirror
		// can be repaired only with exact committed outcome plus live fence.
		if !check.Receipt.Replayed || !check.ValidFor(in, s.Epoch) || (exists && !sameMirror) || fence() != nil {
			return zero, hold()
		}
		if exists {
			after, e := book.Cancel(c.OrderID)
			if e != nil || after == nil || after.Status != models.StatusCancelled || int64(after.Filled) != check.FilledAfterRaw {
				return zero, hold()
			}
		}
		return check, nil
	}
	if !check.ValidFresh(in, s.Epoch) || !sameMirror || fence() != nil {
		return zero, errV2LaneAuthority
	}
	applied, e := w.ExecuteOwnedCancel(ctx, lease, in)
	if wallet.IsOwnedCancelDenied(e) {
		return zero, errV2Conflict
	}
	if e != nil || !applied.ValidFor(in, s.Epoch) || applied.QtyRaw != check.QtyRaw || applied.FilledBeforeRaw != check.FilledBeforeRaw ||
		applied.OpenHoldBeforeRaw != check.OpenHoldBeforeRaw || applied.PositionHoldBeforeRaw != check.PositionHoldBeforeRaw ||
		applied.WalletTotalBeforeRaw != check.WalletTotalBeforeRaw {
		return zero, hold()
	}
	confirmed, terminal, e := w.ResolveOwnedCancel(ctx, lease, in)
	if e != nil || !terminal || !confirmed.Receipt.Replayed || !confirmed.ValidFor(in, s.Epoch) || !sameV2CancelReceipt(applied, confirmed) || fence() != nil {
		return zero, hold()
	}
	after, e := book.Cancel(c.OrderID)
	if e != nil || after == nil || after.Status != models.StatusCancelled || int64(after.Filled) != applied.FilledAfterRaw {
		return zero, hold()
	}
	return applied, nil
}

type standardV2PrivateCancelLane struct {
	Epoch  int64
	Cancel func(context.Context, futuresV2Scope, wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error)
}

func readExactPrivateHeldCancelInput(w http.ResponseWriter, r *http.Request, path string, d *futuresV2OrderDispatch, pin standardV2PrivateGatewayIdentity) (recoveredFuturesV2Lane, wallet.OwnedCancelRequest, bool) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != path || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		http.NotFound(w, r)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	if !pin.matches(r) {
		http.Error(w, "private gateway identity unavailable", 403)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || mt != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
		len(r.Header.Values(futuresV2GatewayProofHeader)) != 0 || len(r.Header.Values("Authorization")) != 0 ||
		len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 {
		http.Error(w, "invalid exact cancellation", 400)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var in wallet.OwnedCancelRequest
	if e != nil || standardV2PreflightDecode(raw, &in) != nil || !in.Valid() {
		http.Error(w, "invalid exact cancellation", 400)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	if d == nil || d.legacy == nil || d.closed.Load() || !errors.Is(d.legacy.CheckLegacyBook(in.Command.Symbol, models.Futures), matching.ErrFuturesBookHeld) {
		http.Error(w, "owned lane unavailable", 503)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	entry, found := d.lanes[in.Command.Symbol]
	if !found || entry.scope.Release != in.ReleaseRef {
		http.Error(w, "owned cancel release unavailable", 503)
		return recoveredFuturesV2Lane{}, wallet.OwnedCancelRequest{}, false
	}
	return entry, in, true
}
func standardV2PrivateHeldCancelHTTP(d *futuresV2OrderDispatch, pin standardV2PrivateGatewayIdentity, lanes map[string]standardV2PrivateCancelLane) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		entry, in, ok := readExactPrivateHeldCancelInput(w, r, standardV2PrivateHeldCancelPath, d, pin)
		if !ok {
			return
		}
		l, ok := lanes[in.Command.Symbol]
		if !ok || l.Cancel == nil || l.Epoch != in.ReleaseEpoch {
			http.Error(w, "owned cancel release unavailable", 503)
			return
		}
		result, e := l.Cancel(r.Context(), entry.scope, in)
		if errors.Is(e, errV2Conflict) {
			http.Error(w, "exact cancel refused", 409)
			return
		}
		if e != nil || !result.ValidFor(in, entry.scope.Epoch) {
			http.Error(w, "cancel unconfirmed; reconcile original cancellation identity", 503)
			return
		}
		writeJSON(w, 200, result)
	}
}

func (s *standardV2PreparedStartup) privateHeldCancelHandler(pin standardV2PrivateGatewayIdentity) (http.HandlerFunc, error) {
	if s == nil || s.dispatch == nil || s.dispatch.closed.Load() || len(s.dispatch.lanes) == 0 || !strings.HasPrefix(pin.URI, "spiffe://") ||
		!validStandardV2Digest(pin.PublicKeyDigest) {
		return nil, errV2LaneAuthority
	}
	lanes := make(map[string]standardV2PrivateCancelLane, len(s.dispatch.lanes))
	for symbol, l := range s.dispatch.lanes {
		b, ok := l.authority.(*standardV2OwnedBook)
		if !ok || b == nil || b.ownedAdmission == nil || b.ownedAdmission.Authority == nil {
			return nil, errV2LaneAuthority
		}
		lanes[symbol] = standardV2PrivateCancelLane{b.ownedAdmission.ReleaseEpoch, b.dispatchPrivateOwnedCancel}
	}
	return standardV2PrivateHeldCancelHTTP(s.dispatch, pin, lanes), nil
}
