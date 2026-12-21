package main

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const bi2xPrivateHeldCancelPath = "/internal/v2/futures/bi2x/held/cancel"

// Only returned by separately authorized assembly; no registration in main
// or in the standard prepared release service. Its mirror is never public.
type bi2xHeldCancelLane struct {
	mu             sync.Mutex
	scope          futuresV2Scope
	epoch          int64
	expires        time.Time
	legacy         *matching.Registry
	recovered      *standardV2BI2XHeldRecovered
	w              *wallet.BI2XHeldCancelClient
	uncertain      bool
	originalEffect string
	applied        *wallet.OwnedCancelResult
	closed         bool
}

func newBI2XHeldCancelLane(ctx context.Context, legacy *matching.Registry, recovered *standardV2BI2XHeldRecovered, w *wallet.BI2XHeldCancelClient, expires time.Time) (*bi2xHeldCancelLane, error) {
	if ctx == nil || ctx.Err() != nil || legacy == nil || recovered == nil || recovered.book == nil ||
		!expires.After(time.Now().UTC()) || expires.After(time.Now().UTC().Add(15*time.Minute)) ||
		recovered.snapshot.Symbol != standardV2BI2XContract ||
		!errors.Is(legacy.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) {
		return nil, errV2LaneAuthority
	}
	s := recovered.snapshot
	if !w.Matches(s.Release, s.Writer, s.ReleaseEpoch, s.WriterGeneration) || !recovered.claimedExit.CompareAndSwap(false, true) {
		return nil, errV2LaneAuthority
	}
	return &bi2xHeldCancelLane{scope: futuresV2Scope{Symbol: s.Symbol, Release: s.Release, Checkpoint: s.Checkpoint, Writer: s.Writer, Epoch: s.WriterGeneration},
		epoch: s.ReleaseEpoch, expires: expires, legacy: legacy, recovered: recovered, w: w}, nil
}

func (l *bi2xHeldCancelLane) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed {
		l.closed = true
		l.recovered.book.Stop()
		l.w.Close()
	}
}
func (l *bi2xHeldCancelLane) current(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil && !l.closed && time.Now().UTC().Before(l.expires) &&
		errors.Is(l.legacy.CheckLegacyBook(l.scope.Symbol, models.Futures), matching.ErrFuturesBookHeld)
}
func (l *bi2xHeldCancelLane) reconcile(ctx context.Context, in wallet.OwnedCancelRequest, val wallet.OwnedCancelResult) error {
	if !val.ValidFor(in, l.scope.Epoch) || !l.current(ctx) {
		return errV2LaneAuthority
	}
	book := l.recovered.book
	r, exists := book.OrderByID(in.Command.OrderID)
	if !exists {
		if l.applied != nil && sameV2CancelReceipt(*l.applied, val) {
			return nil
		}
		for _, effect := range l.recovered.snapshot.Effects {
			if effect.Kind == "cancel" && effect.ID == in.Command.EffectID && effect.Digest == in.CommandDigest {
				return nil
			}
		}
		return errV2LaneAuthority
	}
	mirror := func(row *models.Order) bool {
		return row != nil && row.ID == in.Command.OrderID && row.AccountID == in.Command.UserID && row.Symbol == l.scope.Symbol && row.Market == models.Futures &&
			restingFuturesV2(row.Status) && int64(row.Quantity) == val.QtyRaw && int64(row.Filled) == val.FilledBeforeRaw
	}
	if !mirror(r) || !l.matchesSignedOrder(in, val) {
		return errV2LaneAuthority
	}
	removed, e := book.Cancel(in.Command.OrderID)
	if e != nil || removed == nil || removed.Status != models.StatusCancelled || removed.AccountID != in.Command.UserID ||
		int64(removed.Filled) != val.FilledAfterRaw {
		return wallet.ErrUnknown
	}
	l.applied = &val
	l.originalEffect = in.Command.EffectID
	return nil
}
func (l *bi2xHeldCancelLane) matchesSignedOrder(in wallet.OwnedCancelRequest, v wallet.OwnedCancelResult) bool {
	for _, old := range l.recovered.snapshot.Orders {
		if old.ID == in.Command.OrderID {
			return old.Account == in.Command.UserID && old.Version == in.Command.ExpectedVersion &&
				old.QtyRaw == v.QtyRaw && old.FilledRaw == v.FilledBeforeRaw && old.HeldRaw == v.OpenHoldBeforeRaw
		}
	}
	return false
}
func (l *bi2xHeldCancelLane) cancel(ctx context.Context, in wallet.OwnedCancelRequest) (wallet.OwnedCancelResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var z wallet.OwnedCancelResult
	if !l.current(ctx) || !in.Valid() || in.Command.Symbol != standardV2BI2XContract || in.ReleaseRef != l.scope.Release || in.ReleaseEpoch != l.epoch ||
		(l.originalEffect != "" && in.Command.EffectID != l.originalEffect) {
		return z, errV2LaneAuthority
	}
	ctx, stop := context.WithDeadline(ctx, l.expires)
	defer stop()
	// Both wallet endpoints verify exact independently granted owner/intent,
	// release and writer lease using the DB clock. Once a write can have
	// happened, this process may reconcile only that original effect.
	v, terminal, e := l.w.Resolve(ctx, in)
	if wallet.IsOwnedCancelDenied(e) {
		return z, errV2Conflict
	}
	if e != nil {
		return z, e
	}
	if terminal {
		if e = l.reconcile(ctx, in, v); e != nil {
			l.uncertain = true
			l.originalEffect = in.Command.EffectID
			return z, e
		}
		return v, nil
	}
	if l.uncertain || l.applied != nil || !l.current(ctx) || !l.matchesSignedOrder(in, v) {
		return z, errV2LaneAuthority
	}
	row, exists := l.recovered.book.OrderByID(in.Command.OrderID)
	if !exists || row == nil || row.AccountID != in.Command.UserID || !restingFuturesV2(row.Status) ||
		int64(row.Quantity) != v.QtyRaw || int64(row.Filled) != v.FilledBeforeRaw {
		return z, errV2LaneAuthority
	}
	l.originalEffect = in.Command.EffectID
	l.uncertain = true
	written, e := l.w.Execute(ctx, in)
	if e != nil {
		if wallet.IsOwnedCancelDenied(e) {
			return z, errV2Conflict
		}
		return z, e
	}
	r, terminal, e := l.w.Resolve(ctx, in)
	if e != nil || !terminal || !sameV2CancelReceipt(written, r) ||
		v.QtyRaw != r.QtyRaw || v.FilledBeforeRaw != r.FilledBeforeRaw || v.OpenHoldBeforeRaw != r.OpenHoldBeforeRaw ||
		v.PositionHoldBeforeRaw != r.PositionHoldBeforeRaw || v.WalletTotalBeforeRaw != r.WalletTotalBeforeRaw {
		return z, wallet.ErrUnknown
	}
	if e = l.reconcile(ctx, in, r); e != nil {
		return z, e
	}
	return written, nil
}

func (l *bi2xHeldCancelLane) handler(peer standardV2PrivateGatewayIdentity) (http.HandlerFunc, error) {
	if l == nil || !strictlyPrivateIdentity(peer.URI) || !validStandardV2Digest(peer.PublicKeyDigest) {
		return nil, errV2LaneAuthority
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != bi2xPrivateHeldCancelPath || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", 405)
			return
		}
		if !peer.matches(r) {
			http.Error(w, "private cancellation gateway identity unavailable", 403)
			return
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 ||
			len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("Origin")) != 0 ||
			len(r.Header.Values(futuresV2GatewayProofHeader)) != 0 {
			http.Error(w, "invalid scoped cancellation", 400)
			return
		}
		raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		var request wallet.OwnedCancelRequest
		if e != nil || standardV2PreflightDecode(raw, &request) != nil || !request.Valid() || request.Command.Symbol != standardV2BI2XContract {
			http.Error(w, "invalid scoped cancellation", 400)
			return
		}
		answer, e := l.cancel(r.Context(), request)
		if errors.Is(e, errV2Conflict) {
			http.Error(w, "exact cancellation refused", 409)
			return
		}
		if e != nil || !answer.ValidFor(request, l.scope.Epoch) {
			http.Error(w, "cancellation unconfirmed; reconcile the original cancellation", 503)
			return
		}
		writeJSON(w, 200, answer)
	}, nil
}
