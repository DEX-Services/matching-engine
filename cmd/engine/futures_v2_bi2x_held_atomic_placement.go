package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// An unmounted one-shot held BI2X action. It does not own or mutate a local
// Book. A receipt refers to the original durable resting admission, never to
// the order's current visibility, current FIFO rank, or executable authority.
type bi2xHeldAtomicRestingAttempt struct {
	mu       sync.Mutex
	reg      *matching.Registry
	client   *wallet.BI2XHeldAtomicRestingClient
	original wallet.BI2XHeldAtomicRestingRequest
	expires  time.Time
	sent     bool
}

func heldBI2XLegacyExcluded(r *matching.Registry) bool {
	return r != nil && errors.Is(r.CheckLegacyBook(standardV2BI2XContract, models.Futures), matching.ErrFuturesBookHeld) &&
		r.CheckLegacyBook(standardV2BI2XContract, models.Spot) == nil
}

// Prepare is a distinct, strictly guarded write-candidate constructor; the
// read-only inspection marker never authorizes this path. An independently
// signed native quote and intent must match the protected Redis observation,
// recovered BI2X checkpoint, and separate immutable wallet write approval.
func prepareBI2XHeldAtomicResting(ctx context.Context, reg *matching.Registry, stage *standardV2BI2XHeldStage,
	price *standardV2PlatformFeed, client *wallet.BI2XHeldAtomicRestingClient, opening signedBI2XOpeningInputs,
	keys bi2xHeldOpeningPins, placement wallet.BI2XHeldAtomicRestingRequest) (*bi2xHeldAtomicRestingAttempt, error) {
	if ctx == nil || ctx.Err() != nil || !heldBI2XLegacyExcluded(reg) || stage == nil || stage.w == nil || price == nil ||
		stage.recoverySignerDigest != keys.RecoverySignerDigest ||
		!client.MatchesProtectedOpening(stage.scope.Release, stage.scope.Writer, stage.releaseEpoch, stage.scope.Epoch,
			stage.writerURI, keys.RecoverySignerDigest, keys.ApprovedMarkKeySHA, keys.ApprovedIntentKeySHA) {
		return nil, errV2LaneAuthority
	}
	expire := time.UnixMilli(placement.Authority.ExpiresMillis)
	if !expire.After(time.Now().UTC()) || !client.ValidExact(placement) ||
		placement.Authority.ObservedMillis != opening.Mark.ObservedMillis ||
		placement.Authority.ExpiresMillis > opening.Intent.ExpiresMillis ||
		placement.Authority.ExpiresMillis > opening.Mark.ExpiresMillis {
		return nil, errV2LaneAuthority
	}
	checked, stop := context.WithDeadline(ctx, expire)
	defer stop()
	recovered, err := stage.prepare(checked, reg)
	if err != nil {
		return nil, errV2LaneAuthority
	}
	defer recovered.book.Stop()
	m, err := price.read(checked)
	if err != nil {
		return nil, errV2LaneAuthority
	}
	req, err := bi2xExactOpeningInputs(opening, keys, recovered.snapshot, m, time.Now().UTC())
	if err != nil || req != placement.Request || checked.Err() != nil || !heldBI2XLegacyExcluded(reg) || !recovered.claimMutation() {
		return nil, errV2LaneAuthority
	}
	placement.AuthoritySignature = bytes.Clone(placement.AuthoritySignature)
	placement.ReserveCommand = bytes.Clone(placement.ReserveCommand)
	return &bi2xHeldAtomicRestingAttempt{reg: reg, client: client, original: placement, expires: expire}, nil
}

func (a *bi2xHeldAtomicRestingAttempt) placeOnce(ctx context.Context) (wallet.BI2XHeldOpeningEvidence, error) {
	var z wallet.BI2XHeldOpeningEvidence
	if a == nil || ctx == nil {
		return z, errV2LaneAuthority
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sent || ctx.Err() != nil || !time.Now().UTC().Before(a.expires) || !heldBI2XLegacyExcluded(a.reg) {
		return z, errV2LaneAuthority
	}
	a.sent = true
	checked, stop := context.WithDeadline(ctx, a.expires)
	defer stop()
	result, err := a.client.PlaceOnce(checked, a.original)
	if err != nil || !a.client.ExactCommitted(a.original, result) || !heldBI2XLegacyExcluded(a.reg) {
		// May already have durably committed; never grant another attempt,
		// retry with a fresh identity, or submit anything to an old Book.
		return z, wallet.ErrUnknown
	}
	return result, nil
}

// A late retry sends the original sequence/candidate/mark/command exactly.
// No old Book is recovered here. Expiry is rechecked by the native SQL wallet
// clock: only its verified terminal branch can succeed after expiry. The
// local wall clock is a conservative prerequisite, not write authority.
func replayBI2XHeldAtomicRestingOriginal(ctx context.Context, r *matching.Registry,
	client *wallet.BI2XHeldAtomicRestingClient, original wallet.BI2XHeldAtomicRestingRequest) (wallet.BI2XHeldOpeningEvidence, error) {
	var z wallet.BI2XHeldOpeningEvidence
	if ctx == nil || ctx.Err() != nil || !heldBI2XLegacyExcluded(r) || !client.ValidExact(original) ||
		time.Now().UTC().UnixMilli() <= original.Authority.ExpiresMillis {
		return z, errV2LaneAuthority
	}
	o, e := client.PlaceOnce(ctx, original)
	if e != nil || !client.ExactCommitted(original, o) {
		// In particular 409 does not certify absence after an uncertain reply.
		return z, wallet.ErrUnknown
	}
	return o, nil
}

type bi2xHeldAtomicRecoveredView struct {
	mirror *standardV2BI2XHeldRecovered
}

// Existing native RESTING receipt does not supply current Book state or a
// CreatedNS/FIFO priority. A newer exact native signed recovery drives the
// only acceptable mirror; no Book.Submit or manufactured rank is used.
func restoreBI2XHeldAtomicRestingView(ctx context.Context, r *matching.Registry,
	fresh *standardV2BI2XHeldStage, client *wallet.BI2XHeldAtomicRestingClient, original wallet.BI2XHeldAtomicRestingRequest,
	result wallet.BI2XHeldOpeningEvidence) (*bi2xHeldAtomicRecoveredView, error) {
	if ctx == nil || ctx.Err() != nil || !heldBI2XLegacyExcluded(r) || fresh == nil || fresh.w == nil ||
		!client.ExactCommitted(original, result) {
		return nil, errV2LaneAuthority
	}
	in, auth := original.Request, original.Authority
	if fresh.scope.Release != in.ReleaseRef || fresh.releaseEpoch != in.ReleaseEpoch || fresh.scope.Epoch != in.WriterGeneration ||
		fresh.scope.Writer != auth.Writer || fresh.scope.Checkpoint == in.CheckpointRef {
		return nil, errV2LaneAuthority
	}
	mirror, e := fresh.prepare(ctx, r)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	if !bi2xAtomicRestingNativeSnapshotMatches(mirror.snapshot, original) ||
		!heldBI2XLegacyExcluded(r) || ctx.Err() != nil {
		mirror.book.Stop()
		return nil, errV2LaneAuthority
	}
	return &bi2xHeldAtomicRecoveredView{mirror}, nil
}

func (v *bi2xHeldAtomicRecoveredView) close() {
	if v != nil {
		v.mirror.book.Stop()
	}
}

func bi2xAtomicRestingNativeSnapshotMatches(s wallet.BI2XHeldRecoverySnapshot, original wallet.BI2XHeldAtomicRestingRequest) bool {
	in := original.Request
	if !in.Valid() || s.Symbol != standardV2BI2XContract || s.Release != in.ReleaseRef || s.ReleaseEpoch != in.ReleaseEpoch ||
		s.Writer != original.Authority.Writer || s.WriterGeneration != in.WriterGeneration ||
		s.Checkpoint == in.CheckpointRef || s.Sequence <= in.CheckpointSequence || s.Digest == in.SnapshotDigest ||
		!validStandardV2Digest(s.Digest) {
		return false
	}
	orders, effects := 0, 0
	for _, row := range s.Orders {
		if row.ID != in.OrderID {
			continue
		}
		orders++
		if row.Account != in.Account || row.ClientID != in.ClientID || row.Side != in.Side ||
			row.PriceRaw != in.PriceRaw || row.QtyRaw != in.QtyRaw || row.Leverage != in.Leverage ||
			row.Version != 1 || row.FilledRaw != 0 || row.HeldRaw <= 0 || row.CreatedNS <= 0 {
			return false
		}
	}
	for _, row := range s.Effects {
		if row.ID == "reserve-"+in.OrderID {
			effects++
			if row.Kind != "reserve" || row.Digest != original.Authority.ReserveDigest {
				return false
			}
		}
	}
	return orders == 1 && effects == 1
}
