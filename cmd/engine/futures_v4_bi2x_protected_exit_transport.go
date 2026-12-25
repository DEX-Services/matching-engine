//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type standardBI2XProtectedExitTransport struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.BI2XAtomicRecoveryLeaseV1
	client       *wallet.AtomicBI2XV4ExitClient
}

func newStandardBI2XProtectedExitTransport(s futuresV2Scope, epoch int64, l wallet.BI2XAtomicRecoveryLeaseV1, c *wallet.AtomicBI2XV4ExitClient) (*standardBI2XProtectedExitTransport, error) {
	b := &standardBI2XProtectedExitTransport{s, epoch, l, c}
	if !b.valid() {
		return nil, errV2LaneAuthority
	}
	return b, nil
}
func (b *standardBI2XProtectedExitTransport) valid() bool {
	return b != nil && b.client != nil && !b.scope.DrainOnly && b.scope.Symbol == "BI2X-BI2XUSD" && b.scope.Checkpoint != "" && b.releaseEpoch > 0 && b.client.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.releaseEpoch) && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch)
}
func (b *standardBI2XProtectedExitTransport) headMatches(h standardV3TransportHead) bool {
	return b.valid() && h.symbol == b.scope.Symbol && h.release == b.scope.Release && h.writer == b.scope.Writer && h.checkpoint == b.scope.Checkpoint && h.epoch == b.releaseEpoch && h.generation == b.scope.Epoch && h.sourceSeq > 0 && h.bookSeq > 0 && h.expires > time.Now().Unix() && validStandardV2Digest(h.source) && validStandardV2Digest(h.book)
}

type standardBI2XPendingNativeExit struct {
	plan      []byte
	submitted wallet.AtomicBI2XV4ExitSubmittedOriginal
}

// Only independently verified actual private same-lane mirrors qualify.
// An attempted native effect consumes the current private view even if
// its original acknowledgement is absent; no automatic retry/release.
func (b *standardBI2XProtectedExitTransport) withVerifiedMirror(m any, f func(*matching.Engine, standardV3TransportHead) (*standardBI2XPendingNativeExit, error)) (*standardBI2XPendingNativeExit, error) {
	if !b.valid() {
		return nil, errV2LaneAuthority
	}
	switch v := m.(type) {
	case *standardBI2XRecoveredMirror:
		if v == nil {
			return nil, errV2LaneAuthority
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		s := v.signed
		h := standardV3TransportHead{s.Symbol, s.ReleaseRef, s.WriterID, s.CurrentCheckpointRef, s.CurrentSourceSHA256, s.CurrentBookSHA256, s.ReleaseEpoch, s.WriterGeneration, s.CurrentSourceSequence, s.CurrentBookSequence, s.ExpiresUnix}
		if v.ref == nil || len(v.original) == 0 || s.Version != 4 || s.CustodyLane != wallet.BI2XAtomicCustodyLaneV1 || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		pending, e := f(v.ref, h)
		if pending != nil {
			v.ref.Stop()
			v.ref = nil
		}
		return pending, e
	case *standardBI2XRecoveredExitMirror:
		if v == nil {
			return nil, errV2LaneAuthority
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		s := v.signed
		h := standardV3TransportHead{s.Symbol, s.ReleaseRef, s.WriterID, s.CurrentCheckpointRef, s.CurrentSourceSHA256, s.CurrentBookSHA256, s.ReleaseEpoch, s.WriterGeneration, s.CurrentSourceSequence, s.CurrentBookSequence, s.ExpiresUnix}
		if v.ref == nil || len(v.original) == 0 || s.Version != 4 || s.CustodyLane != wallet.BI2XAtomicCustodyLaneV1 || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		pending, e := f(v.ref, h)
		if pending != nil {
			v.ref.Stop()
			v.ref = nil
		}
		return pending, e
	default:
		return nil, errV2LaneAuthority
	}
}
func (b *standardBI2XProtectedExitTransport) submitExit(ctx context.Context, mirror any, observation *standardBI2XAtomicObservation, r wallet.AtomicBI2XV4ExitRequest) (*standardBI2XPendingNativeExit, error) {
	if ctx == nil || ctx.Err() != nil || len(r.Plan) == 0 || len(r.Plan) > 32768 || r.ReaderLeaseBytes != nil {
		return nil, errV2LaneAuthority
	}
	r.Plan = bytes.Clone(r.Plan)
	marked, e := wallet.DecodeBI2XAtomicExitPlanV1(r.Plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	p := marked.Plan
	return b.withVerifiedMirror(mirror, func(ref *matching.Engine, h standardV3TransportHead) (*standardBI2XPendingNativeExit, error) {
		if ref.IsHalted() || p.SourceSHA256 != h.source || p.BookSHA256 != h.book || p.SourceSequence != h.sourceSeq || p.BookSequence != h.bookSeq || p.CheckpointRef != h.checkpoint || p.Symbol != h.symbol || p.ReleaseRef != h.release || p.ReleaseEpoch != h.epoch || p.WriterID != h.writer || p.WriterGeneration != h.generation || ctx.Err() != nil || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		var sample *wallet.BI2XStandingObservationV1
		if p.Kind == "CANCEL" {
			if observation != nil {
				return nil, errV2LaneAuthority
			}
			found := false
			for _, o := range ref.AllOrders() {
				if o.ID == p.First.OrderID {
					side := "LONG"
					if o.Side == models.Sell {
						side = "SHORT"
					}
					found = o.AccountID == p.First.OwnerID && side == p.First.Side && int64(o.Quantity-o.Filled) == p.First.QtyRaw
					break
				}
			}
			if !found {
				return nil, errV2LaneAuthority
			}
		} else {
			if observation == nil {
				return nil, errV2LaneAuthority
			}
			// The same existing actual private standing sample and original raw
			// lease may be claimed exactly once; never reread or accept a caller
			// supplied quote. Native validates exact lot/custody/price proofs.
			leaseProof, e := observation.claimExitMarkedPlan(marked)
			if e != nil {
				return nil, e
			}
			r.ReaderLeaseBytes = leaseProof
			s := observation.observation
			sample = &s
		}
		bound, stop := context.WithDeadline(ctx, time.Unix(h.expires, 0))
		defer stop()
		sent, e := b.client.SubmitExitOriginal(bound, b.lease, r, sample)
		if sent.PlanSHA256() == "" {
			return nil, e
		}
		return &standardBI2XPendingNativeExit{bytes.Clone(r.Plan), sent}, wallet.ErrUnknown
	})
}
func (b *standardBI2XProtectedExitTransport) exitRecovery(ctx context.Context, r wallet.AtomicBI2XV4ExitObservationRequest, pending *standardBI2XPendingNativeExit) (*standardBI2XExitRecoveryAttempt, error) {
	if !b.valid() || ctx == nil || ctx.Err() != nil || len(r.Plan) == 0 || len(r.Plan) > 32768 {
		return nil, errV2LaneAuthority
	}
	r.Plan = bytes.Clone(r.Plan)
	if pending != nil && (!bytes.Equal(pending.plan, r.Plan) || pending.submitted.PlanSHA256() != standardV2PreflightDigest(r.Plan)) {
		return nil, wallet.ErrUnknown
	}
	observed, e := b.client.ObserveExit(ctx, b.lease, r)
	if e != nil {
		return nil, e
	}
	pin, reply, ok := observed.Evidence()
	binding := standardBI2XExitRecoveryBinding{b.scope, b.releaseEpoch, b.lease, b.client}
	if !ok || !validStandardBI2XExitRecoveryBinding(binding, pin) || pending != nil && !observed.MatchesSubmitted(pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	return newStandardBI2XExitRecoveryAttempt(binding, pin, r.Plan, reply.Manifest, reply.Signature)
}
