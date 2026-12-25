package main

import (
	"bytes"
	"context"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
	"time"
)

// Deliberately private stock V3 role composition. No normal main/provider
// mounting or alternate ordinary V2 settlement path. This registration
// requires externally admitted current release/checkpoint and wallet lease.
// It is not proof of deployed independent role custody or activation.
type standardV3ProtectedTransport struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.Lease
	client       *wallet.AtomicV3Client
}

func newStandardV3ProtectedTransport(s futuresV2Scope, epoch int64, l wallet.Lease, c *wallet.AtomicV3Client) (*standardV3ProtectedTransport, error) {
	if s.DrainOnly || epoch < 1 || c == nil || s.Symbol == "BI2X-BI2XUSD" || s.Checkpoint == "" || !c.MatchesBinding(s.Symbol, s.Writer, s.Release, epoch) || !l.Matches(s.Symbol, s.Writer, s.Epoch) {
		return nil, errV2LaneAuthority
	}
	return &standardV3ProtectedTransport{s, epoch, l, c}, nil
}
func (b *standardV3ProtectedTransport) valid() bool {
	return b != nil && b.client != nil && !b.scope.DrainOnly && b.client.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.releaseEpoch) && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch)
}

// Only the two actual verified private mirror types can supply a current
// pre-image. Never repin a legacy GTC startup snapshot or infer a native
// head from orders alone. Copying a mirror is not supported; real owner
// holds its mutex, and a dispatched effect consumes the private view.
type standardV3TransportHead struct {
	symbol, release, writer, checkpoint, source, book string
	epoch, generation, sourceSeq, bookSeq, expires    int64
}

func (b *standardV3ProtectedTransport) withVerifiedMirror(m any, f func(*matching.Engine, standardV3TransportHead) (*standardV3PendingNativeDecision, error)) (*standardV3PendingNativeDecision, error) {
	if !b.valid() {
		return nil, errV2LaneAuthority
	}
	switch v := m.(type) {
	case *standardV3RecoveredMirror:
		if v == nil {
			return nil, errV2LaneAuthority
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		s := v.signed
		h := standardV3TransportHead{s.Symbol, s.ReleaseRef, s.WriterID, s.CurrentCheckpointRef, s.CurrentSourceSHA256, s.CurrentBookSHA256, s.ReleaseEpoch, s.WriterGeneration, s.CurrentSourceSequence, s.CurrentBookSequence, s.ExpiresUnix}
		if v.ref == nil || len(v.original) == 0 || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		pending, e := f(v.ref, h)
		if pending != nil {
			v.ref.Stop()
			v.ref = nil
		}
		return pending, e
	case *standardV3RecoveredExitMirror:
		if v == nil {
			return nil, errV2LaneAuthority
		}
		v.mu.Lock()
		defer v.mu.Unlock()
		s := v.signed
		h := standardV3TransportHead{s.Symbol, s.ReleaseRef, s.WriterID, s.CurrentCheckpointRef, s.CurrentSourceSHA256, s.CurrentBookSHA256, s.ReleaseEpoch, s.WriterGeneration, s.CurrentSourceSequence, s.CurrentBookSequence, s.ExpiresUnix}
		if v.ref == nil || len(v.original) == 0 || !b.headMatches(h) {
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
func (b *standardV3ProtectedTransport) headMatches(h standardV3TransportHead) bool {
	return b.valid() && h.symbol == b.scope.Symbol && h.release == b.scope.Release && h.writer == b.scope.Writer && h.checkpoint == b.scope.Checkpoint && h.epoch == b.releaseEpoch && h.generation == b.scope.Epoch && h.sourceSeq > 0 && h.bookSeq > 0 && h.expires > time.Now().Unix() && validStandardV2Digest(h.source) && validStandardV2Digest(h.book)
}

// One dispatch creates unresolved evidence even if its received original
// bytes are well formed. A missing result preserves the original plan
// digest for read-only reconciliation. Never automatically resubmit a plan,
// release again, or mutate a Book from provisional bytes.
type standardV3PendingNativeDecision struct {
	origin    *wallet.AtomicV3Client
	kind      string
	plan      []byte
	submitted wallet.AtomicV3SubmittedOriginal
}

func (b *standardV3ProtectedTransport) submitOpen(ctx context.Context, mirror any, r wallet.AtomicV3OpenRequest) (*standardV3PendingNativeDecision, error) {
	if ctx == nil || ctx.Err() != nil || len(r.Plan) == 0 || len(r.Plan) > 128<<10 {
		return nil, errV2LaneAuthority
	}
	r.Plan = bytes.Clone(r.Plan)
	p, e := wallet.DecodeOwnerModePlanV3(r.Plan)
	if e != nil || p.Intent.ReduceOnly {
		return nil, errV2LaneAuthority
	}
	return b.withVerifiedMirror(mirror, func(ref *matching.Engine, h standardV3TransportHead) (*standardV3PendingNativeDecision, error) {
		if p.SourceHeadSHA256 != h.source || p.BookHeadSHA256 != h.book || p.CheckpointSequence != h.sourceSeq || p.BookSequence != h.bookSeq || p.CheckpointRef != h.checkpoint || checkStandardV2OwnerModeMirror(ref, b.scope, b.releaseEpoch, p, time.Now().Unix()) != nil || ctx.Err() != nil || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		bound, stop := context.WithDeadline(ctx, time.Unix(h.expires, 0))
		defer stop()
		submitted, e := b.client.SubmitOpenOriginal(bound, b.lease, r)
		if submitted.PlanSHA256() == "" {
			return nil, e
		}
		return &standardV3PendingNativeDecision{origin: b.client, kind: "OPEN", plan: bytes.Clone(r.Plan), submitted: submitted}, wallet.ErrUnknown
	})
}
func (b *standardV3ProtectedTransport) submitExit(ctx context.Context, mirror any, r wallet.AtomicV3ExitRequest) (*standardV3PendingNativeDecision, error) {
	if ctx == nil || ctx.Err() != nil || len(r.Plan) == 0 || len(r.Plan) > 16384 {
		return nil, errV2LaneAuthority
	}
	r.Plan = bytes.Clone(r.Plan)
	p, e := wallet.DecodeAtomicV3ExitPlan(r.Plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	return b.withVerifiedMirror(mirror, func(ref *matching.Engine, h standardV3TransportHead) (*standardV3PendingNativeDecision, error) {
		if ref.IsHalted() || p.SourceSHA256 != h.source || p.BookSHA256 != h.book || p.SourceSequence != h.sourceSeq || p.BookSequence != h.bookSeq || p.CheckpointRef != h.checkpoint || p.Symbol != h.symbol || p.ReleaseRef != h.release || p.ReleaseEpoch != h.epoch || p.WriterID != h.writer || p.WriterGeneration != h.generation || ctx.Err() != nil || !b.headMatches(h) {
			return nil, errV2LaneAuthority
		}
		// Check the actual remaining resting order when canceling. Native
		// current source/custody/lot versions and exact signed paired close
		// instructions are checked by the independent atomic executor, not
		// inferred from this Book. No local lot/fee release is attempted.
		if p.Kind == "CANCEL" {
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
		}
		bound, stop := context.WithDeadline(ctx, time.Unix(h.expires, 0))
		defer stop()
		submitted, e := b.client.SubmitExitOriginal(bound, b.lease, r)
		if submitted.PlanSHA256() == "" {
			return nil, e
		}
		return &standardV3PendingNativeDecision{origin: b.client, kind: "EXIT", plan: bytes.Clone(r.Plan), submitted: submitted}, wallet.ErrUnknown
	})
}

// After any attempted write, only actual independently signed observation
// and the same exact original native read(s) can resolve the pending plan.
// A new current checkpoint is supplied independently; never use a server
// reply to derive the expected pin. For process restart, exact persisted
// original plan and independently admitted scope suffice for read-only
// reconciliation without a local pending object.
func (b *standardV3ProtectedTransport) openRecovery(ctx context.Context, req wallet.AtomicV3ObservationRequest, pending *standardV3PendingNativeDecision) (*standardV3RecoveryAttempt, error) {
	if !b.valid() || ctx == nil || ctx.Err() != nil || len(req.Plan) == 0 || len(req.Plan) > 128<<10 {
		return nil, errV2LaneAuthority
	}
	req.Plan = bytes.Clone(req.Plan)
	if pending != nil && (!pending.origin.SharesStockAttemptJournal(b.client) || pending.kind != "OPEN" || !bytes.Equal(pending.plan, req.Plan) || pending.submitted.PlanSHA256() != standardV2PreflightDigest(req.Plan)) {
		return nil, wallet.ErrUnknown
	}
	if b.client.StockAttemptJournalConfigured() && (!b.client.HasStockAttemptJournal() || !b.client.MatchesRetainedStockOriginal("OPEN", req.Plan)) {
		return nil, wallet.ErrUnknown
	}
	observed, e := b.client.ObserveOpen(ctx, b.lease, req)
	if e != nil {
		return nil, e
	}
	pin, reply, ok := observed.Evidence()
	if !ok || !validStandardV3RecoveryScope(b.scope, b.releaseEpoch, b.lease, pin) || pending != nil && !observed.MatchesSubmitted(pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	a, e := newStandardV3RecoveryAttempt(standardV3RecoveryBinding{b.scope, b.releaseEpoch, b.lease, b.client}, pin, req.Plan, reply.Manifest, reply.Signature)
	if e != nil {
		return nil, e
	}
	if b.client.StockAttemptJournalConfigured() {
		a.durable, e = b.client.StockResolution(b.lease, observed)
		if e != nil {
			return nil, wallet.ErrUnknown
		}
		if pending != nil {
			if raw, ok := pending.submitted.UnverifiedOriginal(); ok {
				a.provisionalSHA = standardV2PreflightDigest(raw)
			}
		}
	}
	return a, nil
}
func (b *standardV3ProtectedTransport) exitRecovery(ctx context.Context, req wallet.AtomicV3ObservationRequest, pending *standardV3PendingNativeDecision) (*standardV3ExitRecoveryAttempt, error) {
	if !b.valid() || ctx == nil || ctx.Err() != nil || len(req.Plan) == 0 || len(req.Plan) > 16384 {
		return nil, errV2LaneAuthority
	}
	req.Plan = bytes.Clone(req.Plan)
	if pending != nil && (!pending.origin.SharesStockAttemptJournal(b.client) || pending.kind != "EXIT" || !bytes.Equal(pending.plan, req.Plan) || pending.submitted.PlanSHA256() != standardV2PreflightDigest(req.Plan)) {
		return nil, wallet.ErrUnknown
	}
	if b.client.StockAttemptJournalConfigured() && (!b.client.HasStockAttemptJournal() || !b.client.MatchesRetainedStockOriginal("EXIT", req.Plan)) {
		return nil, wallet.ErrUnknown
	}
	observed, e := b.client.ObserveExit(ctx, b.lease, req)
	if e != nil {
		return nil, e
	}
	pin, reply, ok := observed.Evidence()
	if !ok || !validStandardV3RecoveryScope(b.scope, b.releaseEpoch, b.lease, pin) || pending != nil && !observed.MatchesSubmitted(pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	a, e := newStandardV3ExitRecoveryAttempt(standardV3ExitRecoveryBinding{b.scope, b.releaseEpoch, b.lease, b.client}, pin, req.Plan, reply.Manifest, reply.Signature)
	if e != nil {
		return nil, e
	}
	if b.client.StockAttemptJournalConfigured() {
		a.durable, e = b.client.StockResolution(b.lease, observed)
		if e != nil {
			return nil, wallet.ErrUnknown
		}
		if pending != nil {
			if raw, ok := pending.submitted.UnverifiedOriginal(); ok {
				a.provisionalSHA = standardV2PreflightDigest(raw)
			}
		}
	}
	return a, nil
}
