//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// These three injected protected native roles are separate capability
// boundaries. No HTTP routes or role credentials are manufactured here.
// The eventual concrete native transport independently verifies all full
// signed input evidence, exact current scope and native admission.
type standardBI2XFeeCurrentReaderV8 interface {
	ReadCurrentBI2XFeeV8(context.Context, wallet.BI2XFeeRecoveryLeaseV8) ([]byte, error)
}
type standardBI2XFeeExecutorV8 interface {
	SubmitBI2XFeeV8(context.Context, wallet.BI2XFeeRecoveryLeaseV8, string, []byte, wallet.BI2XFeeNativeProofV8) ([]byte, error)
}
type standardBI2XFeeFreshDispatchV8 struct {
	mu             sync.Mutex
	used, adopted  bool
	scope          futuresV2Scope
	releaseEpoch   int64
	lease          wallet.BI2XFeeRecoveryLeaseV8
	leaseSHA, kind string
	authority      wallet.BI2XFeeFreshAuthorityV8
	current        standardBI2XFeeCurrentReaderV8
	executor       standardBI2XFeeExecutorV8
	original       standardBI2XFeeNativeRecoveryReader
	pending        *standardBI2XFeeFreshPendingV8
	journal        *wallet.BI2XFeeAttemptJournalV8
}
type standardBI2XFeeFreshPendingV8 struct {
	verified                wallet.BI2XFeeFreshPlanV8
	planSHA, provisionalSHA string
}

func newStandardBI2XFeeFreshDispatchV8(scope futuresV2Scope, epoch int64, l wallet.BI2XFeeRecoveryLeaseV8, leaseSHA, kind string, a wallet.BI2XFeeFreshAuthorityV8, current standardBI2XFeeCurrentReaderV8, executor standardBI2XFeeExecutorV8, original standardBI2XFeeNativeRecoveryReader) (*standardBI2XFeeFreshDispatchV8, error) {
	g := &standardBI2XFeeFreshDispatchV8{scope: scope, releaseEpoch: epoch, lease: l, leaseSHA: leaseSHA, kind: kind, authority: a, current: current, executor: executor, original: original}
	if !g.valid() {
		return nil, errV2LaneAuthority
	}
	return g, nil
}
func (g *standardBI2XFeeFreshDispatchV8) valid() bool {
	return g != nil && g.scope.Symbol == "BI2X-BI2XUSD" && !g.scope.DrainOnly && g.releaseEpoch > 0 && g.lease.Matches(g.scope.Symbol, g.scope.Writer, g.scope.Epoch) && g.lease.MatchesCommitment(g.leaseSHA) && (g.kind == "OPEN" || g.kind == "CANCEL" || g.kind == "CLOSE") &&
		g.authority.Matches(g.scope.Release, g.scope.Symbol, g.scope.Writer, g.scope.Checkpoint, g.releaseEpoch, g.scope.Epoch, g.leaseSHA, g.kind) && standardV3RecoveryReaderPresent(g.current) && standardV3RecoveryReaderPresent(g.executor) && standardV3RecoveryReaderPresent(g.original)
}
func (g *standardBI2XFeeFreshDispatchV8) verifyObserved(plan []byte, o *standardBI2XAtomicObservation) bool {
	if g.kind == "CANCEL" {
		return o == nil
	}
	if o == nil || o.used || len(o.readerLease) == 0 || len(o.readerLease) > 8192 || !g.authority.MatchesMarkPin(o.pin.HostRef, o.pin.ReleaseRef, o.pin.ReaderPolicySHA256, o.pin.MarkSignerRef, o.pin.MarkSigner) {
		return false
	}
	if g.kind == "OPEN" {
		p, e := wallet.DecodeBI2XFeeOpeningPlanV1(plan)
		if e != nil {
			return false
		}
		inner, e := wallet.DecodeBI2XAtomicPlanV1(p.InnerPlan)
		return e == nil && o.verifyMarkedPlan(inner) == nil
	}
	p, e := wallet.DecodeBI2XFeeExitPlanV1(plan)
	if e != nil {
		return false
	}
	inner, e := wallet.DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	return e == nil && inner.Mark != nil && inner.Plan.Kind != "CANCEL" && wallet.VerifyBI2XAtomicExitMarkV1(inner, o.observation, o.pin.MarkSignerRef, o.pin.HostRef, o.pin.ReaderPolicySHA256, o.pin.MarkSigner, time.Now().UTC()) == nil
}
func (g *standardBI2XFeeFreshDispatchV8) checkPrivateBook(ref *matching.Engine, plan []byte) bool {
	if ref == nil || ref.IsHalted() {
		return false
	}
	if g.kind == "OPEN" {
		p, e := wallet.DecodeBI2XFeeOpeningPlanV1(plan)
		if e != nil {
			return false
		}
		inner, e := wallet.DecodeBI2XAtomicPlanV1(p.InnerPlan)
		return e == nil && checkBI2XAtomicOpeningMirror(ref, g.scope, g.releaseEpoch, inner, time.Now().UTC().Unix()) == nil
	}
	p, e := wallet.DecodeBI2XFeeExitPlanV1(plan)
	if e != nil {
		return false
	}
	inner, e := wallet.DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	if e != nil {
		return false
	}
	if g.kind == "CLOSE" {
		return inner.Plan.Kind != "CANCEL"
	}
	l := inner.Plan.First
	for _, o := range ref.AllOrders() {
		if o.ID == l.OrderID {
			side := "LONG"
			if o.Side == models.Sell {
				side = "SHORT"
			}
			return o.AccountID == l.OwnerID && side == l.Side && int64(o.Quantity-o.Filled) == l.QtyRaw
		}
	}
	return false
}

// Only one actual attempted send is allowed. Price-sensitive execution
// consumes the very SAME standing-reader observation and raw original lease
// under its lock. No second mark/new reader, no Book mutation or cash effect.
// Even a verified unsigned original is only a pending identity.
func (g *standardBI2XFeeFreshDispatchV8) submit(ctx context.Context, observation *standardBI2XAtomicObservation, plan []byte, proof wallet.BI2XFeeNativeProofV8) (string, error) {
	if !g.valid() || ctx == nil || ctx.Err() != nil || len(plan) == 0 || len(plan) > 1<<20 || proof.ReaderLeaseBytes != nil {
		return "", errV2LaneAuthority
	}
	plan = bytes.Clone(plan)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		if g.pending != nil && standardV2PreflightDigest(plan) == g.pending.planSHA {
			return g.pending.planSHA, wallet.ErrUnknown
		}
		return "", wallet.ErrUnknown
	}
	if observation != nil {
		observation.mu.Lock()
		defer observation.mu.Unlock()
	}
	if !g.verifyObserved(plan, observation) {
		return "", errV2LaneAuthority
	}
	if observation != nil {
		proof.ReaderLeaseBytes = bytes.Clone(observation.readerLease)
	}
	verified, e := wallet.VerifyBI2XFeeFreshPlanV8(g.authority, plan, proof, time.Now().UTC().UnixMilli())
	if e != nil {
		return "", errV2LaneAuthority
	}
	expiry, ok := verified.ExpiryMillis()
	if !ok {
		return "", errV2LaneAuthority
	}
	bounded, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	checked, finish := context.WithDeadline(bounded, time.UnixMilli(expiry))
	defer finish()
	var first []byte
	var current [2]wallet.BI2XFeeFreshPrestateV8
	for j := 0; j < 2; j++ {
		readCtx, end := context.WithTimeout(checked, 5*time.Second)
		raw, e := g.current.ReadCurrentBI2XFeeV8(readCtx, g.lease)
		expired := readCtx.Err() != nil
		end()
		if e != nil || expired || len(raw) == 0 || len(raw) > wallet.BI2XFeeNativePrestateMaxV8 {
			return "", errV2LaneAuthority
		}
		raw = bytes.Clone(raw)
		image, e := wallet.VerifyBI2XFeeFreshPrestateV8(verified, raw, time.Now().UTC().UnixMilli())
		if e != nil {
			return "", errV2LaneAuthority
		}
		current[j] = image
		rows, ok := image.CurrentBook(verified.PlanSHA256(), time.Now().UTC().UnixMilli())
		if !ok {
			return "", errV2LaneAuthority
		}
		book, e := restoreVerifiedStandardV3Book(g.scope.Symbol, rows)
		if e != nil {
			return "", errV2LaneAuthority
		}
		valid := g.checkPrivateBook(book, plan)
		book.Stop()
		if !valid || checked.Err() != nil {
			return "", errV2LaneAuthority
		}
		if j == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			return "", errV2LaneAuthority
		}
	}
	// Current actual clock, same original mark, exact full proofs, and same
	// immutable plan are checked again immediately before consuming the view.
	if !g.verifyObserved(plan, observation) || checked.Err() != nil {
		return "", errV2LaneAuthority
	}
	final, e := verified.Reverify(time.Now().UTC().UnixMilli())
	if e != nil || checked.Err() != nil {
		return "", errV2LaneAuthority
	}
	raw, full, ok := final.Submission()
	if !ok || !bytes.Equal(raw, plan) || checked.Err() != nil || time.Now().UTC().UnixMilli() >= expiry {
		return "", errV2LaneAuthority
	}
	// Concrete transport cannot send without this fsynced immutable claim.
	// If expiry crosses the durability barrier, preserve the pending attempt
	// and never send or recreate a permit after restart.
	if g.journal != nil {
		if e := g.journal.Claim(final, current); e != nil {
			return "", wallet.ErrUnknown
		}
		defer g.journal.DiscardPermit(final.PlanSHA256())
	}
	if observation != nil {
		observation.used = true
	}
	g.used = true
	g.pending = &standardBI2XFeeFreshPendingV8{verified: final, planSHA: final.PlanSHA256()}
	if checked.Err() != nil || time.Now().UTC().UnixMilli() >= expiry {
		return g.pending.planSHA, wallet.ErrUnknown
	}
	// Never turn transport error, raw acknowledgement or timeout into a
	// retryable "no effect". Preserve exact original identity before calling.
	original, sendErr := g.executor.SubmitBI2XFeeV8(checked, g.lease, g.kind, raw, full)
	if sendErr == nil {
		if digest, e := final.ProvisionalOriginalSHA256(original); e == nil {
			g.pending.provisionalSHA = digest
		}
	}
	return g.pending.planSHA, wallet.ErrUnknown
}
func (g *standardBI2XFeeFreshDispatchV8) recoverAttempt(ctx context.Context, p wallet.OwnerModeRecoveryPinV3, manifest, signature, currentCP, currentCPSig []byte) (*standardBI2XFeeRecoveryAttempt, error) {
	if !g.valid() || ctx == nil || ctx.Err() != nil || !g.used || g.pending == nil {
		return nil, wallet.ErrUnknown
	}
	in, e := g.pending.verified.RecoveryInputs(p, manifest, signature, currentCP, currentCPSig, time.Now().UTC().Unix())
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	scope := g.scope
	scope.Checkpoint = p.CurrentCheckpointRef
	return newStandardBI2XFeeRecoveryAttempt(standardBI2XFeeRecoveryBinding{scope: scope, releaseEpoch: g.releaseEpoch, lease: g.lease, reader: g.original, journal: g.journal, provisionalSHA: g.pending.provisionalSHA}, in, g.leaseSHA, g.pending.planSHA)
}
func (g *standardBI2XFeeFreshDispatchV8) recoverCurrent(ctx context.Context, p wallet.OwnerModeRecoveryPinV3, manifest, signature, currentCP, currentCPSig []byte) (*standardBI2XFeeRecoveredMirror, error) {
	if g == nil {
		return nil, wallet.ErrUnknown
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.adopted {
		return nil, wallet.ErrUnknown
	}
	a, e := g.recoverAttempt(ctx, p, manifest, signature, currentCP, currentCPSig)
	if e != nil {
		return nil, e
	}
	m, e := a.restoreCurrent(ctx)
	if e != nil {
		return nil, e
	}
	original, ok := m.OriginalOutcome()
	if !ok || (g.pending.provisionalSHA != "" && standardV2PreflightDigest(original) != g.pending.provisionalSHA) {
		m.Close()
		return nil, wallet.ErrUnknown
	}
	g.adopted = true
	return m, nil
}
func (g *standardBI2XFeeFreshDispatchV8) originalReplay(ctx context.Context, p wallet.OwnerModeRecoveryPinV3, manifest, signature, currentCP, currentCPSig []byte) ([]byte, error) {
	if g == nil {
		return nil, wallet.ErrUnknown
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a, e := g.recoverAttempt(ctx, p, manifest, signature, currentCP, currentCPSig)
	if e != nil {
		return nil, e
	}
	original, e := a.originalReplay(ctx)
	if e != nil {
		return nil, e
	}
	if g.pending.provisionalSHA != "" && standardV2PreflightDigest(original) != g.pending.provisionalSHA {
		return nil, wallet.ErrUnknown
	}
	return original, nil
}
