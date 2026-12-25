//go:build linux || darwin

package main

import (
	"context"
	"sync"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Concrete first-dispatch roles are fixed now. Recovery must be configured
// separately AFTER the attempt, using retained exact original proof and
// the actual final authentication clock, which cannot be known beforehand.
// This private reader is inert until the one exact binding is attached.
type deferredBI2XFeeHTTPRecoveryV8 struct {
	mu                 sync.Mutex
	client             *wallet.AtomicBI2XFeeV8Client
	prestate, executor *wallet.AtomicBI2XFeeV8Client
}

func (r *deferredBI2XFeeHTTPRecoveryV8) attached() *wallet.AtomicBI2XFeeV8Client {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}
func (r *deferredBI2XFeeHTTPRecoveryV8) ReadOriginalBI2XFeeV8(ctx context.Context, l wallet.BI2XFeeRecoveryLeaseV8, digest string) ([]byte, error) {
	c := r.attached()
	if c == nil {
		return nil, wallet.ErrUnknown
	}
	return c.ReadOriginalBI2XFeeV8(ctx, l, digest)
}
func newStandardBI2XFeeHTTPDispatchV8(scope futuresV2Scope, epoch int64, l wallet.BI2XFeeRecoveryLeaseV8, leaseSHA, kind string, a wallet.BI2XFeeFreshAuthorityV8, prestate, executor *wallet.AtomicBI2XFeeV8Client, journal *wallet.BI2XFeeAttemptJournalV8) (*standardBI2XFeeFreshDispatchV8, error) {
	if prestate == nil || executor == nil || !prestate.MatchesRole("PRESTATE", scope.Release, scope.Symbol, scope.Writer, epoch, scope.Epoch, leaseSHA) || !executor.MatchesFreshAuthority(a) || !executor.MatchesAttemptJournal(journal) || !prestate.SeparateRole(executor) {
		return nil, errV2LaneAuthority
	}
	r := &deferredBI2XFeeHTTPRecoveryV8{prestate: prestate, executor: executor}
	g, e := newStandardBI2XFeeFreshDispatchV8(scope, epoch, l, leaseSHA, kind, a, prestate, executor, r)
	if e != nil {
		return nil, e
	}
	g.journal = journal
	return g, nil
}

// Protected orchestration must durably retain these original inputs and
// the unresolved original identity. This only supplies the exact copies,
// not an independent retained-proof authority or a durable journal.
func (g *standardBI2XFeeFreshDispatchV8) pendingHTTPRecoveryEvidence() ([]byte, wallet.BI2XFeeNativeProofV8, int64, bool) {
	if g == nil {
		return nil, wallet.BI2XFeeNativeProofV8{}, 0, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.original.(*deferredBI2XFeeHTTPRecoveryV8)
	if !ok || !g.used || g.pending == nil {
		return nil, wallet.BI2XFeeNativeProofV8{}, 0, false
	}
	return g.pending.verified.RecoveryOriginalEvidence()
}
func (g *standardBI2XFeeFreshDispatchV8) attachHTTPRecovery(c *wallet.AtomicBI2XFeeV8Client) error {
	if g == nil || c == nil {
		return wallet.ErrUnknown
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	r, ok := g.original.(*deferredBI2XFeeHTTPRecoveryV8)
	if !ok || r == nil || !g.used || g.pending == nil || !c.MatchesFreshPending(g.pending.verified) || !c.MatchesRetainedJournal(g.journal) || !r.prestate.SeparateRole(c) || !r.executor.SeparateRole(c) {
		return wallet.ErrUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client != nil {
		return wallet.ErrUnknown
	}
	r.client = c
	return nil
}

// Recovery observation is a read-only fixed request for the exact original
// under the separately configured current signer and original proof. The
// current pin is supplied independently, not inferred from the response.
// The pending original remains held on any inconsistency.
func (g *standardBI2XFeeFreshDispatchV8) recoverHTTPCurrent(ctx context.Context, p wallet.OwnerModeRecoveryPinV3, cp, cpSig []byte) (*standardBI2XFeeRecoveredMirror, error) {
	if g == nil || ctx == nil || ctx.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	g.mu.Lock()
	r, ok := g.original.(*deferredBI2XFeeHTTPRecoveryV8)
	c := r.attached()
	eligible := g.valid() && g.used && !g.adopted && g.pending != nil && ok && c != nil && c.MatchesFreshPending(g.pending.verified)
	var expected string
	if eligible {
		expected = g.pending.planSHA
	}
	g.mu.Unlock()
	if !eligible {
		return nil, wallet.ErrUnknown
	}
	observed, e := c.ObserveOriginalV8(ctx, g.lease, p, cp, cpSig)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	digest, ok := observed.PlanSHA256()
	originalSHA, good := observed.OriginalSHA256()
	_, manifest, sig, verified := observed.Evidence()
	if !ok || !good || !verified || digest != expected {
		return nil, wallet.ErrUnknown
	}
	m, e := g.recoverCurrent(ctx, p, manifest, sig, cp, cpSig)
	if e != nil {
		return nil, e
	}
	original, ok := m.OriginalOutcome()
	if !ok || standardV2PreflightDigest(original) != originalSHA {
		m.Close()
		return nil, wallet.ErrUnknown
	}
	return m, nil
}
func (g *standardBI2XFeeFreshDispatchV8) recoverHTTPOriginal(ctx context.Context, p wallet.OwnerModeRecoveryPinV3, cp, cpSig []byte) ([]byte, error) {
	if g == nil || ctx == nil || ctx.Err() != nil {
		return nil, wallet.ErrUnknown
	}
	g.mu.Lock()
	r, ok := g.original.(*deferredBI2XFeeHTTPRecoveryV8)
	c := r.attached()
	eligible := g.valid() && g.used && g.pending != nil && ok && c != nil && c.MatchesFreshPending(g.pending.verified)
	var expected string
	if eligible {
		expected = g.pending.planSHA
	}
	g.mu.Unlock()
	if !eligible {
		return nil, wallet.ErrUnknown
	}
	observed, e := c.ObserveOriginalV8(ctx, g.lease, p, cp, cpSig)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	digest, ok := observed.PlanSHA256()
	originalSHA, good := observed.OriginalSHA256()
	_, manifest, sig, verified := observed.Evidence()
	if !ok || !good || !verified || digest != expected {
		return nil, wallet.ErrUnknown
	}
	original, e := g.originalReplay(ctx, p, manifest, sig, cp, cpSig)
	if e != nil || standardV2PreflightDigest(original) != originalSHA {
		return nil, wallet.ErrUnknown
	}
	return original, nil
}

// Separately protected recovery after a restart or current role rotation.
// The client is explicitly configured with independently retained original
// full proof, lease and authentication time and one exact original digest.
// No fresh dispatch is created, and historical output remains read-only.
func newStandardBI2XFeeHTTPRecoveryAttemptV8(ctx context.Context, scope futuresV2Scope, epoch int64, l wallet.BI2XFeeRecoveryLeaseV8, p wallet.OwnerModeRecoveryPinV3, cp, cpSig []byte, c *wallet.AtomicBI2XFeeV8Client, journal *wallet.BI2XFeeAttemptJournalV8) (*standardBI2XFeeRecoveryAttempt, error) {
	if c == nil || journal == nil || !c.MatchesRetainedJournal(journal) || ctx == nil || ctx.Err() != nil || scope.Checkpoint != p.CurrentCheckpointRef || !c.MatchesRole("RECOVERY", scope.Release, scope.Symbol, scope.Writer, epoch, scope.Epoch, p.LeaseSHA256) {
		return nil, errV2LaneAuthority
	}
	observed, e := c.ObserveOriginalV8(ctx, l, p, cp, cpSig)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	in, _, _, ok := observed.Evidence()
	digest, good := observed.PlanSHA256()
	if !ok || !good || !journal.MatchesRecovery(in) {
		return nil, wallet.ErrUnknown
	}
	return newStandardBI2XFeeRecoveryAttempt(standardBI2XFeeRecoveryBinding{scope: scope, releaseEpoch: epoch, lease: l, reader: c, journal: journal}, in, p.LeaseSHA256, digest)
}
