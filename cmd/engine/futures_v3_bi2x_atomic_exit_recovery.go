package main

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

// Only a genuinely protected dedicated BI2X exit role may implement this exact read-only
// original-BI2X-exit operation (native read_bi2x_atomic_v4_exit_v1 under
// current dedicated writer scope). Native producer source is still under hard review-stop; no transport is mounted here. It is
// not a legacy user gateway, a signer, a writer or an executor.
type standardBI2XNativeExitRecoveryReader interface {
	ReadOriginalBI2XOwnerExit(context.Context, wallet.BI2XAtomicRecoveryLeaseV1, string) ([]byte, error)
}

type standardBI2XExitRecoveryBinding struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.BI2XAtomicRecoveryLeaseV1
	reader       standardBI2XNativeExitRecoveryReader
}

type standardBI2XRecoveredExitMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.BI2XAtomicExitRecoveryManifestV1
	original []byte
}

func (m *standardBI2XRecoveredExitMirror) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ref != nil {
		m.ref.Stop()
		m.ref = nil
	}
}
func (m *standardBI2XRecoveredExitMirror) OriginalReceipt() ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.original) == 0 || m.signed.ExpiresUnix <= time.Now().UTC().Unix() {
		return nil, false
	}
	return bytes.Clone(m.original), true
}

func validStandardBI2XExitRecoveryBinding(b standardBI2XExitRecoveryBinding, p wallet.BI2XAtomicRecoveryPinV1) bool {
	return standardV3RecoveryReaderPresent(b.reader) && b.scope.Symbol == "BI2X-BI2XUSD" && !b.scope.DrainOnly && b.releaseEpoch > 0 && p.ReleaseEpoch == b.releaseEpoch && p.ReleaseRef == b.scope.Release && p.Symbol == b.scope.Symbol && p.WriterID == b.scope.Writer && p.WriterGeneration == b.scope.Epoch && p.CurrentCheckpointRef == b.scope.Checkpoint && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) && b.lease.MatchesCommitment(p.LeaseSHA256)
}

// All inputs are fixed, independently approved, exact bytes for the original
// decision. Snapshot bounded caller inputs before any role read. An original
// historical exit receipt can remain readable but cannot be promoted to a current
// Book. No plan is changed, signed or submitted by recovery.
type standardBI2XExitRecoveryAttempt struct {
	binding                   standardBI2XExitRecoveryBinding
	pin                       wallet.BI2XAtomicRecoveryPinV1
	plan, manifest, signature []byte
	planSHA256                string
}

func newStandardBI2XExitRecoveryAttempt(b standardBI2XExitRecoveryBinding, p wallet.BI2XAtomicRecoveryPinV1,
	plan, manifest, signature []byte) (*standardBI2XExitRecoveryAttempt, error) {
	if !validStandardBI2XExitRecoveryBinding(b, p) || p.ExpiresUnix <= time.Now().UTC().Unix() ||
		len(plan) == 0 || len(plan) > 32768 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(p.RecoverySigner) != 32 || (len(p.OriginalMarkSigner) != 0 && len(p.OriginalMarkSigner) != 32) {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalMarkSigner = bytes.Clone(p.OriginalMarkSigner)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	decoded, e := wallet.DecodeBI2XAtomicExitPlanV1(plan)
	if e != nil || decoded.Plan.ReleaseRef != p.ReleaseRef || decoded.Plan.ReleaseEpoch != p.ReleaseEpoch || decoded.Plan.Symbol != p.Symbol || (decoded.Plan.Kind != "CANCEL" && len(p.OriginalMarkSigner) != 32) {
		return nil, errV2LaneAuthority
	}
	d, e := wallet.BI2XAtomicExitPlanDigestV1(decoded)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	return &standardBI2XExitRecoveryAttempt{binding: b, pin: p, plan: plan, manifest: manifest, signature: signature, planSHA256: d}, nil
}

func (a *standardBI2XExitRecoveryAttempt) read(ctx context.Context) (wallet.BI2XAtomicVerifiedExitRecoveryV1, []byte, error) {
	var zero wallet.BI2XAtomicVerifiedExitRecoveryV1
	if a == nil || ctx == nil || ctx.Err() != nil || !validStandardBI2XExitRecoveryBinding(a.binding, a.pin) || a.pin.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	// An unauthenticated expiry hint can only SHORTEN the read budget.
	// The actual signed manifest is verified below before any result.
	var hint wallet.BI2XAtomicExitRecoveryManifestV1
	if json.Unmarshal(a.manifest, &hint) != nil || hint.ExpiresUnix < 1 {
		return zero, nil, wallet.ErrUnknown
	}
	bounded, finish := context.WithTimeout(ctx, 5*time.Second) // existing protected recovery read bound
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(min(a.pin.ExpiresUnix, hint.ExpiresUnix), 0))
	defer stop()
	raw, e := a.binding.reader.ReadOriginalBI2XOwnerExit(checked, a.binding.lease, a.planSHA256)
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > 3<<20 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	verified, e := wallet.VerifyBI2XAtomicExitRecoveryV1(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	if e != nil || !a.stillFresh(checked, verified) {
		return zero, nil, wallet.ErrUnknown
	}
	return verified, raw, nil
}

func (a *standardBI2XExitRecoveryAttempt) stillFresh(ctx context.Context, v wallet.BI2XAtomicVerifiedExitRecoveryV1) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().UTC().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}

// Read-only idempotency replay of the SAME original plan. Reread the
// original exact native snapshot before returning even an old outcome.
// This function cannot construct a Book or turn the result into another exit or payout.
func (a *standardBI2XExitRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, wallet.ErrUnknown
	}
	checked, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	v, raw, e := a.read(checked)
	if e != nil {
		return nil, e
	}
	again, second, e := a.read(checked)
	if e != nil || !bytes.Equal(raw, second) {
		return nil, wallet.ErrUnknown
	}
	o, ok := v.OriginalReceipt()
	q, good := again.OriginalReceipt()
	if !ok || !good || !bytes.Equal(o, q) || !a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
		return nil, wallet.ErrUnknown
	}
	return o, nil
}

// Fresh private Book construction only AFTER the original native atomic
// decision, exact post image, independently signed current immediate-post
// head and current writer have all verified. No repinning a V2 startup
// snapshot, synthetic order identity, lot/hold inference or Book.Submit.
// The caller may adopt only the returned private view; on any failure
// the candidate is stopped and an unknown result remains for original replay.
func (a *standardBI2XExitRecoveryAttempt) restoreCurrent(ctx context.Context) (*standardBI2XRecoveredExitMirror, error) {
	if ctx == nil {
		return nil, wallet.ErrUnknown
	}
	checked, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	v, raw, e := a.read(checked)
	if e != nil {
		return nil, e
	}
	m, orders, ok := v.CurrentBook()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	ref, e := restoreVerifiedStandardV3Book(m.Symbol, orders)
	if e != nil {
		return nil, e
	}
	again, second, e := a.read(checked)
	if e != nil || !bytes.Equal(raw, second) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	current, _, currentOK := again.CurrentBook()
	o, ok := v.OriginalReceipt()
	q, good := again.OriginalReceipt()
	if !currentOK || current != m || !ok || !good || !bytes.Equal(o, q) ||
		!a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	return &standardBI2XRecoveredExitMirror{ref: ref, signed: m, original: o}, nil
}
