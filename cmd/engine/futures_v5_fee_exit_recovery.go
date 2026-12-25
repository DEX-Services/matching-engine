package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

// Separate original fee EXIT reader; current lease remains opaque and
// actually independently provisioned. This is not an opening role or a
// live mount. No executor or wallet mutation is provided by this binding.
type standardFeeExitNativeRecoveryReader interface {
	ReadOriginalOwnerFeeExit(context.Context, wallet.OwnerFeeRecoveryLeaseV5, string) ([]byte, error)
}
type standardFeeExitRecoveryBinding struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.OwnerFeeRecoveryLeaseV5
	reader       standardFeeExitNativeRecoveryReader
}

func validStandardFeeExitRecoveryBinding(b standardFeeExitRecoveryBinding, p wallet.OwnerFeeRecoveryPinV5) bool {
	return standardV3RecoveryReaderPresent(b.reader) && p.Lane == wallet.OwnerFeeLaneV1 && !b.scope.DrainOnly && b.releaseEpoch > 0 && p.ReleaseEpoch == b.releaseEpoch && p.ReleaseRef == b.scope.Release && p.Symbol == b.scope.Symbol && p.WriterID == b.scope.Writer && p.WriterGeneration == b.scope.Epoch && p.CurrentCheckpointRef == b.scope.Checkpoint && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) && b.lease.MatchesCommitment(p.LeaseSHA256)
}

type standardFeeExitRecoveredMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.OwnerFeeExitRecoveryManifestV5
	original []byte
}

func (m *standardFeeExitRecoveredMirror) Close() {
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
func (m *standardFeeExitRecoveredMirror) OriginalReceipt() ([]byte, bool) {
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

// All inputs are fixed, independently approved, exact bytes for the original
// exit decision. Snapshot bounded caller inputs before any role read. An original
// historical result can remain readable but cannot be promoted to a current
// Book. No plan is changed, signed or submitted by recovery.
type standardFeeExitRecoveryAttempt struct {
	durable                   *wallet.StockAttemptResolutionV1
	provisionalSHA            string
	binding                   standardFeeExitRecoveryBinding
	pin                       wallet.OwnerFeeExitRecoveryPinV5
	plan, manifest, signature []byte
	planSHA256                string
}

func newStandardFeeExitRecoveryAttempt(b standardFeeExitRecoveryBinding, p wallet.OwnerFeeExitRecoveryPinV5,
	plan, manifest, signature []byte) (*standardFeeExitRecoveryAttempt, error) {
	if !validStandardFeeExitRecoveryBinding(b, p.OwnerFeeRecoveryPinV5) || p.ExpiresUnix <= time.Now().UTC().Unix() ||
		len(plan) == 0 || len(plan) > 65536 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(p.RecoverySigner) != 32 || (len(p.OriginalRecipientSigner.Key) != 0 && len(p.OriginalRecipientSigner.Key) != 32) {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalRecipientSigner.Key = bytes.Clone(p.OriginalRecipientSigner.Key)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	outer, e := wallet.DecodeOwnerFeeExitPlanV1(plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	decoded, e := wallet.DecodeAtomicV3ExitPlan(outer.InnerExitPlan)
	if e != nil || decoded.ReleaseRef != p.ReleaseRef || decoded.ReleaseEpoch != p.ReleaseEpoch || decoded.Symbol != p.Symbol {
		return nil, errV2LaneAuthority
	}
	if decoded.Kind == "CANCEL" {
		if len(p.OriginalRecipientSigner.Key) != 0 || p.OriginalRecipientSigner.Ref != "" || p.OriginalLeaseSHA256 != "" {
			return nil, errV2LaneAuthority
		}
	} else if len(p.OriginalRecipientSigner.Key) != 32 || p.OriginalRecipientSigner.Ref == "" || p.OriginalLeaseSHA256 == "" {
		return nil, errV2LaneAuthority
	}
	d := sha256.Sum256(plan)
	return &standardFeeExitRecoveryAttempt{binding: b, pin: p, plan: plan, manifest: manifest, signature: signature, planSHA256: hex.EncodeToString(d[:])}, nil
}

func (a *standardFeeExitRecoveryAttempt) read(ctx context.Context) (wallet.OwnerFeeVerifiedExitRecoveryV5, []byte, error) {
	var zero wallet.OwnerFeeVerifiedExitRecoveryV5
	if a == nil || ctx == nil || ctx.Err() != nil || !validStandardFeeExitRecoveryBinding(a.binding, a.pin.OwnerFeeRecoveryPinV5) || a.pin.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	// An unauthenticated expiry hint can only SHORTEN the read budget.
	// The actual signed manifest is verified below before any result.
	var hint wallet.OwnerFeeExitRecoveryManifestV5
	if json.Unmarshal(a.manifest, &hint) != nil || hint.ExpiresUnix < 1 {
		return zero, nil, wallet.ErrUnknown
	}
	bounded, finish := context.WithTimeout(ctx, 5*time.Second) // existing protected recovery read bound
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(min(a.pin.ExpiresUnix, hint.ExpiresUnix), 0))
	defer stop()
	var raw []byte
	var e error
	if a.durable != nil {
		raw, e = a.durable.ReadOriginal(checked)
	} else {
		raw, e = a.binding.reader.ReadOriginalOwnerFeeExit(checked, a.binding.lease, a.planSHA256)
	}
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > wallet.OwnerFeeExitRecoveryReadMaxV5 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	verified, e := wallet.VerifyOwnerFeeExitRecoveryV5(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	if e != nil || !a.stillFresh(checked, verified) {
		return zero, nil, wallet.ErrUnknown
	}
	return verified, raw, nil
}

func (a *standardFeeExitRecoveryAttempt) stillFresh(ctx context.Context, v wallet.OwnerFeeVerifiedExitRecoveryV5) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().UTC().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}

// Read-only idempotency replay of the SAME original plan. Reread the
// original exact native snapshot before returning even an old outcome.
// This function cannot construct a Book or turn the result into a new order.
func (a *standardFeeExitRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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
	if a.durable != nil {
		if e = a.durable.Resolve(checked, a.provisionalSHA); e != nil {
			return nil, wallet.ErrUnknown
		}
	}
	if !a.stillFresh(checked, again) {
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
func (a *standardFeeExitRecoveryAttempt) restoreCurrent(ctx context.Context) (*standardFeeExitRecoveredMirror, error) {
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
	// HeldFeeRaw is not total held; all three components and terms were
	// verified in the separate V5 image. Matcher copies only the resting
	// Book projection and never applies/infers any financial amount.
	projection := make([]wallet.OwnerModeRecoveryBookRowV3, len(orders))
	for j, row := range orders {
		projection[j] = row.OwnerModeRecoveryBookRowV3
	}
	ref, e := restoreVerifiedStandardV3Book(m.Symbol, projection)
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
	if a.durable != nil {
		if e = a.durable.Resolve(checked, a.provisionalSHA); e != nil {
			ref.Stop()
			return nil, wallet.ErrUnknown
		}
	}
	if !a.stillFresh(checked, again) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	return &standardFeeExitRecoveredMirror{ref: ref, signed: m, original: o}, nil
}
