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

// Explicit current posting-recipient proof original recovery. The existing
// strict fee V5 original reader role supplies the same immutable raw native
// receipt, but this path requires its exact expanded witness. No old
// implicit fallback or new trading/fee approval is supplied here.
type standardFeeCurrentRecipientRecoveredMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.OwnerFeeRecoveryManifestV5
	original []byte
}

func (m *standardFeeCurrentRecipientRecoveredMirror) Close() {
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
func (m *standardFeeCurrentRecipientRecoveredMirror) OriginalOutcome() ([]byte, bool) {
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
// decision. Snapshot bounded caller inputs before any role read. An original
// historical result can remain readable but cannot be promoted to a current
// Book. No plan is changed, signed or submitted by recovery.
type standardFeeCurrentRecipientRecoveryAttempt struct {
	durable                   *wallet.StockAttemptResolutionV1
	provisionalSHA            string
	binding                   standardFeeV5RecoveryBinding
	pin                       wallet.OwnerFeeCurrentRecipientRecoveryPinV5
	plan, manifest, signature []byte
	planSHA256                string
	cumulative                bool
}

func newStandardFeeCurrentRecipientRecoveryAttempt(b standardFeeV5RecoveryBinding, p wallet.OwnerFeeCurrentRecipientRecoveryPinV5,
	plan, manifest, signature []byte) (*standardFeeCurrentRecipientRecoveryAttempt, error) {
	if !validStandardFeeV5RecoveryBinding(b, p.OwnerFeeRecoveryPinV5) || p.ExpiresUnix <= time.Now().UTC().Unix() ||
		len(plan) == 0 || len(plan) > 1<<20 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(p.RecoverySigner) != 32 || len(p.OriginalRecipientSigner.Key) != 32 {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	p.OriginalRecipientSigner.Key = bytes.Clone(p.OriginalRecipientSigner.Key)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	var outer wallet.OwnerFeePlanV1
	if json.Unmarshal(plan, &outer) != nil {
		return nil, errV2LaneAuthority
	}
	canonical, e := wallet.EncodeOwnerFeeCurrentRecipientPlanProposalV1(outer)
	if e != nil || !bytes.Equal(canonical, plan) {
		return nil, errV2LaneAuthority
	}
	decoded, e := wallet.DecodeOwnerModePlanV3(outer.InnerPlan)
	if e != nil || decoded.Intent.ReduceOnly || decoded.Intent.ReleaseRef != p.ReleaseRef || decoded.Intent.ReleaseEpoch != p.ReleaseEpoch || decoded.Intent.Symbol != p.Symbol {
		return nil, errV2LaneAuthority
	}
	d := sha256.Sum256(plan)
	return &standardFeeCurrentRecipientRecoveryAttempt{binding: b, pin: p, plan: plan, manifest: manifest, signature: signature, planSHA256: hex.EncodeToString(d[:])}, nil
}

// Explicit current cumulative fee source after exit receipts. No automatic
// fallback from the original strict current-recipient recovery entry point.
func newStandardFeeCumulativeRecoveryAttempt(b standardFeeV5RecoveryBinding, p wallet.OwnerFeeCurrentRecipientRecoveryPinV5, plan, manifest, signature []byte) (*standardFeeCurrentRecipientRecoveryAttempt, error) {
	a, e := newStandardFeeCurrentRecipientRecoveryAttempt(b, p, plan, manifest, signature)
	if e != nil {
		return nil, e
	}
	a.cumulative = true
	return a, nil
}

func (a *standardFeeCurrentRecipientRecoveryAttempt) read(ctx context.Context) (wallet.OwnerFeeVerifiedRecoveryV5, []byte, error) {
	var zero wallet.OwnerFeeVerifiedRecoveryV5
	if a == nil || ctx == nil || ctx.Err() != nil || !validStandardFeeV5RecoveryBinding(a.binding, a.pin.OwnerFeeRecoveryPinV5) || a.pin.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	// An unauthenticated expiry hint can only SHORTEN the read budget.
	// The actual signed manifest is verified below before any result.
	var hint wallet.OwnerFeeRecoveryManifestV5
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
		raw, e = a.binding.reader.ReadOriginalOwnerFee(checked, a.binding.lease, a.planSHA256)
	}
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > 10<<20 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	var verified wallet.OwnerFeeVerifiedRecoveryV5
	if a.cumulative {
		verified, e = wallet.VerifyOwnerFeeCurrentRecipientCumulativeRecoveryV5(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	} else {
		verified, e = wallet.VerifyOwnerFeeCurrentRecipientRecoveryV5(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	}
	if e != nil || !a.stillFresh(checked, verified) {
		return zero, nil, wallet.ErrUnknown
	}
	return verified, raw, nil
}

func (a *standardFeeCurrentRecipientRecoveryAttempt) stillFresh(ctx context.Context, v wallet.OwnerFeeVerifiedRecoveryV5) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().UTC().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}

// Read-only idempotency replay of the SAME original plan. Reread the
// original exact native snapshot before returning even an old outcome.
// This function cannot construct a Book or turn the result into a new order.
func (a *standardFeeCurrentRecipientRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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
	o, ok := v.OriginalOutcome()
	q, good := again.OriginalOutcome()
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
func (a *standardFeeCurrentRecipientRecoveryAttempt) restoreCurrent(ctx context.Context) (*standardFeeCurrentRecipientRecoveredMirror, error) {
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
	o, ok := v.OriginalOutcome()
	q, good := again.OriginalOutcome()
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
	return &standardFeeCurrentRecipientRecoveredMirror{ref: ref, signed: m, original: o}, nil
}
