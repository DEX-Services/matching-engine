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

// Separate actual dedicated exit recovery role. No opening reader, legacy
// cancellation or wallet executor can be substituted for this interface.
type standardV3NativeExitRecoveryReader interface {
	ReadOriginalOwnerExit(context.Context, wallet.Lease, string) ([]byte, error)
}
type standardV3ExitRecoveryBinding struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.Lease
	reader       standardV3NativeExitRecoveryReader
}
type standardV3ExitRecoveryAttempt struct {
	durable                   *wallet.StockAttemptResolutionV1
	provisionalSHA            string
	binding                   standardV3ExitRecoveryBinding
	pin                       wallet.OwnerModeRecoveryPinV3
	plan, manifest, signature []byte
	planSHA256                string
}
type standardV3RecoveredExitMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.AtomicV3ExitRecoveryManifest
	original []byte
}

func (m *standardV3RecoveredExitMirror) Close() {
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
func (m *standardV3RecoveredExitMirror) OriginalReceipt() ([]byte, bool) {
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

func validStandardV3ExitRecoveryBinding(b standardV3ExitRecoveryBinding, p wallet.OwnerModeRecoveryPinV3) bool {
	return standardV3RecoveryReaderPresent(b.reader) && validStandardV3RecoveryScope(b.scope, b.releaseEpoch, b.lease, p)
}
func newStandardV3ExitRecoveryAttempt(b standardV3ExitRecoveryBinding, p wallet.OwnerModeRecoveryPinV3, plan, manifest, signature []byte) (*standardV3ExitRecoveryAttempt, error) {
	if !validStandardV3ExitRecoveryBinding(b, p) || p.ExpiresUnix <= time.Now().UTC().Unix() ||
		len(plan) == 0 || len(plan) > 16384 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(p.RecoverySigner) != 32 {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	decoded, e := wallet.DecodeAtomicV3ExitPlan(plan)
	if e != nil || decoded.ReleaseRef != p.ReleaseRef || decoded.ReleaseEpoch != p.ReleaseEpoch || decoded.Symbol != p.Symbol {
		return nil, errV2LaneAuthority
	}
	return &standardV3ExitRecoveryAttempt{binding: b, pin: p, plan: plan, manifest: manifest, signature: signature, planSHA256: standardV2PreflightDigest(plan)}, nil
}
func (a *standardV3ExitRecoveryAttempt) stillFresh(ctx context.Context, v wallet.AtomicV3VerifiedExitRecovery) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().UTC().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}
func (a *standardV3ExitRecoveryAttempt) read(ctx context.Context) (wallet.AtomicV3VerifiedExitRecovery, []byte, error) {
	var zero wallet.AtomicV3VerifiedExitRecovery
	if a == nil || ctx == nil || ctx.Err() != nil || !validStandardV3ExitRecoveryBinding(a.binding, a.pin) || a.pin.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	// This hint can only shorten, never extend, a protected read. The
	// actual separate signed exit manifest is verified before any result.
	var hint wallet.AtomicV3ExitRecoveryManifest
	if json.Unmarshal(a.manifest, &hint) != nil || hint.ExpiresUnix < 1 {
		return zero, nil, wallet.ErrUnknown
	}
	bounded, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(min(a.pin.ExpiresUnix, hint.ExpiresUnix), 0))
	defer stop()
	var raw []byte
	var e error
	if a.durable != nil {
		raw, e = a.durable.ReadOriginal(checked)
	} else {
		raw, e = a.binding.reader.ReadOriginalOwnerExit(checked, a.binding.lease, a.planSHA256)
	}
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > 3<<20 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	v, e := wallet.VerifyAtomicV3ExitRecovery(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	if e != nil || !a.stillFresh(checked, v) {
		return zero, nil, wallet.ErrUnknown
	}
	return v, raw, nil
}

// A later original exit replay is only an immutable original receipt read.
// It does not close another lot, release again or restore a stale image.
func (a *standardV3ExitRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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

// Adopt only the exact current original immediate-post native Book, never
// apply a cancellation or partial close locally from claimed quantity.
// Existing active residual lots remain authoritative in the signed source,
// are not fabricated or reconstructed into order rows. No mutation handler.
func (a *standardV3ExitRecoveryAttempt) restoreCurrent(ctx context.Context) (*standardV3RecoveredExitMirror, error) {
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
	if !currentOK || current != m || !ok || !good || !bytes.Equal(o, q) || !a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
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
	return &standardV3RecoveredExitMirror{ref: ref, signed: m, original: o}, nil
}
