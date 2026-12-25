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

// This role can only read the historical release-only original. It is
// distinct from ordinary trade, BI2X and fee writer or reader bindings.
type standardHistoricalReleaseNativeReader interface {
	ReadOriginalHistoricalRelease(context.Context, wallet.HistoricalReleaseLeaseV1, string) ([]byte, error)
}
type standardHistoricalReleaseBinding struct {
	lane, release, symbol, authority, writer string
	epoch, generation                        int64
	lease                                    wallet.HistoricalReleaseLeaseV1
	reader                                   standardHistoricalReleaseNativeReader
}

func validHistoricalReleaseBinding(b standardHistoricalReleaseBinding, p wallet.HistoricalReleaseRecoveryPinV1) bool {
	return standardV3RecoveryReaderPresent(b.reader) && b.lane == p.Lane && b.release == p.ReleaseRef && b.symbol == p.Symbol && b.authority == p.AuthorityRef && b.writer == p.CancelWriterID && b.epoch == p.ReleaseEpoch && b.generation == p.CancelWriterGeneration && b.lease.Matches(b.lane, b.release, b.symbol, b.authority, b.writer, b.epoch, b.generation) && b.lease.MatchesCommitment(p.CancelLeaseSHA256)
}

type standardHistoricalReleaseRecoveryAttempt struct {
	binding                   standardHistoricalReleaseBinding
	pin                       wallet.HistoricalReleaseRecoveryPinV1
	originalPin               wallet.HistoricalReleasePinV1
	originalProof             wallet.HistoricalReleaseProofV1
	plan, manifest, signature []byte
	digest                    string
	cumulative                bool
}

func newStandardHistoricalReleaseRecoveryAttempt(b standardHistoricalReleaseBinding, p wallet.HistoricalReleaseRecoveryPinV1, originalPin wallet.HistoricalReleasePinV1, originalProof wallet.HistoricalReleaseProofV1, plan, manifest, signature []byte) (*standardHistoricalReleaseRecoveryAttempt, error) {
	if !validHistoricalReleaseBinding(b, p) || p.ExpiresUnix <= time.Now().Unix() || len(p.RecoverySigner) != 32 || len(originalPin.Owner) != 32 || len(originalPin.Release) != 32 || len(originalPin.Checkpoint) != 32 || len(originalProof.OwnerSignature) != 64 || len(originalProof.ReleaseSignature) != 64 || len(originalProof.CheckpointSignature) != 64 || len(plan) == 0 || len(plan) > 16384 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	originalPin.Owner, originalPin.Release, originalPin.Checkpoint = bytes.Clone(originalPin.Owner), bytes.Clone(originalPin.Release), bytes.Clone(originalPin.Checkpoint)
	originalProof.OwnerSignature, originalProof.ReleaseSignature, originalProof.CheckpointSignature = bytes.Clone(originalProof.OwnerSignature), bytes.Clone(originalProof.ReleaseSignature), bytes.Clone(originalProof.CheckpointSignature)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	decoded, e := wallet.DecodeHistoricalReleasePlanV1(plan)
	if e != nil || decoded.Lane != p.Lane || decoded.ReleaseRef != p.ReleaseRef || decoded.ReleaseEpoch != p.ReleaseEpoch || decoded.Symbol != p.Symbol || decoded.OwnerID != p.OwnerID || decoded.OrderID != p.OrderID || decoded.ActionRef != p.ActionRef {
		return nil, errV2LaneAuthority
	}
	if _, e = wallet.VerifyHistoricalReleasePlanV1(plan, originalProof, originalPin, decoded.ObservedUnix); e != nil {
		return nil, errV2LaneAuthority
	}
	return &standardHistoricalReleaseRecoveryAttempt{binding: b, pin: p, originalPin: originalPin, originalProof: originalProof, plan: plan, manifest: manifest, signature: signature, digest: standardV2PreflightDigest(plan)}, nil
}
func newStandardHistoricalReleaseFeeCumulativeAttempt(b standardHistoricalReleaseBinding, p wallet.HistoricalReleaseRecoveryPinV1, originalPin wallet.HistoricalReleasePinV1, originalProof wallet.HistoricalReleaseProofV1, plan, manifest, signature []byte) (*standardHistoricalReleaseRecoveryAttempt, error) {
	if p.Lane != wallet.OwnerFeeLaneV1 || originalPin.Lane != wallet.OwnerFeeLaneV1 {
		return nil, errV2LaneAuthority
	}
	a, e := newStandardHistoricalReleaseRecoveryAttempt(b, p, originalPin, originalProof, plan, manifest, signature)
	if e != nil {
		return nil, e
	}
	a.cumulative = true
	return a, nil
}
func (a *standardHistoricalReleaseRecoveryAttempt) stillFresh(ctx context.Context, v wallet.HistoricalReleaseVerifiedRecoveryV1) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}
func (a *standardHistoricalReleaseRecoveryAttempt) read(ctx context.Context) (wallet.HistoricalReleaseVerifiedRecoveryV1, []byte, error) {
	var zero wallet.HistoricalReleaseVerifiedRecoveryV1
	if a == nil || ctx == nil || ctx.Err() != nil || !validHistoricalReleaseBinding(a.binding, a.pin) || a.pin.ExpiresUnix <= time.Now().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	var hint wallet.HistoricalReleaseRecoveryManifestV1
	if json.Unmarshal(a.manifest, &hint) != nil || hint.ExpiresUnix < 1 {
		return zero, nil, wallet.ErrUnknown
	}
	bounded, done := context.WithTimeout(ctx, 5*time.Second)
	defer done()
	checked, stop := context.WithDeadline(bounded, time.Unix(min(a.pin.ExpiresUnix, hint.ExpiresUnix), 0))
	defer stop()
	raw, e := a.binding.reader.ReadOriginalHistoricalRelease(checked, a.binding.lease, a.digest)
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > 4<<20 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	var v wallet.HistoricalReleaseVerifiedRecoveryV1
	if a.cumulative {
		v, e = wallet.VerifyHistoricalReleaseFeeCumulativeRecoveryV1(a.pin, a.originalPin, a.originalProof, a.plan, raw, a.manifest, a.signature, time.Now().Unix())
	} else {
		v, e = wallet.VerifyHistoricalReleaseRecoveryV1(a.pin, a.originalPin, a.originalProof, a.plan, raw, a.manifest, a.signature, time.Now().Unix())
	}
	if e != nil || !a.stillFresh(checked, v) {
		return zero, nil, wallet.ErrUnknown
	}
	return v, raw, nil
}
func (a *standardHistoricalReleaseRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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

// A private RELEASE CLEANUP readback, never accepted by any live/ordinary
// opening or trading transport. No settlement, lot or funds reconstruction.
type standardHistoricalReleaseCleanupMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.HistoricalReleaseRecoveryManifestV1
	original []byte
}

func (m *standardHistoricalReleaseCleanupMirror) Close() {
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
func (m *standardHistoricalReleaseCleanupMirror) OriginalReceipt() ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.original) == 0 || m.signed.ExpiresUnix <= time.Now().Unix() {
		return nil, false
	}
	return bytes.Clone(m.original), true
}
func (a *standardHistoricalReleaseRecoveryAttempt) restoreCurrentReleaseCleanup(ctx context.Context) (*standardHistoricalReleaseCleanupMirror, error) {
	if ctx == nil {
		return nil, wallet.ErrUnknown
	}
	checked, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	v, raw, e := a.read(checked)
	if e != nil {
		return nil, e
	}
	m, rows, ok := v.CurrentReleaseBook()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	ref, e := restoreVerifiedStandardV3Book(m.Symbol, rows)
	if e != nil {
		return nil, e
	}
	again, second, e := a.read(checked)
	if e != nil || !bytes.Equal(raw, second) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	current, _, good := again.CurrentReleaseBook()
	o, ok := v.OriginalReceipt()
	q, qOK := again.OriginalReceipt()
	if !good || current != m || !ok || !qOK || !bytes.Equal(o, q) || !a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	return &standardHistoricalReleaseCleanupMirror{ref: ref, signed: m, original: o}, nil
}
