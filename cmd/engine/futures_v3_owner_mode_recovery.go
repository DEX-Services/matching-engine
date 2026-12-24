package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

// Only a genuinely protected role client may implement this exact read-only
// original-V3-outcome operation (native read_atomic_v3_outcome_v1 under
// current dedicated writer scope). No such transport is mounted here. It is
// not a legacy user gateway, a signer, a writer or an executor.
type standardV3NativeRecoveryReader interface {
	ReadOriginalOwnerMode(context.Context, wallet.Lease, string) ([]byte, error)
}

type standardV3RecoveryBinding struct {
	scope        futuresV2Scope
	releaseEpoch int64
	lease        wallet.Lease
	reader       standardV3NativeRecoveryReader
}

// A restored mirror is private and read-only. Even a misplaced settlement
// call is denied. The authority-owned receipt exists independently of this
// projection; there is no wallet write, reserve, release or publication
// operation on this type.
type standardV3RecoveryNoSettlement struct{}

func (standardV3RecoveryNoSettlement) Settle(*models.Trade) error { return errV2LaneAuthority }

type standardV3RecoveredMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.OwnerModeRecoveryManifestV3
	original []byte
}

func (m *standardV3RecoveredMirror) Close() {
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
func (m *standardV3RecoveredMirror) OriginalOutcome() ([]byte, bool) {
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

func standardV3RecoveryReaderPresent(r standardV3NativeRecoveryReader) bool {
	if r == nil {
		return false
	}
	v := reflect.ValueOf(r)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !v.IsNil()
	default:
		return true
	}
}
func validStandardV3RecoveryBinding(b standardV3RecoveryBinding, p wallet.OwnerModeRecoveryPinV3) bool {
	return standardV3RecoveryReaderPresent(b.reader) && !b.scope.DrainOnly && b.releaseEpoch > 0 &&
		p.ReleaseEpoch == b.releaseEpoch && p.ReleaseRef == b.scope.Release && p.Symbol == b.scope.Symbol &&
		p.WriterID == b.scope.Writer && p.WriterGeneration == b.scope.Epoch && p.CurrentCheckpointRef == b.scope.Checkpoint &&
		b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) && b.lease.MatchesCommitment(p.LeaseSHA256)
}

// All inputs are fixed, independently approved, exact bytes for the original
// decision. Snapshot bounded caller inputs before any role read. An original
// historical result can remain readable but cannot be promoted to a current
// Book. No plan is changed, signed or submitted by recovery.
type standardV3RecoveryAttempt struct {
	binding                   standardV3RecoveryBinding
	pin                       wallet.OwnerModeRecoveryPinV3
	plan, manifest, signature []byte
	planSHA256                string
}

func newStandardV3RecoveryAttempt(b standardV3RecoveryBinding, p wallet.OwnerModeRecoveryPinV3,
	plan, manifest, signature []byte) (*standardV3RecoveryAttempt, error) {
	if !validStandardV3RecoveryBinding(b, p) || p.ExpiresUnix <= time.Now().UTC().Unix() ||
		len(plan) == 0 || len(plan) > 128<<10 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(p.RecoverySigner) != 32 {
		return nil, errV2LaneAuthority
	}
	p.RecoverySigner = bytes.Clone(p.RecoverySigner)
	plan, manifest, signature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature)
	decoded, e := wallet.DecodeOwnerModePlanV3(plan)
	if e != nil || decoded.Intent.ReduceOnly || decoded.Intent.ReleaseRef != p.ReleaseRef || decoded.Intent.ReleaseEpoch != p.ReleaseEpoch || decoded.Intent.Symbol != p.Symbol {
		return nil, errV2LaneAuthority
	}
	d, e := wallet.OwnerModePlanDigestV3(decoded)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	return &standardV3RecoveryAttempt{binding: b, pin: p, plan: plan, manifest: manifest, signature: signature, planSHA256: d}, nil
}

func (a *standardV3RecoveryAttempt) read(ctx context.Context) (wallet.OwnerModeVerifiedRecoveryV3, []byte, error) {
	var zero wallet.OwnerModeVerifiedRecoveryV3
	if a == nil || ctx == nil || ctx.Err() != nil || !validStandardV3RecoveryBinding(a.binding, a.pin) || a.pin.ExpiresUnix <= time.Now().UTC().Unix() {
		return zero, nil, wallet.ErrUnknown
	}
	// An unauthenticated expiry hint can only SHORTEN the read budget.
	// The actual signed manifest is verified below before any result.
	var hint wallet.OwnerModeRecoveryManifestV3
	if json.Unmarshal(a.manifest, &hint) != nil || hint.ExpiresUnix < 1 {
		return zero, nil, wallet.ErrUnknown
	}
	bounded, finish := context.WithTimeout(ctx, 5*time.Second) // existing protected recovery read bound
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(min(a.pin.ExpiresUnix, hint.ExpiresUnix), 0))
	defer stop()
	raw, e := a.binding.reader.ReadOriginalOwnerMode(checked, a.binding.lease, a.planSHA256)
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > 3<<20 {
		return zero, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	verified, e := wallet.VerifyOwnerModeRecoveryV3(a.pin, a.plan, raw, a.manifest, a.signature, time.Now().UTC().Unix())
	if e != nil || !a.stillFresh(checked, verified) {
		return zero, nil, wallet.ErrUnknown
	}
	return verified, raw, nil
}

func (a *standardV3RecoveryAttempt) stillFresh(ctx context.Context, v wallet.OwnerModeVerifiedRecoveryV3) bool {
	expires, ok := v.ObservationExpiresUnix()
	now := time.Now().UTC().Unix()
	return a != nil && ctx != nil && ctx.Err() == nil && ok && now < expires && now < a.pin.ExpiresUnix
}

// Read-only idempotency replay of the SAME original plan. Reread the
// original exact native snapshot before returning even an old outcome.
// This function cannot construct a Book or turn the result into a new order.
func (a *standardV3RecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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
	return o, nil
}

// Fresh private Book construction only AFTER the original native atomic
// decision, exact post image, independently signed current immediate-post
// head and current writer have all verified. No repinning a V2 startup
// snapshot, synthetic order identity, lot/hold inference or Book.Submit.
// The caller may adopt only the returned private view; on any failure
// the candidate is stopped and an unknown result remains for original replay.
func (a *standardV3RecoveryAttempt) restoreCurrent(ctx context.Context) (*standardV3RecoveredMirror, error) {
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
	rows := make([]*models.Order, 0, len(orders))
	for _, w := range orders {
		side := models.Buy
		if w.Side == "SHORT" {
			side = models.Sell
		}
		status := models.StatusOpen
		if w.FilledRaw > 0 {
			status = models.StatusPartiallyFilled
		}
		// Only actual native resting order terms enter the mirror. All
		// held balances, custody/lot and policy versions stay authoritative.
		rows = append(rows, &models.Order{ID: w.ID, AccountID: w.Account, ClientOrderID: w.ClientID, Symbol: m.Symbol,
			Market: models.Futures, Type: models.Limit, Side: side, TimeInForce: models.GTC, Price: fixedpoint.Fixed(w.PriceRaw),
			Quantity: fixedpoint.Fixed(w.QtyRaw), Filled: fixedpoint.Fixed(w.FilledRaw), Status: status,
			CreatedAt: time.Unix(0, w.CreatedNS).UTC(), Leverage: int(w.Leverage), MarginMode: models.MarginIsolated, QuoteCurrency: "BI2XUSD"})
	}
	ref := matching.NewEngine(m.Symbol, models.Futures, standardV2MirrorEvents{}, standardV3RecoveryNoSettlement{}, nil, 0)
	if e = ref.Restore(rows); e != nil || ref.VerifyV2OwnedRestoredProjection(rows) != nil {
		ref.Stop()
		return nil, wallet.ErrUnknown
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
	return &standardV3RecoveredMirror{ref: ref, signed: m, original: o}, nil
}
