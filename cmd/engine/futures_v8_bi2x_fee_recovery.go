package main

import (
	"bytes"
	"context"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/matching"
)

// Dedicated V8 original reader only. A stock or ordinary V4 reader cannot
// satisfy this scoped lease and interface. Actual native role installation
// and independent signers remain external requirements.
type standardBI2XFeeNativeRecoveryReader interface {
	ReadOriginalBI2XFeeV8(context.Context, wallet.BI2XFeeRecoveryLeaseV8, string) ([]byte, error)
}
type standardBI2XFeeRecoveryBinding struct {
	scope          futuresV2Scope
	releaseEpoch   int64
	lease          wallet.BI2XFeeRecoveryLeaseV8
	reader         standardBI2XFeeNativeRecoveryReader
	journal        *wallet.BI2XFeeAttemptJournalV8
	provisionalSHA string
}
type standardBI2XFeeRecoveryAttempt struct {
	binding           standardBI2XFeeRecoveryBinding
	inputs            wallet.BI2XFeeRecoveryInputsV8
	planSHA, leaseSHA string
}

func (a *standardBI2XFeeRecoveryAttempt) valid() bool {
	if a == nil {
		return false
	}
	b := a.binding
	expires, ok := a.inputs.ExpiryUnix()
	return ok && expires > time.Now().UTC().Unix() && standardV3RecoveryReaderPresent(b.reader) && b.scope.Symbol == "BI2X-BI2XUSD" && !b.scope.DrainOnly && b.releaseEpoch > 0 && b.lease.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) && b.lease.MatchesCommitment(a.leaseSHA) &&
		a.inputs.Matches(b.scope.Release, b.scope.Symbol, b.scope.Writer, b.scope.Checkpoint, b.releaseEpoch, b.scope.Epoch, a.leaseSHA, a.planSHA)
}
func newStandardBI2XFeeRecoveryAttempt(b standardBI2XFeeRecoveryBinding, in wallet.BI2XFeeRecoveryInputsV8, leaseSHA, planSHA string) (*standardBI2XFeeRecoveryAttempt, error) {
	a := &standardBI2XFeeRecoveryAttempt{binding: b, inputs: in, planSHA: planSHA, leaseSHA: leaseSHA}
	if !a.valid() || (b.journal != nil && !b.journal.MatchesRecovery(in)) {
		return nil, errV2LaneAuthority
	}
	return a, nil
}
func (a *standardBI2XFeeRecoveryAttempt) stillFresh(ctx context.Context, v wallet.BI2XFeeVerifiedRecoveryV8) bool {
	expires, ok := v.ObservationExpiresUnix()
	return a.valid() && ctx != nil && ctx.Err() == nil && ok && time.Now().UTC().Unix() < expires
}
func (a *standardBI2XFeeRecoveryAttempt) read(ctx context.Context) (wallet.BI2XFeeVerifiedRecoveryV8, []byte, error) {
	var z wallet.BI2XFeeVerifiedRecoveryV8
	if ctx == nil || ctx.Err() != nil || !a.valid() {
		return z, nil, wallet.ErrUnknown
	}
	expiry, _ := a.inputs.ExpiryUnix()
	bounded, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	checked, stop := context.WithDeadline(bounded, time.Unix(expiry, 0))
	defer stop()
	raw, e := a.binding.reader.ReadOriginalBI2XFeeV8(checked, a.binding.lease, a.planSHA)
	if e != nil || checked.Err() != nil || len(raw) == 0 || len(raw) > wallet.BI2XFeeNativeReaderMaxV8 {
		return z, nil, wallet.ErrUnknown
	}
	raw = bytes.Clone(raw)
	v, e := wallet.VerifyBI2XFeeRecoveryV8(a.inputs, raw, time.Now().UTC().Unix())
	if e != nil || !a.stillFresh(checked, v) {
		return z, nil, wallet.ErrUnknown
	}
	return v, raw, nil
}
func (a *standardBI2XFeeRecoveryAttempt) originalReplay(ctx context.Context) ([]byte, error) {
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
	p, good := again.OriginalOutcome()
	if !ok || !good || !bytes.Equal(o, p) || (a.binding.provisionalSHA != "" && standardV2PreflightDigest(o) != a.binding.provisionalSHA) || !a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
		return nil, wallet.ErrUnknown
	}
	if a.binding.journal != nil {
		if e := a.binding.journal.Resolve(checked, a.inputs, raw, second, a.binding.provisionalSHA); e != nil || !a.stillFresh(checked, again) {
			return nil, wallet.ErrUnknown
		}
	}
	return o, nil
}

type standardBI2XFeeRecoveredMirror struct {
	mu       sync.Mutex
	ref      *matching.Engine
	signed   wallet.BI2XFeeRecoveryManifestV8
	original []byte
}

func (m *standardBI2XFeeRecoveredMirror) Close() {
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
func (m *standardBI2XFeeRecoveredMirror) OriginalOutcome() ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ref == nil || m.signed.ExpiresUnix <= time.Now().UTC().Unix() || len(m.original) == 0 {
		return nil, false
	}
	return bytes.Clone(m.original), true
}

// Adopt a private native resting projection only after both protected
// current exact reads, original proof and independently signed immediate
// post state. No balance/custody inference or new mark; no order dispatch.
func (a *standardBI2XFeeRecoveryAttempt) restoreCurrent(ctx context.Context) (*standardBI2XFeeRecoveredMirror, error) {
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
	o, ok := v.OriginalOutcome()
	p, good := again.OriginalOutcome()
	if !currentOK || current != m || !ok || !good || !bytes.Equal(o, p) || (a.binding.provisionalSHA != "" && standardV2PreflightDigest(o) != a.binding.provisionalSHA) || !a.stillFresh(checked, v) || !a.stillFresh(checked, again) {
		ref.Stop()
		return nil, wallet.ErrUnknown
	}
	if a.binding.journal != nil {
		if e := a.binding.journal.Resolve(checked, a.inputs, raw, second, a.binding.provisionalSHA); e != nil || !a.stillFresh(checked, again) {
			ref.Stop()
			return nil, wallet.ErrUnknown
		}
	}
	return &standardBI2XFeeRecoveredMirror{ref: ref, signed: m, original: o}, nil
}
