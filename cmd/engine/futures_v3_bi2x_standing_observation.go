//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/dex/matching-engine/internal/bi2xstandingreader"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Separate independently protected pins for the exact BI2X native mark
// role; no ambient configuration or request-supplied signer is trusted.
// Actual distinct signer custody and separate BI2X ledger authority remain
// prerequisites. This type supplies neither owner consent nor a wallet role.
type standardBI2XAtomicObservationPin struct {
	HostRef, ReleaseRef, ReaderPolicySHA256, MarkSignerRef string
	MarkSigner                                             ed25519.PublicKey
}
type standardBI2XAtomicObservation struct {
	mu          sync.Mutex
	used        bool
	readerLease []byte
	pin         standardBI2XAtomicObservationPin
	observation wallet.BI2XStandingObservationV1
}

// Consume a fresh typed observation from the actual ONE protected reader
// session. The caller cannot substitute copied logs, a caller-supplied price
// or a second floor owner. A duplicate or withheld sample is not an input.
func captureStandardBI2XAtomicObservation(ctx context.Context, reader *bi2xstandingreader.Reader, pin standardBI2XAtomicObservationPin) (*standardBI2XAtomicObservation, error) {
	if len(pin.MarkSigner) != ed25519.PublicKeySize {
		return nil, errV2LaneAuthority
	}
	pin.MarkSigner = bytes.Clone(pin.MarkSigner)
	if ctx == nil || ctx.Err() != nil || reader == nil || !v2DispatchID.MatchString(pin.HostRef) ||
		!v2DispatchID.MatchString(pin.ReleaseRef) || !v2DispatchID.MatchString(pin.MarkSignerRef) ||
		!validStandardV2Digest(pin.ReaderPolicySHA256) ||
		bytes.Equal(pin.MarkSigner, make([]byte, ed25519.PublicKeySize)) {
		return nil, errV2LaneAuthority
	}
	o, e := reader.ObserveWithLease(ctx)
	m, lease, ok := o.Exact()
	if e != nil || !ok || ctx.Err() != nil || m.HostRef != pin.HostRef || m.ReleaseRef != pin.ReleaseRef || m.ReaderPolicySHA256 != pin.ReaderPolicySHA256 {
		return nil, errV2LaneAuthority
	}
	return &standardBI2XAtomicObservation{pin: pin, observation: m, readerLease: lease}, nil
}

// Correlate the independently signed exact singleton native plan with that
// SAME captured observation while it remains fresh. Never take another
// sample or substitute a fresh mark for the signed one. This is only mark
// correlation; actual native current checkpoint/custody/policy/lease and
// atomic executor proof must still independently be supplied.
func (o *standardBI2XAtomicObservation) verifyMarkedPlan(p wallet.BI2XAtomicPlanV1) error {
	if o == nil {
		return errV2LaneAuthority
	}
	pin := o.pin
	if p.Mark.ReleaseRef != pin.ReleaseRef ||
		wallet.VerifyBI2XAtomicMarkV1(p, o.observation, pin.MarkSignerRef, pin.HostRef, pin.ReaderPolicySHA256, pin.MarkSigner, time.Now().UTC()) != nil {
		return errV2LaneAuthority
	}
	return nil
}

// Only one native dispatch may claim this exact protected observation.
// No retry or replacement sample after an ambiguous native submission.
func (o *standardBI2XAtomicObservation) claimMarkedPlan(ctx context.Context, p wallet.BI2XAtomicPlanV1, verify func([]byte, wallet.BI2XStandingObservationV1) error) ([]byte, wallet.BI2XStandingObservationV1, error) {
	var zero wallet.BI2XStandingObservationV1
	if o == nil || verify == nil || ctx == nil || ctx.Err() != nil {
		return nil, zero, errV2LaneAuthority
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.used || len(o.readerLease) == 0 || len(o.readerLease) > 8192 || o.verifyMarkedPlan(p) != nil {
		return nil, zero, errV2LaneAuthority
	}
	// Exact captured sample and lease are held under the same one-use lock
	// while the actual transport validates its configured issuer/proof.
	// Invalid authorization never consumes the mark or creates an attempt.
	lease := bytes.Clone(o.readerLease)
	sample := o.observation
	if verify(lease, sample) != nil || ctx.Err() != nil {
		return nil, zero, errV2LaneAuthority
	}
	o.used = true
	return lease, sample, nil
}

// A price-sensitive BI2X native close can claim the SAME actual one-use
// reader sample, never a second mark or a release-only CANCEL substitute.
// Actual dedicated exit transport/authority is not constructed here.
func (o *standardBI2XAtomicObservation) claimExitMarkedPlan(p wallet.BI2XAtomicExitPlanV1) ([]byte, error) {
	if o == nil {
		return nil, errV2LaneAuthority
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	pin := o.pin
	if o.used || len(o.readerLease) == 0 || len(o.readerLease) > 8192 || p.Plan.ReleaseRef != pin.ReleaseRef || wallet.VerifyBI2XAtomicExitMarkV1(p, o.observation, pin.MarkSignerRef, pin.HostRef, pin.ReaderPolicySHA256, pin.MarkSigner, time.Now().UTC()) != nil {
		return nil, errV2LaneAuthority
	}
	o.used = true
	return bytes.Clone(o.readerLease), nil
}
