//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	pin         standardBI2XAtomicObservationPin
	observation wallet.BI2XStandingObservationV1
}

// Consume a fresh typed observation from the actual ONE protected reader
// session. The caller cannot substitute copied logs, a caller-supplied price
// or a second floor owner. A duplicate or withheld sample is not an input.
func captureStandardBI2XAtomicObservation(ctx context.Context, reader *bi2xstandingreader.Reader, pin standardBI2XAtomicObservationPin) (*standardBI2XAtomicObservation, error) {
	if ctx == nil || ctx.Err() != nil || reader == nil || !v2DispatchID.MatchString(pin.HostRef) ||
		!v2DispatchID.MatchString(pin.ReleaseRef) || !v2DispatchID.MatchString(pin.MarkSignerRef) ||
		!validStandardV2Digest(pin.ReaderPolicySHA256) || len(pin.MarkSigner) != ed25519.PublicKeySize ||
		bytes.Equal(pin.MarkSigner, make([]byte, ed25519.PublicKeySize)) {
		return nil, errV2LaneAuthority
	}
	pin.MarkSigner = bytes.Clone(pin.MarkSigner)
	o, e := reader.Observe(ctx)
	if e != nil || o == nil || ctx.Err() != nil || o.HostRef != pin.HostRef || o.ReleaseRef != pin.ReleaseRef ||
		o.ReaderPolicySHA256 != pin.ReaderPolicySHA256 {
		return nil, errV2LaneAuthority
	}
	return &standardBI2XAtomicObservation{pin: pin, observation: *o}, nil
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
