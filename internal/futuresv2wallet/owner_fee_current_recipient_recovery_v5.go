package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
)

// The original recipient signer and ORIGINAL execution lease commitment
// are independently retained admission pins, never inferred from the
// native response or substituted with the current recovery lease. The
// current recovery signer remains independent of both original posting
// and checkpoint roles. Existing strictly original V5 recovery does not
// accept this proof extension.
type OwnerFeeCurrentRecipientRecoveryPinV5 struct {
	OwnerFeeRecoveryPinV5
	OriginalRecipientSigner OwnerFeeSignerPinV1
	OriginalLeaseSHA256     string
}
type ownerFeeCurrentConservationV5 struct {
	ownerFeeConservationV5
	CurrentRecipientProofVersion    int    `json:"currentRecipientProofVersion"`
	CurrentRecipientProofBytes      string `json:"currentRecipientProofBytes"`
	CurrentRecipientProofSHA256     string `json:"currentRecipientProofSha256"`
	CurrentRecipientSignerRef       string `json:"currentRecipientSignerRef"`
	CurrentRecipientSignerKeySHA256 string `json:"currentRecipientSignerKeySha256"`
	CurrentRecipientSignature       string `json:"currentRecipientSignature"`
}

func VerifyOwnerFeeCurrentRecipientRecoveryV5(pin OwnerFeeCurrentRecipientRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (OwnerFeeVerifiedRecoveryV5, error) {
	return verifyOwnerFeeCurrentRecipientRecoveryModeV5(pin, planRaw, readerRaw, manifestRaw, signature, nowUnix, false)
}

// Explicit fee opening recovery after native fee exits. Retains the separate
// signed original recipient proof and same current recovery domain. The
// original strict recovery entry point never opts into cumulative exit rows.
func VerifyOwnerFeeCurrentRecipientCumulativeRecoveryV5(pin OwnerFeeCurrentRecipientRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (OwnerFeeVerifiedRecoveryV5, error) {
	return verifyOwnerFeeCurrentRecipientRecoveryModeV5(pin, planRaw, readerRaw, manifestRaw, signature, nowUnix, true)
}
func verifyOwnerFeeCurrentRecipientRecoveryModeV5(pin OwnerFeeCurrentRecipientRecoveryPinV5, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64, cumulative bool) (OwnerFeeVerifiedRecoveryV5, error) {
	var zero OwnerFeeVerifiedRecoveryV5
	deny := ErrOwnerModeInvalidV3
	if len(pin.OriginalRecipientSigner.Key) != ed25519.PublicKeySize || len(pin.RecoverySigner) != ed25519.PublicKeySize {
		return zero, deny
	}
	pin.OriginalRecipientSigner.Key = bytes.Clone(pin.OriginalRecipientSigner.Key)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	if !feeSignerPinGoodV1(pin.OriginalRecipientSigner) || !ownerModeDigestsV3(pin.OriginalLeaseSHA256) || pin.OriginalRecipientSigner.Ref == pin.RecoverySignerRef || pin.OriginalRecipientSigner.Ref == pin.CheckpointSignerRef || bytes.Equal(pin.OriginalRecipientSigner.Key, pin.RecoverySigner) || ownerModeDigestV3(pin.OriginalRecipientSigner.Key) == pin.CheckpointSignerSHA256 {
		return zero, deny
	}
	return verifyOwnerFeeRecoveryRecipientModeV5(pin.OwnerFeeRecoveryPinV5, &pin, planRaw, readerRaw, manifestRaw, signature, nowUnix, cumulative)
}

// Expanded original same-XID native witness is parsed on this explicit
// path only. The enclosing original read bytes, witness digest and actual
// receipt outcome have already authenticated under the independently
// pinned current recovery signature. The actual original decision clock
// verifies only the original recipient proof, not fresh execution.
func verifyOwnerFeeCurrentConservationV5(pin OwnerFeeCurrentRecipientRecoveryPinV5, planRaw, outRaw []byte, p OwnerFeePlanV1, i OwnerModePlanV3, o OwnerFeeOutcomeV1, r ownerFeeRecoveryReadV5, raw []byte, v *ownerFeeImagesV5) bool {
	var w ownerFeeCurrentConservationV5
	if !ownerModeReadObjectV3(raw, &w, "version", "lane", "outerPlanSha256", "outcomeSha256", "orderEffects", "legs", "postings", "recipientHeads", "recipientTails", "currentRecipientProofVersion", "currentRecipientProofBytes", "currentRecipientProofSha256", "currentRecipientSignerRef", "currentRecipientSignerKeySha256", "currentRecipientSignature") || w.CurrentRecipientProofVersion != 1 || w.CurrentRecipientSignerRef != pin.OriginalRecipientSigner.Ref || w.CurrentRecipientSignerKeySHA256 != ownerModeDigestV3(pin.OriginalRecipientSigner.Key) || !ownerModeDigestsV3(w.CurrentRecipientProofSHA256) {
		return false
	}
	proof, ok := ownerModeRecoveryB64V3(w.CurrentRecipientProofBytes, ownerFeeCurrentRecipientMaxV1)
	if !ok || ownerModeDigestV3(proof) != w.CurrentRecipientProofSHA256 {
		return false
	}
	sig, ok := ownerModeRecoveryB64V3(w.CurrentRecipientSignature, ed25519.SignatureSize)
	if !ok || len(sig) != ed25519.SignatureSize {
		return false
	}
	verified, e := VerifyOwnerFeeCurrentRecipientProofV1(planRaw, proof, sig, pin.OriginalRecipientSigner, pin.OriginalLeaseSHA256, o.DecisionUnix)
	if e != nil {
		return false
	}
	decoded, e := verified.DecodeOutcome(outRaw)
	if e != nil || decoded.DecisionUnix != o.DecisionUnix || decoded.OuterPlanSHA256 != r.OuterPlanSHA256 {
		return false
	}
	return verifyOwnerFeeConservationFactsV5(planRaw, p, i, decoded, r, w.ownerFeeConservationV5, v, &verified)
}
