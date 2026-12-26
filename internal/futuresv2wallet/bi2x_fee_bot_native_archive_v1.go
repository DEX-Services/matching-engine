package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
)

const (
	bi2xFeeBotNativeArchiveKindV1 = "BI2X_V8_BOT_NATIVE_PROOF_ARCHIVE"
	bi2xFeeBotNativeArchiveMaxV1  = 524288
)

type bi2xFeeBotNativeArchiveMakerV1 struct {
	EffectID         string `json:"effectId"`
	TermsSignature   []byte `json:"termsSignature"`
	ConsentSignature []byte `json:"consentSignature"`
}

// The existing V8 verified transcript commits to signatures, but does not
// store all originals required for independent recovery after rotation.
// This bounded archive retains exactly those originals, with no private key,
// assumed native recipient, extra effects or derived historical signature.
type bi2xFeeBotNativeArchiveV1 struct {
	Version                   int                              `json:"version"`
	Kind                      string                           `json:"kind"`
	Lane                      string                           `json:"lane"`
	CustodyLane               string                           `json:"custodyLane"`
	OuterPlanSHA256           string                           `json:"outerPlanSha256"`
	NativeProofSHA256         string                           `json:"nativeProofSha256"`
	OwnerSignature            []byte                           `json:"ownerSignature"`
	PolicySignature           []byte                           `json:"policySignature"`
	TakerTermsSignature       []byte                           `json:"takerTermsSignature"`
	CheckpointOriginal        []byte                           `json:"checkpointOriginal"`
	CheckpointSignature       []byte                           `json:"checkpointSignature"`
	StandingReaderOriginal    []byte                           `json:"standingReaderOriginal"`
	CurrentRecipientOriginal  []byte                           `json:"currentRecipientOriginal"`
	CurrentRecipientSignature []byte                           `json:"currentRecipientSignature"`
	Makers                    []bi2xFeeBotNativeArchiveMakerV1 `json:"makers"`
}

// BI2XFeeBotVerifiedRetainedOpenV1 remains an opaque current candidate, not
// a grant or evidence of mutation. Only an authenticated writer can use
// these exact originals at its separately authorized native role.
type BI2XFeeBotVerifiedRetainedOpenV1 struct {
	candidate BI2XFeeBotVerifiedOpenV1
	archive   []byte
	current   BI2XFeeVerifiedCurrentRecipientsV1
}

func (v BI2XFeeBotVerifiedRetainedOpenV1) Originals() BI2XFeeBotOpenOriginalsV1 {
	return v.candidate.Originals()
}

func (v BI2XFeeBotVerifiedRetainedOpenV1) NativeArchive() []byte {
	return bytes.Clone(v.archive)
}

func bi2xFeeBotNativeProofArchiveV1(p BI2XFeeNativeProofV8) (bi2xFeeBotNativeArchiveV1, bool) {
	var z bi2xFeeBotNativeArchiveV1
	if p.Opening == nil || p.Exit != nil || len(p.Opening.Makers) > OwnerModeMaxFillsV3 ||
		len(p.CheckpointBytes) == 0 || len(p.CheckpointBytes) > 8192 || len(p.ReaderLeaseBytes) == 0 || len(p.ReaderLeaseBytes) > 8192 ||
		len(p.RecipientBytes) == 0 || len(p.RecipientBytes) > ownerFeeCurrentRecipientMaxV1 ||
		len(p.Opening.OwnerSignature) != ed25519.SignatureSize || len(p.Opening.PolicySignature) != ed25519.SignatureSize ||
		len(p.Opening.TakerTermsSignature) != ed25519.SignatureSize || len(p.CheckpointSignature) != ed25519.SignatureSize || len(p.RecipientSignature) != ed25519.SignatureSize {
		return z, false
	}
	z = bi2xFeeBotNativeArchiveV1{
		Version: 1, Kind: bi2xFeeBotNativeArchiveKindV1, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		OwnerSignature: bytes.Clone(p.Opening.OwnerSignature), PolicySignature: bytes.Clone(p.Opening.PolicySignature),
		TakerTermsSignature: bytes.Clone(p.Opening.TakerTermsSignature),
		CheckpointOriginal:  bytes.Clone(p.CheckpointBytes), CheckpointSignature: bytes.Clone(p.CheckpointSignature),
		StandingReaderOriginal: bytes.Clone(p.ReaderLeaseBytes), CurrentRecipientOriginal: bytes.Clone(p.RecipientBytes), CurrentRecipientSignature: bytes.Clone(p.RecipientSignature),
		Makers: make([]bi2xFeeBotNativeArchiveMakerV1, len(p.Opening.Makers)),
	}
	for i, x := range p.Opening.Makers {
		if !ownerModeIDsV3(x.EffectID) || len(x.TermsSignature) != ed25519.SignatureSize || len(x.ConsentSignature) != ed25519.SignatureSize {
			return bi2xFeeBotNativeArchiveV1{}, false
		}
		z.Makers[i] = bi2xFeeBotNativeArchiveMakerV1{x.EffectID, bytes.Clone(x.TermsSignature), bytes.Clone(x.ConsentSignature)}
	}
	return z, true
}

func (a bi2xFeeBotNativeArchiveV1) proof() BI2XFeeNativeProofV8 {
	p := BI2XFeeNativeProofV8{
		Opening:         &OwnerFeePlanProofV1{OwnerSignature: a.OwnerSignature, PolicySignature: a.PolicySignature, TakerTermsSignature: a.TakerTermsSignature, Makers: make([]OwnerFeeMakerProofV1, len(a.Makers))},
		CheckpointBytes: a.CheckpointOriginal, CheckpointSignature: a.CheckpointSignature, ReaderLeaseBytes: a.StandingReaderOriginal,
		RecipientBytes: a.CurrentRecipientOriginal, RecipientSignature: a.CurrentRecipientSignature,
	}
	for i, x := range a.Makers {
		p.Opening.Makers[i] = OwnerFeeMakerProofV1{EffectID: x.EffectID, TermsSignature: x.TermsSignature, ConsentSignature: x.ConsentSignature}
	}
	return p
}

// VerifyBI2XFeeBotRetainedOpenV1 composes the already scoped BOT and native
// verifiers on a single owned input snapshot. It does not add any proof
// the authentic owner, maker, policy, checkpoint or reader did not provide.
func VerifyBI2XFeeBotRetainedOpenV1(outer []byte, proof BI2XFeeBotOpenProofV1, pins BI2XFeeBotOpenPinsV1, leaseSHA string, nowMS int64) (BI2XFeeBotVerifiedRetainedOpenV1, error) {
	var z BI2XFeeBotVerifiedRetainedOpenV1
	a, ok := bi2xFeeBotNativeProofArchiveV1(proof.Native)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	proof.Native = a.proof()
	candidate, err := VerifyBI2XFeeBotNativeOpenV1(outer, proof, pins, leaseSHA, nowMS)
	if err != nil {
		return z, err
	}
	a.OuterPlanSHA256 = ownerModeDigestV3(candidate.originals.Outer)
	a.NativeProofSHA256 = ownerModeDigestV3(candidate.originals.NativeProof)
	raw, err := json.Marshal(a)
	if err != nil || len(raw) > bi2xFeeBotNativeArchiveMaxV1 {
		return z, ErrOwnerModeInvalidV3
	}
	current, err := VerifyBI2XFeeCurrentRecipientsV1(candidate.originals.Outer, a.CurrentRecipientOriginal, a.CurrentRecipientSignature, pins.Native.Recipients, leaseSHA, "OPEN", nowMS/1000)
	if err != nil {
		return z, err
	}
	return BI2XFeeBotVerifiedRetainedOpenV1{candidate, raw, current}, nil
}

// verifyRetainedBI2XFeeNativeProofV1 checks only exact V8 native proof,
// not BOT provenance. It is deliberately private until a dedicated BOT
// historical reader independently authenticates the archive, original
// millisecond checkpoint, root/grant/registry, role and terminal chain.
// This verification cannot authorize a new order, signature or replay.
func verifyRetainedBI2XFeeNativeProofV1(raw, outer, originalNativeTranscript []byte, pins BI2XFeeNativePinsV8, historicalLeaseSHA string, originalCaptureMS int64) error {
	if len(raw) == 0 || len(raw) > bi2xFeeBotNativeArchiveMaxV1 || len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 ||
		len(originalNativeTranscript) == 0 || len(originalNativeTranscript) > 131072 {
		return ErrOwnerModeInvalidV3
	}
	raw, outer, originalNativeTranscript = bytes.Clone(raw), bytes.Clone(outer), bytes.Clone(originalNativeTranscript)
	var a bi2xFeeBotNativeArchiveV1
	if !ownerModeDecodeV3(raw, &a, bi2xFeeBotNativeArchiveMaxV1) || !bi2xFeeBotDocumentV1(a.Version, a.Kind, a.Lane, a.CustodyLane, bi2xFeeBotNativeArchiveKindV1) ||
		a.Makers == nil || a.OuterPlanSHA256 != ownerModeDigestV3(outer) || a.NativeProofSHA256 != ownerModeDigestV3(originalNativeTranscript) {
		return ErrOwnerModeInvalidV3
	}
	proof := a.proof()
	if _, ok := bi2xFeeBotNativeProofArchiveV1(proof); !ok {
		return ErrOwnerModeInvalidV3
	}
	verified, err := VerifyBI2XFeeNativeProofV8(outer, proof, pins, historicalLeaseSHA, "OPEN", originalCaptureMS)
	if err != nil || !bytes.Equal(verified, originalNativeTranscript) {
		return ErrOwnerModeInvalidV3
	}
	return nil
}
