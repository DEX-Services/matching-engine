package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

// Prospective independently signed dispatch authorization only. The local
// protected registry must still commit this exact original under its root
// stop lock. Native effect admission separately requires actual committed
// row attestation and its own same-XID effect-versus-revocation fence.
const BI2XFeeBotDispatchAdmissionDomainV1 = "BITDX_FUTURES_BI2X_V8_BOT_DISPATCH_ADMISSION_V1\n"
const BI2XFeeBotDispatchAdmissionKindV1 = "BI2X_V8_BOT_DISPATCH_ADMISSION"

type BI2XFeeBotDispatchAdmissionV1 struct {
	Version                   int    `json:"version"`
	Kind                      string `json:"kind"`
	Lane                      string `json:"lane"`
	CustodyLane               string `json:"custodyLane"`
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	Symbol                    string `json:"symbol"`
	RootRef                   string `json:"rootRef"`
	RootAdmissionSHA256       string `json:"rootAdmissionSha256"`
	DurableRootSHA256         string `json:"durableRootSha256"`
	RegistryRevision          int64  `json:"registryRevision"`
	RegistrySnapshotSHA256    string `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256   string `json:"registryReadProofSha256"`
	DurableChildClaimSHA256   string `json:"durableChildClaimSha256"`
	WorkerEvidenceSHA256      string `json:"workerEvidenceSha256"`
	WorkerID                  string `json:"workerId"`
	WorkerGeneration          int64  `json:"workerGeneration"`
	WorkerLeaseSHA256         string `json:"workerLeaseSha256"`
	WriterID                  string `json:"writerId"`
	WriterGeneration          int64  `json:"writerGeneration"`
	NativeLeaseSHA256         string `json:"nativeLeaseSha256"`
	ChildPlanSHA256           string `json:"childPlanSha256"`
	CycleBindingSHA256        string `json:"cycleBindingSha256"`
	Slot                      int64  `json:"slot"`
	OwnerID                   string `json:"ownerId"`
	ClientID                  string `json:"clientId"`
	OrderID                   string `json:"orderId"`
	PlanRef                   string `json:"planRef"`
	OuterPlanSHA256           string `json:"outerPlanSha256"`
	C16SHA256                 string `json:"c16Sha256"`
	NativeProofSHA256         string `json:"nativeProofSha256"`
	NativeArchiveSHA256       string `json:"nativeArchiveSha256"`
	CheckpointSHA256          string `json:"checkpointSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	SourceSequence            int64  `json:"sourceSequence"`
	BookSequence              int64  `json:"bookSequence"`
	SourceSHA256              string `json:"sourceSha256"`
	BookSHA256                string `json:"bookSha256"`
	WindowRef                 string `json:"windowRef"`
	WindowSHA256              string `json:"windowSha256"`
	WindowSignatureSHA256     string `json:"windowSignatureSha256"`
	GrantRef                  string `json:"grantRef"`
	GrantSHA256               string `json:"grantSha256"`
	GrantSignatureSHA256      string `json:"grantSignatureSha256"`
	DispatchAdmissionRef      string `json:"dispatchAdmissionRef"`
	SignerRef                 string `json:"signerRef"`
	SignerKeySHA256           string `json:"signerKeySha256"`
	ApprovalRef               string `json:"approvalRef"`
	Nonce                     string `json:"nonce"`
	ObservedUnix              int64  `json:"observedUnix"`
	ExpiresUnix               int64  `json:"expiresUnix"`
}

// One independently configured C dispatch issuer, not the C11 claimant,
// window issuer, physical signer, native actor or a signer read from the
// incoming document. ApprovalSHA256 is the exact canonical admission raw
// SHA; signature is distinct and the durable store preserves both.
type BI2XFeeBotDispatchAdmissionPinsV1 struct {
	Candidate                                         BI2XFeeBotC16CompositionPinsV1
	Issuer                                            OwnerFeeSignerPinV1
	ApprovalRef, DispatchAdmissionRef, ApprovalSHA256 string
	ApprovedUntilUnix                                 int64
}

type BI2XFeeBotDispatchAdmissionOriginalsV1 struct {
	Admission                                                                          BI2XFeeBotDispatchAdmissionV1
	Raw, Signature, RegistrySnapshotOriginal, RegistryReadProof, RegistryReadSignature []byte
}
type VerifiedBI2XFeeBotDispatchAdmissionV1 struct {
	originals                       BI2XFeeBotDispatchAdmissionOriginalsV1
	verifiedAtMillis, expiresMillis int64
}

func (v VerifiedBI2XFeeBotDispatchAdmissionV1) Originals() (BI2XFeeBotDispatchAdmissionOriginalsV1, bool) {
	return v.originalsAt(time.Now().UnixMilli())
}
func (v VerifiedBI2XFeeBotDispatchAdmissionV1) originalsAt(nowMS int64) (BI2XFeeBotDispatchAdmissionOriginalsV1, bool) {
	if !bi2xMillisV1(nowMS) || nowMS < v.verifiedAtMillis || nowMS >= v.expiresMillis || len(v.originals.Raw) == 0 || len(v.originals.Signature) != 64 {
		return BI2XFeeBotDispatchAdmissionOriginalsV1{}, false
	}
	o := v.originals
	o.Raw = bytes.Clone(o.Raw)
	o.Signature = bytes.Clone(o.Signature)
	o.RegistrySnapshotOriginal = bytes.Clone(o.RegistrySnapshotOriginal)
	o.RegistryReadProof = bytes.Clone(o.RegistryReadProof)
	o.RegistryReadSignature = bytes.Clone(o.RegistryReadSignature)
	return o, true
}

// Actual callers cannot supply a historical clock. The private At body is
// used only inside this verifiable package for original-shape tests.
func VerifyBI2XFeeBotDispatchAdmissionV1(p BI2XFeeBotDispatchAdmissionPinsV1, c16, outer []byte, proof BI2XFeeBotOpenProofV1, raw, sig []byte) (VerifiedBI2XFeeBotDispatchAdmissionV1, error) {
	v, e := verifyBI2XFeeBotDispatchAdmissionAtV1(p, c16, outer, proof, raw, sig, time.Now().UnixMilli())
	if _, ok := v.Originals(); e != nil || !ok {
		return VerifiedBI2XFeeBotDispatchAdmissionV1{}, ErrOwnerModeInvalidV3
	}
	return v, nil
}
func verifyBI2XFeeBotDispatchAdmissionAtV1(p BI2XFeeBotDispatchAdmissionPinsV1, c16, outer []byte, proof BI2XFeeBotOpenProofV1, raw, sig []byte, nowMS int64) (VerifiedBI2XFeeBotDispatchAdmissionV1, error) {
	var z VerifiedBI2XFeeBotDispatchAdmissionV1
	fail := ErrOwnerModeInvalidV3
	if !bi2xMillisV1(nowMS) || len(raw) == 0 || len(raw) > 16384 || len(sig) != 64 || !feeSignerPinGoodV1(p.Issuer) || !bi2xC16IdentifierV1(p.ApprovalRef) || !bi2xC16IdentifierV1(p.DispatchAdmissionRef) || p.ApprovalRef == p.DispatchAdmissionRef || !bi2xC16DigestV1(p.ApprovalSHA256) || p.ApprovedUntilUnix <= nowMS/1000 || p.ApprovedUntilUnix > 999999999999 {
		return z, fail
	}
	reg := p.Candidate.Registry
	// Declare the exact new independent role as an additional authority for
	// the existing complete raw/key anti-alias checks (including Match and
	// Clearing, even though OPEN uses neither).
	if p.Issuer.Ref == reg.Root.OwnerID || p.Issuer.Ref == "bitdx_bot_bi2x_dispatch_admission_writer" || p.Issuer.Ref == "bitdx_bot_bi2x_dispatch_admission_reader" || p.Issuer.Ref == "bitdx_futures_bi2x_fee_effect_fence_writer" || p.Issuer.Ref == bi2xRegistryOriginalReaderRoleV1 || len(reg.OtherAuthorities) >= 4096 {
		return z, fail
	}
	for _, ref := range []string{reg.FeeScopeApprovalRef, reg.InceptionApprovalRef, reg.PhysicalApprovalRef, reg.ChildApprovalRef, reg.ClaimApprovalRef, reg.ReaderApprovalRef} {
		if p.ApprovalRef == ref {
			return z, fail
		}
	}
	p.Issuer.Key = bytes.Clone(p.Issuer.Key)
	reg.OtherAuthorities = append(append([]OwnerFeeSignerPinV1(nil), reg.OtherAuthorities...), p.Issuer)
	if _, e := newBI2XC16RegistryVerifierV1(reg); e != nil {
		return z, fail
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	var d BI2XFeeBotDispatchAdmissionV1
	if ownerModeDigestV3(raw) != p.ApprovalSHA256 || !ownerModeDecodeV3(raw, &d, 16384) || !ed25519.Verify(p.Issuer.Key, append([]byte(BI2XFeeBotDispatchAdmissionDomainV1), raw...), sig) || !bi2xC16IdentifierV1(d.Nonce) || d.Nonce == d.DispatchAdmissionRef || d.Nonce == d.ApprovalRef || d.ObservedUnix <= 0 || d.ObservedUnix > nowMS/1000 || d.ExpiresUnix <= nowMS/1000 || d.ExpiresUnix > p.ApprovedUntilUnix || d.ExpiresUnix-d.ObservedUnix > 300 {
		return z, fail
	}
	candidate, e := composeBI2XFeeBotC16CandidateAtV1(p.Candidate, c16, outer, proof, nowMS)
	if e != nil {
		return z, fail
	}
	c, ok := candidate.commitmentsAt(nowMS)
	if !ok || d.ExpiresUnix*1000 > c.ExpiresMillis {
		return z, fail
	}
	var envelope BI2XRegistryCurrentNativeOriginalV1
	var read BI2XRegistryReadProofV1
	var rows []BI2XRegistryRecordV1
	orig := candidate.native.Originals()
	var g BI2XFeeBotOpenGrantV1
	var w BI2XFeeBotRegistryWindowV1
	if !ownerModeDecodeV3(candidate.registry.raw, &envelope, 20<<20) || !ownerModeDecodeV3(envelope.RegistryReadProof, &read, 8192) || !ownerModeDecodeV3(envelope.RegistrySnapshotOriginal, &rows, 8<<20) || len(rows) < 5 || !ownerModeDecodeV3(orig.Grant, &g, bi2xFeeBotMaxDocumentV1) || !ownerModeDecodeV3(orig.RegistryWindow, &w, bi2xFeeBotMaxDocumentV1) {
		return z, fail
	}
	x := candidate.registry.evidence
	claim, worker, cp := x.Claim, x.Worker, x.Checkpoint
	if d.ObservedUnix < max(read.ObservedUnix, envelope.ObservedUnix, g.IssuedUnix, w.ObservedUnix, x.ClaimRegisteredUnix) || d.DispatchAdmissionRef == g.GrantRef || d.DispatchAdmissionRef == w.WindowRef || d.DispatchAdmissionRef == g.PlanRef || d.Nonce == g.Nonce || d.Nonce == w.Nonce {
		return z, fail
	}
	// Avoid using a signed proof as a fresh nonce. Root has no nonce, but
	// the independent inception original and every later causal row may.
	for _, row := range rows {
		for _, original := range [][]byte{row.Raw, row.Aux} {
			if len(original) == 0 {
				continue
			}
			var n struct {
				Nonce string `json:"nonce"`
			}
			if json.Unmarshal(original, &n) != nil || n.Nonce == d.Nonce {
				return z, fail
			}
		}
	}
	expected := BI2XFeeBotDispatchAdmissionV1{Version: 1, Kind: BI2XFeeBotDispatchAdmissionKindV1, Lane: BI2XRegistryLaneV1, CustodyLane: BI2XRegistryCustodyV1,
		ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, RootRef: x.Root.RootRef, RootAdmissionSHA256: c.RootSHA256, DurableRootSHA256: x.Root.DurableRootSHA256,
		RegistryRevision: read.Revision, RegistrySnapshotSHA256: c.RegistrySnapshotSHA256, RegistryReadProofSHA256: c.RegistryReadProofSHA256, DurableChildClaimSHA256: c.DurableChildClaimSHA256,
		WorkerEvidenceSHA256: x.WorkerEvidenceSHA256, WorkerID: worker.WorkerID, WorkerGeneration: worker.WorkerGeneration, WorkerLeaseSHA256: worker.WorkerLeaseSHA256,
		WriterID: claim.WriterID, WriterGeneration: claim.WriterGeneration, NativeLeaseSHA256: claim.WriterLeaseSHA256, ChildPlanSHA256: claim.ChildPlanSHA256, CycleBindingSHA256: claim.CycleBindingSHA256, Slot: claim.Slot,
		OwnerID: x.Root.OwnerID, ClientID: claim.ClientID, OrderID: claim.OrderID, PlanRef: claim.PlanRef, OuterPlanSHA256: c.OuterPlanSHA256, C16SHA256: c.C16SHA256, NativeProofSHA256: c.NativeProofSHA256, NativeArchiveSHA256: c.NativeArchiveSHA256,
		CheckpointSHA256: c.CheckpointSHA256, CheckpointSignatureSHA256: claim.CheckpointSignatureSHA256, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256,
		WindowRef: w.WindowRef, WindowSHA256: c.WindowSHA256, WindowSignatureSHA256: ownerModeDigestV3(orig.RegistrySignature), GrantRef: g.GrantRef, GrantSHA256: c.GrantSHA256, GrantSignatureSHA256: ownerModeDigestV3(orig.GrantSignature),
		DispatchAdmissionRef: p.DispatchAdmissionRef, SignerRef: p.Issuer.Ref, SignerKeySHA256: ownerModeDigestV3(p.Issuer.Key), ApprovalRef: p.ApprovalRef, Nonce: d.Nonce, ObservedUnix: d.ObservedUnix, ExpiresUnix: d.ExpiresUnix}
	if expected != d || d.Slot != 0 || d.RegistryRevision != int64(len(rows)) {
		return z, fail
	}
	o := BI2XFeeBotDispatchAdmissionOriginalsV1{Admission: d, Raw: raw, Signature: sig, RegistrySnapshotOriginal: bytes.Clone(envelope.RegistrySnapshotOriginal), RegistryReadProof: bytes.Clone(envelope.RegistryReadProof), RegistryReadSignature: bytes.Clone(envelope.RegistryReadSignature)}
	return VerifiedBI2XFeeBotDispatchAdmissionV1{originals: o, verifiedAtMillis: nowMS, expiresMillis: d.ExpiresUnix * 1000}, nil
}
