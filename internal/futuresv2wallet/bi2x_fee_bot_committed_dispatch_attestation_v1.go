package futuresv2wallet

import (
	"bytes"
	"strconv"
	"strings"
	"time"
)

const BI2XFeeBotCommittedDispatchAttestationDomainV1 = "BITDX_FUTURES_BI2X_V8_BOT_DISPATCH_COMMITTED_V1\n"
const BI2XFeeBotCommittedDispatchAttestationKindV1 = "BI2X_V8_BOT_DISPATCH_COMMITTED"
const BI2XFeeBotCommittedDispatchRowDomainV1 = "BITDX_FUTURES_BI2X_V8_BOT_DISPATCH_COMMITTED_ROW_V1\n"

// Exact typed row of the independently protected factual C reader.
// Its registrySnapshotOriginal is separate, not an invented outer transport.
type BI2XFeeBotCommittedDispatchRowV1 struct {
	RootSHA256                       string `json:"rootSha256"`
	ClaimSHA256                      string `json:"claimSha256"`
	DispatchAdmissionRef             string `json:"dispatchAdmissionRef"`
	DispatchAdmissionSHA256          string `json:"dispatchAdmissionSha256"`
	DispatchAdmissionSignatureSHA256 string `json:"dispatchAdmissionSignatureSha256"`
	RegistryRevision                 int64  `json:"registryRevision"`
	RegistrySnapshotSHA256           string `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256          string `json:"registryReadProofSha256"`
	AdmissionOriginal                []byte `json:"admissionOriginal"`
	AdmissionSignature               []byte `json:"admissionSignature"`
	RegistryReadProof                []byte `json:"registryReadProof"`
	RegistryReadSignature            []byte `json:"registryReadSignature"`
	RegisteredUnix                   int64  `json:"registeredUnix"`
	CommittedRowIdentitySHA256       string `json:"committedRowIdentitySha256"`
}

type BI2XFeeBotCommittedDispatchAttestationV1 struct {
	Version                          int    `json:"version"`
	Kind                             string `json:"kind"`
	Lane                             string `json:"lane"`
	CustodyLane                      string `json:"custodyLane"`
	ReleaseRef                       string `json:"releaseRef"`
	ReleaseEpoch                     int64  `json:"releaseEpoch"`
	Symbol                           string `json:"symbol"`
	RootRef                          string `json:"rootRef"`
	RootAdmissionSHA256              string `json:"rootAdmissionSha256"`
	DurableRootSHA256                string `json:"durableRootSha256"`
	WorkerID                         string `json:"workerId"`
	WorkerGeneration                 int64  `json:"workerGeneration"`
	WorkerLeaseSHA256                string `json:"workerLeaseSha256"`
	WriterID                         string `json:"writerId"`
	WriterGeneration                 int64  `json:"writerGeneration"`
	NativeLeaseSHA256                string `json:"nativeLeaseSha256"`
	WindowRef                        string `json:"windowRef"`
	WindowSHA256                     string `json:"windowSha256"`
	WindowSignatureSHA256            string `json:"windowSignatureSha256"`
	GrantRef                         string `json:"grantRef"`
	GrantSHA256                      string `json:"grantSha256"`
	GrantSignatureSHA256             string `json:"grantSignatureSha256"`
	PlanRef                          string `json:"planRef"`
	OuterPlanSHA256                  string `json:"outerPlanSha256"`
	NativeProofSHA256                string `json:"nativeProofSha256"`
	NativeArchiveSHA256              string `json:"nativeArchiveSha256"`
	DispatchAdmissionRef             string `json:"dispatchAdmissionRef"`
	DispatchAdmissionSHA256          string `json:"dispatchAdmissionSha256"`
	DispatchAdmissionSignatureSHA256 string `json:"dispatchAdmissionSignatureSha256"`
	CommittedRowSHA256               string `json:"committedRowSha256"`
	RegistryRevision                 int64  `json:"registryRevision"`
	RegistrySnapshotSHA256           string `json:"registrySnapshotSha256"`
	RegistryReadProofSHA256          string `json:"registryReadProofSha256"`
	DurableChildClaimSHA256          string `json:"durableChildClaimSha256"`
	RegisteredUnix                   int64  `json:"registeredUnix"`
	CommittedReaderApprovalRef       string `json:"committedReaderApprovalRef"`
	ApprovalRef                      string `json:"approvalRef"`
	SignerRef                        string `json:"signerRef"`
	SignerKeySHA256                  string `json:"signerKeySha256"`
	Nonce                            string `json:"nonce"`
	ObservedUnix                     int64  `json:"observedUnix"`
	ExpiresUnix                      int64  `json:"expiresUnix"`
}

// The attestor only signs after verifying the actual committed C row with
// the exact independently configured fixed C reader. There is no signer,
// actual reader connection, credential or native admission in this code.
type BI2XFeeBotCommittedDispatchPinsV1 struct {
	Prospective                                                           BI2XFeeBotDispatchAdmissionPinsV1
	Attestor                                                              OwnerFeeSignerPinV1
	CommittedReaderApprovalRef, AttestationApprovalRef, AttestationSHA256 string
	ApprovedUntilUnix                                                     int64
}

type BI2XFeeBotCommittedDispatchProofV1 struct {
	CommittedRowOriginal, RegistrySnapshotOriginal, AttestationOriginal, AttestationSignature []byte
}

// Owned, cryptographically verified signed-and-committed-original
// correspondence only. Never an actual native effect, current C stop
// state, permission to invoke a actor, or durable dispatch of another slot.
type VerifiedBI2XFeeBotCommittedDispatchAttestationV1 struct {
	proof        BI2XFeeBotCommittedDispatchProofV1
	attestation  BI2XFeeBotCommittedDispatchAttestationV1
	verifiedAtMS int64
}

func (v VerifiedBI2XFeeBotCommittedDispatchAttestationV1) Originals() (BI2XFeeBotCommittedDispatchAttestationV1, BI2XFeeBotCommittedDispatchProofV1, bool) {
	return v.originalsAt(time.Now().UnixMilli())
}
func (v VerifiedBI2XFeeBotCommittedDispatchAttestationV1) originalsAt(nowMS int64) (BI2XFeeBotCommittedDispatchAttestationV1, BI2XFeeBotCommittedDispatchProofV1, bool) {
	if !bi2xMillisV1(nowMS) || v.verifiedAtMS < 1 || nowMS < v.verifiedAtMS || nowMS >= v.attestation.ExpiresUnix*1000 ||
		len(v.proof.CommittedRowOriginal) == 0 || len(v.proof.RegistrySnapshotOriginal) == 0 || len(v.proof.AttestationOriginal) == 0 || len(v.proof.AttestationSignature) != 64 {
		return BI2XFeeBotCommittedDispatchAttestationV1{}, BI2XFeeBotCommittedDispatchProofV1{}, false
	}
	o := v.proof
	return v.attestation, BI2XFeeBotCommittedDispatchProofV1{bytes.Clone(o.CommittedRowOriginal), bytes.Clone(o.RegistrySnapshotOriginal), bytes.Clone(o.AttestationOriginal), bytes.Clone(o.AttestationSignature)}, true
}

// Checks the independent signed current notarization, exact physically
// committed row identity and paired registered originals without offering
// the caller a clock override or returning stand-alone native authority.
func VerifyBI2XFeeBotCommittedDispatchAttestationV1(p BI2XFeeBotCommittedDispatchPinsV1, c16, outer []byte, native BI2XFeeBotOpenProofV1, proof BI2XFeeBotCommittedDispatchProofV1) (VerifiedBI2XFeeBotCommittedDispatchAttestationV1, error) {
	v, e := verifyBI2XFeeBotCommittedDispatchAttestationAtV1(p, c16, outer, native, proof, time.Now().UnixMilli())
	if _, _, ok := v.Originals(); e != nil || !ok {
		return VerifiedBI2XFeeBotCommittedDispatchAttestationV1{}, ErrOwnerModeInvalidV3
	}
	return v, nil
}

func bi2xFeeBotCommittedDispatchRowIdentityV1(r BI2XFeeBotCommittedDispatchRowV1) string {
	// Match C20-S's actual stored-row identity, not a hash of a new JSON
	// encoding. No terminal newline and decimal revision/timestamp exactly.
	return ownerModeDigestV3([]byte(BI2XFeeBotCommittedDispatchRowDomainV1 + strings.Join([]string{
		r.RootSHA256, r.ClaimSHA256, r.DispatchAdmissionRef, r.DispatchAdmissionSHA256, r.DispatchAdmissionSignatureSHA256,
		strconv.FormatInt(r.RegistryRevision, 10), r.RegistrySnapshotSHA256, r.RegistryReadProofSHA256, strconv.FormatInt(r.RegisteredUnix, 10),
	}, "\n")))
}

func verifyBI2XFeeBotCommittedDispatchAttestationAtV1(p BI2XFeeBotCommittedDispatchPinsV1, c16, outer []byte, native BI2XFeeBotOpenProofV1, proof BI2XFeeBotCommittedDispatchProofV1, nowMS int64) (VerifiedBI2XFeeBotCommittedDispatchAttestationV1, error) {
	var z VerifiedBI2XFeeBotCommittedDispatchAttestationV1
	fail := ErrOwnerModeInvalidV3
	if !bi2xMillisV1(nowMS) || !feeSignerPinGoodV1(p.Attestor) || !bi2xC16IdentifierV1(p.CommittedReaderApprovalRef) || !bi2xC16IdentifierV1(p.AttestationApprovalRef) ||
		p.CommittedReaderApprovalRef == p.AttestationApprovalRef || !bi2xC16DigestV1(p.AttestationSHA256) || p.ApprovedUntilUnix <= nowMS/1000 || p.ApprovedUntilUnix > maxBI2XFeeBotUnixV1 ||
		len(proof.CommittedRowOriginal) == 0 || len(proof.CommittedRowOriginal) > 48<<10 || len(proof.RegistrySnapshotOriginal) == 0 || len(proof.RegistrySnapshotOriginal) > 8<<20 ||
		len(proof.AttestationOriginal) == 0 || len(proof.AttestationOriginal) > 16384 || len(proof.AttestationSignature) != 64 {
		return z, fail
	}
	for _, ref := range []string{"bitdx_futures_v2_wallet_authority", "bitdx_futures_bi2x_fee_atomic_executor", "bitdx_futures_bi2x_fee_exit_executor", "bitdx_futures_bi2x_fee_prestate_reader",
		"bitdx_futures_bi2x_fee_effect_fence_writer", "bitdx_futures_bi2x_fee_actor_current_reader", "bitdx_futures_bi2x_fee_bot_original_reader",
		"bitdx_bot_bi2x_dispatch_admission_writer", "bitdx_bot_bi2x_dispatch_admission_reader", "bitdx_bot_bi2x_stopping_original_reader",
		p.Prospective.Candidate.Native.NativeActorRole, p.Prospective.Candidate.Registry.Root.OwnerID, p.Prospective.Issuer.Ref} {
		if p.Attestor.Ref == ref {
			return z, fail
		}
	}
	prospective := p.Prospective
	reg := prospective.Candidate.Registry
	for _, ref := range []string{prospective.ApprovalRef, prospective.DispatchAdmissionRef, reg.FeeScopeApprovalRef, reg.InceptionApprovalRef, reg.PhysicalApprovalRef, reg.ChildApprovalRef, reg.ClaimApprovalRef, reg.ReaderApprovalRef} {
		if p.CommittedReaderApprovalRef == ref || p.AttestationApprovalRef == ref {
			return z, fail
		}
	}
	if len(reg.OtherAuthorities) >= 4095 {
		return z, fail
	}
	p.Attestor.Key = bytes.Clone(p.Attestor.Key)
	reg.OtherAuthorities = append(append([]OwnerFeeSignerPinV1(nil), reg.OtherAuthorities...), p.Attestor)
	prospective.Candidate.Registry = reg
	// Exact C20 verification also rejects an attestor alias of any existing
	// current/older signer, including native Match/Clearing independence.
	proof = BI2XFeeBotCommittedDispatchProofV1{bytes.Clone(proof.CommittedRowOriginal), bytes.Clone(proof.RegistrySnapshotOriginal), bytes.Clone(proof.AttestationOriginal), bytes.Clone(proof.AttestationSignature)}
	var row BI2XFeeBotCommittedDispatchRowV1
	var a BI2XFeeBotCommittedDispatchAttestationV1
	if !ownerModeDecodeV3(proof.CommittedRowOriginal, &row, 48<<10) || ownerModeDigestV3(proof.AttestationOriginal) != p.AttestationSHA256 ||
		!ownerModeDecodeV3(proof.AttestationOriginal, &a, 16384) || !feeVerifyV1(p.Attestor, BI2XFeeBotCommittedDispatchAttestationDomainV1, proof.AttestationOriginal, proof.AttestationSignature) ||
		row.RegisteredUnix <= 0 || row.RegisteredUnix > nowMS/1000 || !bi2xC16IdentifierV1(a.Nonce) || !bi2xC16DigestV1(row.CommittedRowIdentitySHA256) ||
		a.ObservedUnix < row.RegisteredUnix || a.ObservedUnix > nowMS/1000 || a.ExpiresUnix <= nowMS/1000 || a.ExpiresUnix > p.ApprovedUntilUnix || a.ExpiresUnix-a.ObservedUnix > 300 {
		return z, fail
	}
	bound, e := verifyBI2XFeeBotDispatchAdmissionAtV1(prospective, c16, outer, native, row.AdmissionOriginal, row.AdmissionSignature, nowMS)
	o, ok := bound.originalsAt(nowMS)
	if e != nil || !ok {
		return z, fail
	}
	d := o.Admission
	if (p.Attestor.Ref == d.WorkerID || p.Attestor.Ref == d.WriterID) || a.Nonce == d.Nonce || a.Nonce == a.ApprovalRef || a.Nonce == a.CommittedReaderApprovalRef || a.Nonce == d.DispatchAdmissionRef ||
		p.AttestationApprovalRef == d.WindowRef || p.AttestationApprovalRef == d.GrantRef || p.AttestationApprovalRef == d.PlanRef ||
		p.CommittedReaderApprovalRef == d.WindowRef || p.CommittedReaderApprovalRef == d.GrantRef || p.CommittedReaderApprovalRef == d.PlanRef ||
		row.RegisteredUnix < d.ObservedUnix || row.RegisteredUnix >= d.ExpiresUnix || a.ExpiresUnix > d.ExpiresUnix ||
		row.RootSHA256 != d.DurableRootSHA256 || row.ClaimSHA256 != d.DurableChildClaimSHA256 || row.DispatchAdmissionRef != d.DispatchAdmissionRef ||
		row.DispatchAdmissionSHA256 != ownerModeDigestV3(o.Raw) || row.DispatchAdmissionSignatureSHA256 != ownerModeDigestV3(o.Signature) ||
		row.RegistryRevision != d.RegistryRevision || row.RegistrySnapshotSHA256 != d.RegistrySnapshotSHA256 || row.RegistryReadProofSHA256 != d.RegistryReadProofSHA256 ||
		!bytes.Equal(row.RegistryReadProof, o.RegistryReadProof) || !bytes.Equal(row.RegistryReadSignature, o.RegistryReadSignature) ||
		!bytes.Equal(proof.RegistrySnapshotOriginal, o.RegistrySnapshotOriginal) || bi2xFeeBotCommittedDispatchRowIdentityV1(row) != row.CommittedRowIdentitySHA256 {
		return z, fail
	}
	expected := BI2XFeeBotCommittedDispatchAttestationV1{Version: 1, Kind: BI2XFeeBotCommittedDispatchAttestationKindV1, Lane: d.Lane, CustodyLane: d.CustodyLane,
		ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, RootRef: d.RootRef, RootAdmissionSHA256: d.RootAdmissionSHA256, DurableRootSHA256: d.DurableRootSHA256,
		WorkerID: d.WorkerID, WorkerGeneration: d.WorkerGeneration, WorkerLeaseSHA256: d.WorkerLeaseSHA256, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration, NativeLeaseSHA256: d.NativeLeaseSHA256,
		WindowRef: d.WindowRef, WindowSHA256: d.WindowSHA256, WindowSignatureSHA256: d.WindowSignatureSHA256, GrantRef: d.GrantRef, GrantSHA256: d.GrantSHA256, GrantSignatureSHA256: d.GrantSignatureSHA256,
		PlanRef: d.PlanRef, OuterPlanSHA256: d.OuterPlanSHA256, NativeProofSHA256: d.NativeProofSHA256, NativeArchiveSHA256: d.NativeArchiveSHA256, DispatchAdmissionRef: d.DispatchAdmissionRef,
		DispatchAdmissionSHA256: row.DispatchAdmissionSHA256, DispatchAdmissionSignatureSHA256: row.DispatchAdmissionSignatureSHA256, CommittedRowSHA256: row.CommittedRowIdentitySHA256,
		RegistryRevision: d.RegistryRevision, RegistrySnapshotSHA256: d.RegistrySnapshotSHA256, RegistryReadProofSHA256: d.RegistryReadProofSHA256, DurableChildClaimSHA256: d.DurableChildClaimSHA256, RegisteredUnix: row.RegisteredUnix,
		CommittedReaderApprovalRef: p.CommittedReaderApprovalRef, ApprovalRef: p.AttestationApprovalRef, SignerRef: p.Attestor.Ref, SignerKeySHA256: ownerModeDigestV3(p.Attestor.Key), Nonce: a.Nonce, ObservedUnix: a.ObservedUnix, ExpiresUnix: a.ExpiresUnix}
	if a != expected {
		return z, fail
	}
	return VerifiedBI2XFeeBotCommittedDispatchAttestationV1{proof, a, nowMS}, nil
}
