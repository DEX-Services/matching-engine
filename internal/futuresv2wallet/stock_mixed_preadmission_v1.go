package futuresv2wallet

import (
	"bytes"
	"crypto/sha256"
)

const (
	StockMixedPreadmissionKindV1   = "STOCK_MIXED_V3_ONE_ACTION_PREADMISSION"
	StockMixedPreadmissionDomainV1 = "BITDX_FUTURES_STOCK_MIXED_V3_ONE_ACTION_PREADMISSION_V1\n"
	StockMixedPreadmissionRoleV1   = "bitdx_futures_v3_mixed_preadmitter"
)

// This separate approval cannot authorize a new order, select a different
// Book, or replace any of the six current trading proofs. It names exactly
// one independently approved original for the non-executing SQL role.
type StockMixedPreadmissionApprovalV1 struct {
	Version           int                         `json:"version"`
	Kind              string                      `json:"kind"`
	Role              string                      `json:"role"`
	ApprovalRef       string                      `json:"approvalRef"`
	SignerRef         string                      `json:"signerRef"`
	ActionRef         string                      `json:"actionRef"`
	EffectID          string                      `json:"effectId"`
	TradeID           string                      `json:"tradeId"`
	Head              ConditionalProtectionHeadV1 `json:"head"`
	ObservationSHA256 string                      `json:"observationSha256"`
	PlanSHA256        string                      `json:"planSha256"`
	ProofRosterSHA256 string                      `json:"proofRosterSha256"`
	ObservedUnix      int64                       `json:"observedUnix"`
	ExpiresUnix       int64                       `json:"expiresUnix"`
}

type StockMixedPreadmissionPinsV1 struct {
	Intake                      StockMixedIntakePinsV1
	ApprovalRef, ApprovalSHA256 string
	Approver                    OwnerFeeSignerPinV1
}

// This is a transfer value, not an authorization object. External code
// must not create the proof or use its fields as a writer credential. The
// optional DB caller separately pins its installed native scope and role.
type StockMixedPreadmissionNativeV1 struct {
	Approval                                       StockMixedPreadmissionApprovalV1
	ApprovalRaw                                    StockMixedSignedRawV1
	ApproverKeyDigest                              [32]byte
	Intake                                         StockMixedNativeInvocationV1
	Inventory                                      []byte
	Close, Absence, Maker, Pool, Publication, Plan StockMixedSignedRawV1
}

type VerifiedStockMixedPreadmissionV1 struct {
	valid  bool
	native StockMixedPreadmissionNativeV1
}

func stockMixedCloneAdmissionSignedV1(r StockMixedSignedRawV1) StockMixedSignedRawV1 {
	return StockMixedSignedRawV1{Original: bytes.Clone(r.Original), Signature: bytes.Clone(r.Signature)}
}

func (v VerifiedStockMixedPreadmissionV1) NativeAdmission(now int64) (StockMixedPreadmissionNativeV1, bool) {
	if !v.valid || now < v.native.Approval.ObservedUnix || now >= v.native.Approval.ExpiresUnix {
		return StockMixedPreadmissionNativeV1{}, false
	}
	r := v.native
	r.Inventory = bytes.Clone(r.Inventory)
	r.Intake.PlanOriginal = bytes.Clone(r.Intake.PlanOriginal)
	r.Intake.ObservationOriginal = bytes.Clone(r.Intake.ObservationOriginal)
	r.Intake.ProofRosterOriginal = bytes.Clone(r.Intake.ProofRosterOriginal)
	for _, p := range []*StockMixedSignedRawV1{&r.ApprovalRaw, &r.Close, &r.Absence, &r.Maker, &r.Pool, &r.Publication, &r.Plan} {
		*p = stockMixedCloneAdmissionSignedV1(*p)
	}
	return r, true
}

// VerifyStockMixedPreadmissionV1 owns originals once, authenticates all
// nine independently retained current checkpoints through the existing
// intake, and checks the separate one-action preadmission role. No
// function in this package signs or inserts proof; neither transport
// caller nor a settlement writer can supply a replacement config pin.
func VerifyStockMixedPreadmissionV1(p StockMixedPreadmissionPinsV1, raw StockMixedIntakeRawV1, approval StockMixedSignedRawV1, now int64) (VerifiedStockMixedPreadmissionV1, error) {
	var zero VerifiedStockMixedPreadmissionV1
	fail := ErrOwnerModeInvalidV3
	p.Approver.Key = bytes.Clone(p.Approver.Key)
	if !ownerModeIDsV3(p.ApprovalRef) || !ownerModeDigestsV3(p.ApprovalSHA256) || !feeSignerPinGoodV1(p.Approver) ||
		!ownerModeIDsV3(p.Approver.Ref) || p.Approver.Ref == StockMixedPreadmissionRoleV1 ||
		len(raw.Observation) < 1 || len(raw.Observation) > 16384 || len(raw.Inventory) < 1 || len(raw.Inventory) > 8192 {
		return zero, fail
	}
	approval, ok := stockMixedOwnSignedV1(approval, 8192)
	if !ok || ownerModeDigestV3(approval.Original) != p.ApprovalSHA256 ||
		!feeVerifyV1(p.Approver, StockMixedPreadmissionDomainV1, approval.Original, approval.Signature) {
		return zero, fail
	}
	admission := stockMixedProofIdentityForV1(p.Approver)
	for _, signer := range []OwnerFeeSignerPinV1{p.Intake.Book.CloseOwner, p.Intake.Book.ProtectionAbsenceSigner, p.Intake.Maker,
		p.Intake.Plan, p.Intake.OrdinaryPool, p.Intake.Publication} {
		if signer.Ref == StockMixedPreadmissionRoleV1 || stockMixedProofAliasV1(admission, stockMixedProofIdentityForV1(signer)) {
			return zero, fail
		}
	}
	for _, h := range p.Intake.ScopeCheckpoints {
		if h.WriterID == StockMixedPreadmissionRoleV1 || h.CheckpointSignerRef == StockMixedPreadmissionRoleV1 ||
			p.Approver.Ref == h.WriterID || stockMixedProofAliasV1(admission,
			stockMixedProofIdentityV1{h.CheckpointSignerRef, ownerModeDigestV3(h.CheckpointSigner)}) {
			return zero, fail
		}
	}
	raw.Observation, raw.Inventory = bytes.Clone(raw.Observation), bytes.Clone(raw.Inventory)
	for i, doc := range []*StockMixedSignedRawV1{&raw.Close, &raw.Absence, &raw.Maker, &raw.Pool, &raw.Publication, &raw.Plan} {
		maxSize := 8192
		if i == 5 {
			maxSize = 16384
		}
		if *doc, ok = stockMixedOwnSignedV1(*doc, maxSize); !ok {
			return zero, fail
		}
	}
	v, err := VerifyStockMixedIntakeV1(p.Intake, raw, now)
	in, ready := v.NativeInvocation(now)
	var a StockMixedPreadmissionApprovalV1
	var plan StockMixedExecutionPlanV1
	if err != nil || !ready || !ownerModeDecodeV3(approval.Original, &a, 8192) || !ownerModeDecodeV3(in.PlanOriginal, &plan, 16384) ||
		a.Version != 1 || a.Kind != StockMixedPreadmissionKindV1 || a.Role != StockMixedPreadmissionRoleV1 ||
		a.ApprovalRef != p.ApprovalRef || a.SignerRef != p.Approver.Ref ||
		a.ActionRef != in.ActionRef || a.EffectID != in.EffectID || a.TradeID != in.TradeID || a.Head != in.Head ||
		a.ObservationSHA256 != ownerModeDigestV3(in.ObservationOriginal) || a.PlanSHA256 != p.Intake.PlanSHA256 ||
		a.ProofRosterSHA256 != ownerModeDigestV3(in.ProofRosterOriginal) || a.ExpiresUnix != in.ApprovedUntilUnix ||
		a.ObservedUnix < plan.ObservedUnix || !stockMixedWindowV1(a.ObservedUnix, a.ExpiresUnix, now, plan.ExpiresUnix) {
		return zero, fail
	}
	return VerifiedStockMixedPreadmissionV1{true, StockMixedPreadmissionNativeV1{
		Approval: a, ApprovalRaw: approval, ApproverKeyDigest: sha256.Sum256(p.Approver.Key), Intake: in,
		Inventory: raw.Inventory, Close: raw.Close, Absence: raw.Absence, Maker: raw.Maker,
		Pool: raw.Pool, Publication: raw.Publication, Plan: raw.Plan,
	}}, nil
}
