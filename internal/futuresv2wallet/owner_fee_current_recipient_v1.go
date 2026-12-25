package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"sort"
)

const OwnerFeeCurrentRecipientDomainV1 = "BITDX_FUTURES_FEE_CURRENT_RECIPIENTS_V1\n"
const ownerFeeCurrentRecipientMaxV1 = 262144

// Original fee terms are immutable economics. Their embedded recipient
// custody revision/digest records the original accepted head, not a perpetual
// assertion that that mutable head never advances. This independent current
// proof is a new mandatory path, not a fallback inside the old V1 API.
type OwnerFeeCurrentRecipientV1 struct {
	RecipientID    string   `json:"recipientId"`
	CustodyRef     string   `json:"custodyRef"`
	ApprovalRef    string   `json:"approvalRef"`
	ApprovalSHA256 string   `json:"approvalSha256"`
	CustodyVersion int64    `json:"custodyVersion"`
	CustodySHA256  string   `json:"custodySha256"`
	CreditedRaw    string   `json:"creditedRaw"`
	TermsSHA256s   []string `json:"termsSha256s"`
}
type OwnerFeeCurrentRecipientProofV1 struct {
	Version          int                          `json:"version"`
	Lane             string                       `json:"lane"`
	SignerRef        string                       `json:"signerRef"`
	OuterPlanSHA256  string                       `json:"outerPlanSha256"`
	InnerPlanSHA256  string                       `json:"innerPlanSha256"`
	ReleaseRef       string                       `json:"releaseRef"`
	ReleaseEpoch     int64                        `json:"releaseEpoch"`
	Symbol           string                       `json:"symbol"`
	WriterID         string                       `json:"writerId"`
	WriterGeneration int64                        `json:"writerGeneration"`
	LeaseSHA256      string                       `json:"leaseSha256"`
	CheckpointRef    string                       `json:"checkpointRef"`
	SourceSequence   int64                        `json:"sourceSequence"`
	BookSequence     int64                        `json:"bookSequence"`
	SourceSHA256     string                       `json:"sourceSha256"`
	BookSHA256       string                       `json:"bookSha256"`
	ObservedUnix     int64                        `json:"observedUnix"`
	ExpiresUnix      int64                        `json:"expiresUnix"`
	Recipients       []OwnerFeeCurrentRecipientV1 `json:"recipients"`
}
type VerifiedOwnerFeeCurrentRecipientsV1 struct {
	planRaw   []byte
	proofRaw  []byte
	signature []byte
	proof     OwnerFeeCurrentRecipientProofV1
	signer    OwnerFeeSignerPinV1
	heads     map[string]OwnerFeeRecipientHeadV1
}

func sameFeeRecipientIdentityV1(a, b OwnerFeeRecipientV1) bool {
	return a.RecipientID == b.RecipientID && a.CustodyRef == b.CustodyRef && a.ApprovalRef == b.ApprovalRef && a.ApprovalSHA256 == b.ApprovalSHA256
}

type feeOriginalRecipientRosterV1 struct {
	recipient     OwnerFeeRecipientV1
	terms         map[string]bool
	originalHeads map[int64]string
}

func feeOriginalRecipientRosterForPlanV1(p OwnerFeePlanV1) (map[string]feeOriginalRecipientRosterV1, bool) {
	out := map[string]feeOriginalRecipientRosterV1{}
	add := func(raw []byte, digest string) bool {
		t, e := DecodeOwnerFeeTermsV1(raw)
		if e != nil || ownerModeDigestV3(raw) != digest {
			return false
		}
		list := []OwnerFeeRecipientV1{t.Treasury}
		if t.Referral != nil {
			list = append(list, *t.Referral)
		}
		for _, r := range list {
			v, ok := out[r.RecipientID]
			if ok && !sameFeeRecipientIdentityV1(v.recipient, r) {
				return false
			}
			if !ok {
				v = feeOriginalRecipientRosterV1{r, map[string]bool{}, map[int64]string{}}
			}
			if old, ok := v.originalHeads[r.CustodyVersion]; ok && old != r.CustodySHA256 {
				return false
			}
			v.originalHeads[r.CustodyVersion] = r.CustodySHA256
			v.terms[digest] = true
			out[r.RecipientID] = v
		}
		return true
	}
	if !add(p.TakerTerms, p.TakerTermsSHA256) {
		return nil, false
	}
	for _, f := range p.Fills {
		if !add(f.MakerTerms, f.MakerTermsSHA256) {
			return nil, false
		}
	}
	return out, true
}

// Proposal encoding only: independently approved original plan/owner/maker/
// policy signatures and separate exact current recipient proof are mandatory.
// Old EncodeOwnerFeePlanV1 and DecodeOwnerFeePlanV1 retain strict old semantics.
func EncodeOwnerFeeCurrentRecipientPlanProposalV1(p OwnerFeePlanV1) ([]byte, error) {
	if !p.validateRecipientModeV1(true) {
		return nil, ErrOwnerModeInvalidV3
	}
	if _, ok := feeOriginalRecipientRosterForPlanV1(p); !ok {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > feeMaxPlanBytesV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func feeCurrentRecipientProofShapeV1(p OwnerFeeCurrentRecipientProofV1) bool {
	if p.Version != 1 || p.Lane != OwnerFeeLaneV1 || !ownerModeStockV3(p.Symbol) || p.ReleaseEpoch <= 0 || p.WriterGeneration <= 0 || p.SourceSequence <= 0 || p.BookSequence <= 0 || p.ObservedUnix <= 0 || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > 999999999999 ||
		!ownerModeIDsV3(p.SignerRef, p.ReleaseRef, p.Symbol, p.WriterID, p.CheckpointRef) || !ownerModeDigestsV3(p.OuterPlanSHA256, p.InnerPlanSHA256, p.LeaseSHA256, p.SourceSHA256, p.BookSHA256) || p.Recipients == nil || len(p.Recipients) == 0 || len(p.Recipients) > 130 {
		return false
	}
	for i, r := range p.Recipients {
		if !feeRecipientValidV1(OwnerFeeRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256}) || len(r.TermsSHA256s) == 0 || len(r.TermsSHA256s) > 65 {
			return false
		}
		if _, ok := feeDecimal38V1(r.CreditedRaw); !ok {
			return false
		}
		if i > 0 && p.Recipients[i-1].RecipientID >= r.RecipientID {
			return false
		}
		for j, d := range r.TermsSHA256s {
			if !ownerModeValidDigestV3(d) || j > 0 && r.TermsSHA256s[j-1] >= d {
				return false
			}
		}
	}
	return true
}
func EncodeOwnerFeeCurrentRecipientProofV1(p OwnerFeeCurrentRecipientProofV1) ([]byte, error) {
	if !feeCurrentRecipientProofShapeV1(p) {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > ownerFeeCurrentRecipientMaxV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}

// proofTime must be actual current clock before execution. For historical
// original read only, an independently authenticated original decision time
// may verify the original proof, never authorize new execution.
func VerifyOwnerFeeCurrentRecipientProofV1(rawPlan, rawProof, signature []byte, signer OwnerFeeSignerPinV1, leaseSHA string, proofTime int64) (VerifiedOwnerFeeCurrentRecipientsV1, error) {
	zero := VerifiedOwnerFeeCurrentRecipientsV1{}
	if len(rawPlan) == 0 || len(rawPlan) > feeMaxPlanBytesV1 || len(rawProof) == 0 || len(rawProof) > ownerFeeCurrentRecipientMaxV1 || len(signature) != ed25519.SignatureSize || !feeSignerPinGoodV1(signer) {
		return zero, ErrOwnerModeInvalidV3
	}
	rawPlan, rawProof, signature = bytes.Clone(rawPlan), bytes.Clone(rawProof), bytes.Clone(signature)
	signer.Key = bytes.Clone(signer.Key)
	p, e := decodeOwnerFeePlanRecipientModeV1(rawPlan, true)
	if e != nil {
		return zero, e
	}
	inner, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil {
		return zero, e
	}
	var proof OwnerFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(rawProof, &proof, ownerFeeCurrentRecipientMaxV1) || !feeCurrentRecipientProofShapeV1(proof) || proof.SignerRef != signer.Ref || proof.OuterPlanSHA256 != ownerModeDigestV3(rawPlan) || proof.InnerPlanSHA256 != p.InnerPlanSHA256 ||
		proof.ReleaseRef != inner.Intent.ReleaseRef || proof.ReleaseEpoch != inner.Intent.ReleaseEpoch || proof.Symbol != inner.Intent.Symbol || proof.WriterID != inner.WriterID || proof.WriterGeneration != inner.WriterGeneration || proof.LeaseSHA256 != leaseSHA || proof.CheckpointRef != inner.CheckpointRef || proof.SourceSequence != inner.CheckpointSequence || proof.BookSequence != inner.BookSequence || proof.SourceSHA256 != inner.SourceHeadSHA256 || proof.BookSHA256 != inner.BookHeadSHA256 || proof.ObservedUnix < inner.ObservedUnix || proof.ObservedUnix > proofTime || proof.ExpiresUnix <= proofTime || proof.ExpiresUnix > inner.ExpiresUnix ||
		!feeVerifyV1(signer, OwnerFeeCurrentRecipientDomainV1, rawProof, signature) {
		return zero, ErrOwnerModeInvalidV3
	}
	roster, ok := feeOriginalRecipientRosterForPlanV1(p)
	if !ok || len(roster) != len(proof.Recipients) {
		return zero, ErrOwnerModeInvalidV3
	}
	heads := map[string]OwnerFeeRecipientHeadV1{}
	for _, r := range proof.Recipients {
		want, found := roster[r.RecipientID]
		actual := OwnerFeeRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256}
		if !found || !sameFeeRecipientIdentityV1(want.recipient, actual) || len(want.terms) != len(r.TermsSHA256s) {
			return zero, ErrOwnerModeInvalidV3
		}
		for rev, d := range want.originalHeads {
			if rev > r.CustodyVersion || rev == r.CustodyVersion && d != r.CustodySHA256 {
				return zero, ErrOwnerModeInvalidV3
			}
		}
		names := make([]string, 0, len(want.terms))
		for d := range want.terms {
			names = append(names, d)
		}
		sort.Strings(names)
		for j, d := range names {
			if d != r.TermsSHA256s[j] {
				return zero, ErrOwnerModeInvalidV3
			}
		}
		heads[r.RecipientID] = OwnerFeeRecipientHeadV1{actual, r.CreditedRaw}
	}
	return VerifiedOwnerFeeCurrentRecipientsV1{rawPlan, rawProof, signature, proof, signer, heads}, nil
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) matches(raw []byte) bool {
	return len(v.proofRaw) > 0 && len(raw) <= feeMaxPlanBytesV1 && bytes.Equal(v.planRaw, raw) && len(v.heads) == len(v.proof.Recipients)
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) Plan() (OwnerFeePlanV1, error) {
	if !v.matches(v.planRaw) {
		return OwnerFeePlanV1{}, ErrOwnerModeInvalidV3
	}
	return decodeOwnerFeePlanRecipientModeV1(v.planRaw, true)
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) ExpiryUnix() int64 { return v.proof.ExpiresUnix }
func (v VerifiedOwnerFeeCurrentRecipientsV1) VerifyPlanProof(proof OwnerFeePlanProofV1, policy, checkpoint OwnerFeeSignerPinV1, owners map[string]OwnerFeeSignerPinV1, now int64) bool {
	if !v.matches(v.planRaw) || now < v.proof.ObservedUnix || now >= v.proof.ExpiresUnix || !feeSignerPinGoodV1(policy) || !feeSignerPinGoodV1(checkpoint) || v.signer.Ref == policy.Ref || v.signer.Ref == checkpoint.Ref || bytes.Equal(v.signer.Key, policy.Key) || bytes.Equal(v.signer.Key, checkpoint.Key) {
		return false
	}
	for _, p := range owners {
		if p.Ref == v.signer.Ref || bytes.Equal(p.Key, v.signer.Key) {
			return false
		}
	}
	return verifyOwnerFeePlanProofRecipientModeV1(v.planRaw, proof, policy, owners, now, true)
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) DecodeCheckpoint(raw []byte) (OwnerFeeCheckpointManifestV5, error) {
	p, e := v.Plan()
	if e != nil {
		return OwnerFeeCheckpointManifestV5{}, e
	}
	return decodeOwnerFeeCheckpointRecipientModeV5(raw, p, true)
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) DecodeOutcome(raw []byte) (OwnerFeeOutcomeV1, error) {
	if !v.matches(v.planRaw) {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	return decodeOwnerFeeOutcomeRecipientModeV1(raw, v.planRaw, true)
}
func (v VerifiedOwnerFeeCurrentRecipientsV1) VerifyConservation(legOriginals [][]byte, proofs []OwnerFeeNativeLegProofV1, postingOriginals [][]byte, postingSHA256 []string, heads, tails []OwnerFeeRecipientHeadV1) bool {
	if !v.matches(v.planRaw) {
		return false
	}
	return verifyOwnerFeeFillConservationRecipientModeV1(v.planRaw, legOriginals, proofs, postingOriginals, postingSHA256, heads, tails, &v)
}
