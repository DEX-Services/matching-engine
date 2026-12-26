package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"time"
)

// Fixed, separately scoped V4 zero-fee attempt evidence. This is not a
// V8 or stock journal, and does not create, send, resolve or retire one.
const BI2XZeroAttemptPartitionV4 = "BI2X_ZERO_V4"

type BI2XZeroAttemptPinsV4 struct {
	Prestate                                                                      NativePlanPrestatePinV1
	Preparation, Policy, Recovery, Mark, ReaderIssuer                             OwnerFeeSignerPinV1
	Owners                                                                        map[string]OwnerFeeSignerPinV1
	PreparationGrantRef, PreparationIntentSHA256, MarkHostRef, ReaderPolicySHA256 string
}
type BI2XZeroAttemptProofV4 struct {
	OriginalPinsSHA256                         string
	Partition                                  string
	AuthenticationMillis                       int64
	Request, Preparation, PreparationSignature []byte
	FirstPrestate, SecondPrestate              []byte
	Observation                                BI2XStandingObservationV1
}
type VerifiedBI2XZeroAttemptV4 struct {
	proof           BI2XZeroAttemptProofV4
	head            ConditionalProtectionHeadV1
	digest, planSHA string
	valid           bool
}

// Original retained payload only; never a send permit.
func (v VerifiedBI2XZeroAttemptV4) OriginalPlan() ([]byte, string, bool) {
	if !v.valid {
		return nil, "", false
	}
	var r AtomicBI2XV4OpenRequest
	if !ownerModeDecodeV3(v.proof.Request, &r, 256<<10) {
		return nil, "", false
	}
	return bytes.Clone(r.Plan), v.planSHA, true
}
func (v VerifiedBI2XZeroAttemptV4) ProofSHA256() (string, bool)               { return v.digest, v.valid }
func (v VerifiedBI2XZeroAttemptV4) Head() (ConditionalProtectionHeadV1, bool) { return v.head, v.valid }

func ownBI2XZeroAttemptPinsV4(p BI2XZeroAttemptPinsV4) (BI2XZeroAttemptPinsV4, bool) {
	var z BI2XZeroAttemptPinsV4
	if p.Prestate.Version != 4 || p.Prestate.Lane != BI2XAtomicCustodyLaneV1 || p.Prestate.Symbol != bi2xAtomicSymbol ||
		!ownerModeIDsV3(p.PreparationGrantRef, p.MarkHostRef) || !ownerModeDigestsV3(p.PreparationIntentSHA256, p.ReaderPolicySHA256) ||
		len(p.Owners) == 0 || len(p.Owners) > 4096 {
		return z, false
	}
	refs, keys := map[string]bool{}, map[string]bool{}
	own := func(x OwnerFeeSignerPinV1) (OwnerFeeSignerPinV1, bool) {
		if !feeSignerPinGoodV1(x) || x.Ref == p.Prestate.WriterID || refs[x.Ref] || keys[string(x.Key)] || len(x.Key) != 32 {
			return OwnerFeeSignerPinV1{}, false
		}
		refs[x.Ref], keys[string(x.Key)] = true, true
		x.Key = bytes.Clone(x.Key)
		return x, true
	}
	cp, ok := own(OwnerFeeSignerPinV1{Ref: p.Prestate.CheckpointSignerRef, Key: p.Prestate.CheckpointSigner})
	if !ok {
		return z, false
	}
	p.Prestate.CheckpointSigner = cp.Key
	for _, key := range []*OwnerFeeSignerPinV1{&p.Preparation, &p.Policy, &p.Recovery, &p.Mark, &p.ReaderIssuer} {
		*key, ok = own(*key)
		if !ok {
			return z, false
		}
	}
	owners := make(map[string]OwnerFeeSignerPinV1, len(p.Owners))
	for id, x := range p.Owners {
		if !ownerModeIDsV3(id) {
			return z, false
		}
		owners[id], ok = own(x)
		if !ok {
			return z, false
		}
	}
	p.Owners = owners
	return p, true
}

// Exact independent original signer and checkpoint roster commitment.
// Retained authenticated time cannot be checked with a substituted key roster.
func BI2XZeroAttemptPinsDigestV4(p BI2XZeroAttemptPinsV4) (string, bool) {
	p, ok := ownBI2XZeroAttemptPinsV4(p)
	if !ok {
		return "", false
	}
	raw, e := json.Marshal(p)
	return ownerModeDigestV3(raw), e == nil
}

// Fresh evidence requires the actual dual exact prestate reads and the
// capture sample from the protected standing reader. A caller cannot use
// an old original authenticated time to revive a fresh attempt.
func VerifyFreshBI2XZeroAttemptV4(proof BI2XZeroAttemptProofV4, p BI2XZeroAttemptPinsV4, now time.Time) (VerifiedBI2XZeroAttemptV4, error) {
	ms := now.UnixMilli()
	if proof.AuthenticationMillis <= 0 || proof.AuthenticationMillis > ms || ms-proof.AuthenticationMillis > 1000 {
		return VerifiedBI2XZeroAttemptV4{}, ErrAuthority
	}
	return verifyBI2XZeroAttemptProofV4(proof, p, ms, "")
}

// Retained historical evidence may be checked at the original authenticated
// time only with the independently retained exact proof digest. It cannot
// admit a new attempt, retime a reader lease or infer an original outcome.
func VerifyRetainedBI2XZeroAttemptV4(proof BI2XZeroAttemptProofV4, p BI2XZeroAttemptPinsV4, expectedDigest string) (VerifiedBI2XZeroAttemptV4, error) {
	if !ownerModeDigestsV3(expectedDigest) {
		return VerifiedBI2XZeroAttemptV4{}, ErrAuthority
	}
	return verifyBI2XZeroAttemptProofV4(proof, p, proof.AuthenticationMillis, expectedDigest)
}
func verifyBI2XZeroAttemptProofV4(proof BI2XZeroAttemptProofV4, p BI2XZeroAttemptPinsV4, nowMS int64, expectedDigest string) (VerifiedBI2XZeroAttemptV4, error) {
	var z VerifiedBI2XZeroAttemptV4
	p, ok := ownBI2XZeroAttemptPinsV4(p)
	if !ok || proof.Partition != BI2XZeroAttemptPartitionV4 || !bi2xMillisV1(proof.AuthenticationMillis) || !bi2xMillisV1(nowMS) ||
		len(proof.Request) == 0 || len(proof.Request) > 256<<10 || len(proof.Preparation) == 0 || len(proof.Preparation) > 128<<10 || len(proof.PreparationSignature) != 64 ||
		len(proof.FirstPrestate) == 0 || len(proof.FirstPrestate) > 4<<20 || len(proof.SecondPrestate) != len(proof.FirstPrestate) {
		return z, ErrAuthority
	}
	pinsSHA, pinsOK := BI2XZeroAttemptPinsDigestV4(p)
	if !pinsOK || !ownerModeDigestsV3(proof.OriginalPinsSHA256) || proof.OriginalPinsSHA256 != pinsSHA {
		return z, ErrAuthority
	}
	proof.Request, proof.Preparation, proof.PreparationSignature, proof.FirstPrestate, proof.SecondPrestate = bytes.Clone(proof.Request), bytes.Clone(proof.Preparation), bytes.Clone(proof.PreparationSignature), bytes.Clone(proof.FirstPrestate), bytes.Clone(proof.SecondPrestate)
	if !bytes.Equal(proof.FirstPrestate, proof.SecondPrestate) {
		return z, ErrAuthority
	}
	raw, e := json.Marshal(proof)
	if e != nil {
		return z, ErrAuthority
	}
	digest := ownerModeDigestV3(raw)
	if expectedDigest != "" && digest != expectedDigest {
		return z, ErrAuthority
	}
	var r AtomicBI2XV4OpenRequest
	if !ownerModeDecodeV3(proof.Request, &r, 256<<10) || r.Symbol != bi2xAtomicSymbol || len(r.Makers) > 64 || r.Makers == nil || len(r.ReaderLeaseBytes) > 8192 {
		return z, ErrAuthority
	}
	marked, e := DecodeBI2XAtomicPlanV1(r.Plan)
	if e != nil || marked.Plan.Intent.ReduceOnly || marked.Plan.Intent.Symbol != bi2xAtomicSymbol {
		return z, ErrAuthority
	}
	plan := marked.Plan
	owner, ok := p.Owners[plan.Intent.OwnerID]
	if !ok || !feeVerifyV1(owner, BI2XAtomicOwnerDomainV1, r.Plan, r.OwnerSignature) || !feeVerifyV1(p.Policy, BI2XAtomicPolicyDomainV1, r.Plan, r.PolicySignature) ||
		len(r.Makers) != len(plan.Fills) || !verifyBI2XV4StandingReaderLeaseV1(r.ReaderLeaseBytes, marked.Mark, p.ReaderIssuer.Key) {
		return z, ErrAuthority
	}
	for j, f := range plan.Fills {
		maker, ok := p.Owners[f.MakerOwnerID]
		q := r.Makers[j]
		if !ok || q.EffectID != f.Effect.EffectID || !feeVerifyV1(maker, BI2XAtomicMakerDomainV1+f.Effect.EffectID+"\n"+f.MakerOwnerID+"\n", r.Plan, q.Signature) {
			return z, ErrAuthority
		}
	}
	authChecks := []int64{proof.AuthenticationMillis}
	if nowMS != proof.AuthenticationMillis {
		authChecks = append(authChecks, nowMS)
	}
	var h ConditionalProtectionHeadV1
	for _, at := range authChecks {
		v, e := VerifyNativePlanPrestateV1(p.Prestate, proof.FirstPrestate, r.CheckpointManifest, r.CheckpointSignature, at/1000)
		if e != nil {
			return z, ErrAuthority
		}
		pp := NativePlanPreparationPinV1{SignerRef: p.Preparation.Ref, Signer: p.Preparation.Key, GrantRef: p.PreparationGrantRef, IntentSHA256: p.PreparationIntentSHA256}
		mark := &NativePlanPreparationMarkV1{Mark: marked.Mark, Signature: marked.MarkSignature, MarkSignerRef: p.Mark.Ref, HostRef: p.MarkHostRef, ReaderPolicySHA256: p.ReaderPolicySHA256, MarkSigner: p.Mark.Key, Observation: proof.Observation, NowMillis: at}
		prepared, e := PrepareNativeOwnerModeV1(v, pp, proof.Preparation, proof.PreparationSignature, NativePlanPreparationTermsV1{}, mark, at/1000)
		if e != nil || !bytes.Equal(prepared.Raw, r.Plan) {
			return z, ErrAuthority
		}
		h = conditionalHeadV1(v)
	}
	return VerifiedBI2XZeroAttemptV4{proof, h, digest, ownerModeDigestV3(r.Plan), true}, nil
}
