package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

// Exact independently admitted current and original review evidence. The
// actual original grant digest is NOT in this native V5 schema; current
// grant proof must never be promoted into historical grant authority.
// All original participant keys come from protected independent authority,
// not the returned proof rows, and no new signature domain is invented.
type StockFeeOrderedIndependentReviewPinV1 struct {
	Scope                                                                                                                                                                                                 StockFeeOrderedReviewPinV1
	RawReviewSHA256, IndependentReadApprovalProofSHA256, IndependentCurrentGrantProofSHA256, IndependentOriginalAdmissionProofSHA256, IndependentSameXIDProofSHA256, IndependentPreviousCursorProofSHA256 string
	Actor, ItemRef, NativeTxID, OuterPlanSHA256, InnerPlanSHA256, OutcomeSHA256, EventSHA256, ConservationSHA256, NativeFactsSHA256, OriginalProofSHA256                                                  string
	PreviousActor, PreviousNativeTxID                                                                                                                                                                     string
	OriginalOwners, OriginalClearing                                                                                                                                                                      map[string]OwnerFeeSignerPinV1
	OriginalPolicy, OriginalMatch, CancelOriginalTermsSigner                                                                                                                                              OwnerFeeSignerPinV1
}

func OwnStockFeeOrderedIndependentReviewPinV1(p StockFeeOrderedIndependentReviewPinV1) (StockFeeOrderedIndependentReviewPinV1, bool) {
	var z StockFeeOrderedIndependentReviewPinV1
	s, ok := OwnStockFeeOrderedReviewPinV1(p.Scope)
	if !ok || p.Actor != "FEE_OPEN" && p.Actor != "FEE_EXIT" || !ownerModeIDsV3(p.ItemRef) || !feeOrderedTxV1(p.NativeTxID) || !ownerModeDigestsV3(p.RawReviewSHA256, p.IndependentReadApprovalProofSHA256, p.IndependentCurrentGrantProofSHA256, p.IndependentOriginalAdmissionProofSHA256, p.IndependentSameXIDProofSHA256, p.OuterPlanSHA256, p.InnerPlanSHA256, p.OutcomeSHA256, p.EventSHA256, p.ConservationSHA256, p.NativeFactsSHA256, p.OriginalProofSHA256) || len(p.OriginalOwners) == 0 || len(p.OriginalOwners) > 65 || len(p.OriginalClearing) > 1 {
		return z, false
	}
	if s.PreviousDispatch == 0 {
		if p.PreviousActor != "" || p.PreviousNativeTxID != "" || p.IndependentPreviousCursorProofSHA256 != "" {
			return z, false
		}
	} else if p.PreviousActor != "FEE_OPEN" && p.PreviousActor != "FEE_EXIT" || !feeOrderedTxV1(p.PreviousNativeTxID) || !ownerModeDigestsV3(p.IndependentPreviousCursorProofSHA256) {
		return z, false
	}
	refs := map[string]bool{s.ApprovalSignerRef: true, s.CurrentCheckpointSigner.Ref: true, s.OriginalCheckpointSigner.Ref: true}
	keys := map[string]bool{s.ApprovalKeySHA256: true, ownerModeDigestV3(s.CurrentCheckpointSigner.Key): true, ownerModeDigestV3(s.OriginalCheckpointSigner.Key): true}
	if s.OriginalRecipientSigner.Ref != "" {
		refs[s.OriginalRecipientSigner.Ref] = true
		keys[ownerModeDigestV3(s.OriginalRecipientSigner.Key)] = true
	}
	own := func(k OwnerFeeSignerPinV1, required bool) (OwnerFeeSignerPinV1, bool) {
		if !required && k.Ref == "" && len(k.Key) == 0 {
			return OwnerFeeSignerPinV1{}, true
		}
		if len(k.Key) != 32 {
			return OwnerFeeSignerPinV1{}, false
		}
		k.Key = bytes.Clone(k.Key)
		h := ownerModeDigestV3(k.Key)
		if !feeSignerPinGoodV1(k) || refs[k.Ref] || keys[h] {
			return OwnerFeeSignerPinV1{}, false
		}
		refs[k.Ref], keys[h] = true, true
		return k, true
	}
	p.OriginalPolicy, ok = own(p.OriginalPolicy, true)
	if !ok {
		return z, false
	}
	mapOwn := func(in map[string]OwnerFeeSignerPinV1) (map[string]OwnerFeeSignerPinV1, bool) {
		out := make(map[string]OwnerFeeSignerPinV1, len(in))
		for id, k := range in {
			v, good := own(k, true)
			if !ownerModeIDsV3(id) || !good {
				return nil, false
			}
			out[id] = v
		}
		return out, true
	}
	p.OriginalOwners, ok = mapOwn(p.OriginalOwners)
	if !ok {
		return z, false
	}
	p.OriginalClearing, ok = mapOwn(p.OriginalClearing)
	if !ok {
		return z, false
	}
	p.OriginalMatch, ok = own(p.OriginalMatch, false)
	if !ok {
		return z, false
	}
	if p.CancelOriginalTermsSigner.Ref == p.OriginalPolicy.Ref && len(p.CancelOriginalTermsSigner.Key) == 32 && bytes.Equal(p.CancelOriginalTermsSigner.Key, p.OriginalPolicy.Key) {
		p.CancelOriginalTermsSigner.Key = bytes.Clone(p.CancelOriginalTermsSigner.Key)
	} else {
		p.CancelOriginalTermsSigner, ok = own(p.CancelOriginalTermsSigner, false)
		if !ok {
			return z, false
		}
	}
	p.Scope = s
	return p, true
}
func feeOrderedSignerMatchesV1(pin OwnerFeeSignerPinV1, ref, digest string) bool {
	return feeSignerPinGoodV1(pin) && pin.Ref == ref && ownerModeDigestV3(pin.Key) == digest
}
func verifyFeeOrderedOriginalTermsV1(t stockFeeOrderedTermsProofV1, k OwnerFeeSignerPinV1) bool {
	return feeOrderedSignerMatchesV1(k, t.SignerRef, t.KeySHA256) && feeVerifyV1(k, OwnerFeeTermsDomainV1, t.TermsOriginal, t.Signature)
}
func verifyFeeOrderedOpenAuthorityV1(r StockFeeOrderedReviewV1, p StockFeeOrderedIndependentReviewPinV1, decision int64) bool {
	var q stockFeeOrderedOpenProofV1
	if !rnDecodeV1(r.OriginalProof, &q, 2<<20) || len(p.OriginalClearing) != 0 || p.OriginalMatch.Ref != "" || p.CancelOriginalTermsSigner.Ref != "" {
		return false
	}
	pl, e := decodeOwnerFeePlanRecipientModeV1(r.OuterPlanOriginal, q.CurrentRecipientProof != nil)
	if e != nil {
		return false
	}
	i, e := DecodeOwnerModePlanV3(pl.InnerPlan)
	if e != nil {
		return false
	}
	owner := p.OriginalOwners[i.Intent.OwnerID]
	if !feeOrderedSignerMatchesV1(owner, q.OwnerSignerRef, q.OwnerKeySHA256) || !feeOrderedSignerMatchesV1(p.OriginalPolicy, q.PolicySignerRef, q.PolicyKeySHA256) {
		return false
	}
	terms := map[string]stockFeeOrderedTermsProofV1{}
	for _, t := range q.Terms {
		if !verifyFeeOrderedOriginalTermsV1(t, p.OriginalPolicy) {
			return false
		}
		terms[t.TermsSHA256] = t
	}
	used := map[string]bool{i.Intent.OwnerID: true}
	makers := map[string]stockFeeOrderedMakerProofV1{}
	for _, m := range q.MakerConsents {
		makers[m.EffectID] = m
	}
	inner := make([]AtomicV3MakerSignature, 0, len(i.Fills))
	outer := OwnerFeePlanProofV1{PolicySignature: q.PolicySignature, OwnerSignature: q.OwnerSignature, TakerTermsSignature: terms[pl.TakerTermsSHA256].Signature, Makers: make([]OwnerFeeMakerProofV1, 0, len(i.Fills))}
	for j, x := range i.Fills {
		m := makers[x.Effect.EffectID]
		k := p.OriginalOwners[x.MakerOwnerID]
		if m.MakerOwnerID != x.MakerOwnerID || !feeOrderedSignerMatchesV1(k, m.MakerSignerRef, m.MakerKeySHA256) || m.OuterMakerKeySHA256 != m.MakerKeySHA256 {
			return false
		}
		used[x.MakerOwnerID] = true
		inner = append(inner, AtomicV3MakerSignature{m.EffectID, m.InnerMakerSignature})
		outer.Makers = append(outer.Makers, OwnerFeeMakerProofV1{m.EffectID, terms[pl.Fills[j].MakerTermsSHA256].Signature, m.OuterMakerSignature})
	}
	if len(used) != len(p.OriginalOwners) || !stockAttemptOpenSignaturesV1(i, r.InnerPlanOriginal, q.InnerOwnerSignature, q.InnerPolicySignature, inner, StockAttemptPinsV1{Owners: p.OriginalOwners, Policy: p.OriginalPolicy}) {
		return false
	}
	if q.CurrentRecipientProof != nil {
		rp := q.CurrentRecipientProof
		v, e := VerifyOwnerFeeCurrentRecipientProofV1(r.OuterPlanOriginal, rp.ProofOriginal, rp.Signature, p.Scope.OriginalRecipientSigner, p.Scope.OriginalLeaseSHA256, decision)
		return e == nil && v.VerifyPlanProof(outer, p.OriginalPolicy, p.Scope.OriginalCheckpointSigner, p.OriginalOwners, decision)
	}
	return VerifyOwnerFeePlanProofV1(r.OuterPlanOriginal, outer, p.OriginalPolicy, p.OriginalOwners, decision)
}
func verifyFeeOrderedExitAuthorityV1(r StockFeeOrderedReviewV1, p StockFeeOrderedIndependentReviewPinV1, decision int64) bool {
	var q stockFeeOrderedExitProofV1
	if !rnDecodeV1(r.OriginalProof, &q, 2<<20) {
		return false
	}
	pl, e := DecodeOwnerFeeExitPlanV1(r.OuterPlanOriginal)
	if e != nil {
		return false
	}
	i, e := DecodeAtomicV3ExitPlan(pl.InnerExitPlan)
	if e != nil {
		return false
	}
	var inner, outer []stockFeeOrderedPartyV1
	if !rnDecodeV1(q.InnerProofOriginal, &inner, 8192) || !rnDecodeV1(q.ProofOriginal, &outer, 8192) || len(inner) != len(outer) {
		return false
	}
	terms := map[string]stockFeeOrderedTermsProofV1{}
	for _, t := range q.Terms {
		terms[t.TermsSHA256] = t
	}
	var ip, op OwnerFeeExitProofV1
	matchPair := func(j int, k OwnerFeeSignerPinV1) bool {
		return j < len(inner) && feeOrderedSignerMatchesV1(k, inner[j].SignerRef, inner[j].KeySHA256) && feeOrderedSignerMatchesV1(k, outer[j].SignerRef, outer[j].KeySHA256)
	}
	if i.Kind == "CANCEL" {
		if len(inner) != 2 || len(p.OriginalOwners) != 1 || len(p.OriginalClearing) != 0 || p.OriginalMatch.Ref != "" || !matchPair(0, p.OriginalOwners[i.First.OwnerID]) || !matchPair(1, p.OriginalPolicy) || len(terms) != 1 {
			return false
		}
		// The original immutable opening terms authorize the held amount only;
		// verify their original signer and identity, never rerate or require a
		// fresh original economic-policy expiry for cancellation.
		t := terms[pl.CancelOriginalTermsSHA256]
		if !verifyFeeOrderedOriginalTermsV1(t, p.CancelOriginalTermsSigner) {
			return false
		}
		v, e := DecodeOwnerFeeTermsV1(t.TermsOriginal)
		if e != nil || v.OwnerID != i.First.OwnerID || v.PolicyRef != i.First.PolicyRef || v.PolicySHA256 != i.First.PolicySHA256 || v.ReleaseRef != i.ReleaseRef || v.ReleaseEpoch != i.ReleaseEpoch || v.Symbol != i.Symbol {
			return false
		}
		ip.FirstSignature, ip.PolicySignature = inner[0].Signature, inner[1].Signature
		op.FirstSignature, op.PolicySignature = outer[0].Signature, outer[1].Signature
	} else {
		if i.Second == nil || i.Clearing == nil || len(inner) != 5 || len(p.OriginalOwners) != 2 || len(p.OriginalClearing) != 1 || p.CancelOriginalTermsSigner.Ref != "" || !matchPair(0, p.OriginalOwners[i.First.OwnerID]) || !matchPair(1, p.OriginalOwners[i.Second.OwnerID]) || !matchPair(2, p.OriginalPolicy) || !matchPair(3, p.OriginalClearing[i.Clearing.OwnerID]) || !matchPair(4, p.OriginalMatch) {
			return false
		}
		used := map[string]bool{pl.FirstTermsSHA256: true, pl.SecondTermsSHA256: true}
		if len(terms) != len(used) {
			return false
		}
		for hash, t := range terms {
			if !used[hash] || !verifyFeeOrderedOriginalTermsV1(t, p.OriginalPolicy) {
				return false
			}
		}
		ip.FirstSignature, ip.SecondSignature, ip.PolicySignature, ip.ClearingSignature, ip.MatchSignature = inner[0].Signature, inner[1].Signature, inner[2].Signature, inner[3].Signature, inner[4].Signature
		op = OwnerFeeExitProofV1{outer[0].Signature, outer[1].Signature, outer[2].Signature, outer[3].Signature, outer[4].Signature, terms[pl.FirstTermsSHA256].Signature, terms[pl.SecondTermsSHA256].Signature}
		if _, e := VerifyOwnerFeeExitCurrentRecipientsV1(r.OuterPlanOriginal, q.CurrentRecipientProofOriginal, q.CurrentRecipientSignature, p.Scope.OriginalRecipientSigner, p.Scope.OriginalLeaseSHA256, decision); e != nil {
			return false
		}
	}
	return stockAttemptExitSignaturesV1(i, r.InnerPlanOriginal, ip.FirstSignature, ip.SecondSignature, ip.PolicySignature, ip.ClearingSignature, ip.MatchSignature, StockAttemptPinsV1{Owners: p.OriginalOwners, Policy: p.OriginalPolicy, Clearing: p.OriginalClearing, Match: p.OriginalMatch}) && VerifyOwnerFeeExitProofV1(r.OuterPlanOriginal, op, OwnerFeeExitPinsV1{p.OriginalOwners, p.OriginalPolicy, p.OriginalClearing, p.OriginalMatch}, decision)
}

// Read-only exact original, never original grant authority, broker send,
// ACK, cursor advancement, or current Book adoption.
type StockFeeOrderedVerifiedReviewV1 struct {
	event             []byte
	dispatch          int64
	actor             string
	observed, expires int64
}

func (v StockFeeOrderedVerifiedReviewV1) NativeEventForReview(now int64) (int64, string, []byte, bool) {
	if len(v.event) == 0 || now < v.observed || now >= v.expires {
		return 0, "", nil, false
	}
	return v.dispatch, v.actor, bytes.Clone(v.event), true
}
func VerifyStockFeeOrderedIndependentReviewV1(raw []byte, p StockFeeOrderedIndependentReviewPinV1, current NativePlanVerifiedPrestateV1, now int64) (StockFeeOrderedVerifiedReviewV1, error) {
	var z StockFeeOrderedVerifiedReviewV1
	p, ok := OwnStockFeeOrderedIndependentReviewPinV1(p)
	s := p.Scope
	if !ok || len(raw) == 0 || len(raw) > StockFeeOrderedReviewMaxV1 || !current.valid || !current.cumulativeFee || current.pin.Lane != OwnerFeeLaneV1 || conditionalHeadV1(current) != s.Head || current.checkpoint.ObservedUnix > now || now >= current.checkpoint.ExpiresUnix || now >= current.pin.ExpiresUnix || s.ExpiresUnix > min(current.checkpoint.ExpiresUnix, current.pin.ExpiresUnix) || current.feeOutcomes[p.OuterPlanSHA256] != p.OutcomeSHA256 || current.pin.CheckpointSignerRef != s.CurrentCheckpointSigner.Ref || !bytes.Equal(current.pin.CheckpointSigner, s.CurrentCheckpointSigner.Key) || ownerModeDigestV3(slCheckpointBytesV1(current)) != s.CurrentCheckpointSHA256 {
		return z, ErrStockFeeOrderedReviewV1
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.RawReviewSHA256 {
		return z, ErrStockFeeOrderedReviewV1
	}
	r, e := DecodeStockFeeOrderedReviewV1(raw, s, now)
	if e != nil || r.Actor != p.Actor || r.ItemRef != p.ItemRef || r.NativeTxID != p.NativeTxID || r.PreviousActor != p.PreviousActor || r.PreviousNativeTxID != p.PreviousNativeTxID || ownerModeDigestV3(r.OuterPlanOriginal) != p.OuterPlanSHA256 || ownerModeDigestV3(r.InnerPlanOriginal) != p.InnerPlanSHA256 || ownerModeDigestV3(r.OutcomeOriginal) != p.OutcomeSHA256 || ownerModeDigestV3(r.EventOriginal) != p.EventSHA256 || ownerModeDigestV3(r.ConservationOriginal) != p.ConservationSHA256 || ownerModeDigestV3(r.NativeFacts) != p.NativeFactsSHA256 || ownerModeDigestV3(r.OriginalProof) != p.OriginalProofSHA256 {
		return z, ErrStockFeeOrderedReviewV1
	}
	var clock struct {
		DecisionUnix int64 `json:"decisionUnix"`
	}
	if json.Unmarshal(r.OutcomeOriginal, &clock) != nil || clock.DecisionUnix < 1 || clock.DecisionUnix > current.checkpoint.ObservedUnix {
		return z, ErrStockFeeOrderedReviewV1
	}
	if r.Actor == "FEE_OPEN" {
		ok = verifyFeeOrderedOpenAuthorityV1(r, p, clock.DecisionUnix)
	} else {
		ok = verifyFeeOrderedExitAuthorityV1(r, p, clock.DecisionUnix)
	}
	if !ok {
		return z, ErrStockFeeOrderedReviewV1
	}
	return StockFeeOrderedVerifiedReviewV1{bytes.Clone(r.EventOriginal), r.DispatchNo, r.Actor, now, s.ExpiresUnix}, nil
}
