package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"sort"
	"testing"
)

// Synthetic original retained FEE_EXIT images for the V5 review endpoint.
// The fixture proves raw correspondence and independently pinned original
// participant signatures, not a native SQL read or original publication grant.
func feeOrderedExitFixtureV1(t *testing.T, kind string) (StockFeeOrderedReviewV1, StockFeeOrderedIndependentReviewPinV1, NativePlanVerifiedPrestateV1, []byte) {
	t.Helper()
	var cancelTerms []byte
	var cancelTermsSHA string
	policy := protectPinV1(52, "original-exit-policy")
	termsPolicy, termsSeed := policy, byte(52)
	if kind == "CANCEL" {
		prior := newExitRecoveryFixtureV3(t, kind)
		a, e := DecodeAtomicV3ExitPlan(prior.plan)
		if e != nil {
			t.Fatal(e)
		}
		termsPolicy, termsSeed = protectPinV1(56, "historical-original-opening-terms"), 56
		cancelTerms, e = EncodeOwnerFeeTermsV1(feeExitTermsFixtureV1(a, a.First))
		if e != nil {
			t.Fatal(e)
		}
		cancelTermsSHA = ownerModeDigestV3(cancelTerms)
	}
	f := newFeeExitFixtureAtWithCancelTermsV5(t, kind, 100, 120, cancelTermsSHA)
	pl, e := DecodeOwnerFeeExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	a, e := DecodeAtomicV3ExitPlan(pl.InnerExitPlan)
	if e != nil {
		t.Fatal(e)
	}
	outcome := mustDecodeRecoveryFixtureV3(f.r.ReceiptBytes)
	conservation := recoveryJSONV3(t, f.witness)
	var receipt OwnerFeeExitReceiptV1
	var w feeExitConservationV5
	if json.Unmarshal(outcome, &receipt) != nil || json.Unmarshal(conservation, &w) != nil {
		t.Fatal("original outcome or conservation shape")
	}
	p := StockFeeOrderedIndependentReviewPinV1{OriginalPolicy: policy, OriginalOwners: map[string]OwnerFeeSignerPinV1{}}
	p.Scope.OriginalLeaseSHA256 = f.pin.OriginalLeaseSHA256
	p.Scope.OriginalRecipientSigner = f.pin.OriginalRecipientSigner
	kindRoster := "exit-close"
	first := protectPinV1(51, "original-exit-first")
	p.OriginalOwners[a.First.OwnerID] = first
	var inner, outer []stockFeeOrderedPartyV1
	add := func(role, outerRole, id string, k OwnerFeeSignerPinV1, seed byte) {
		t.Helper()
		h := ownerModeDigestV3(k.Key)
		inner = append(inner, stockFeeOrderedPartyV1{role, id, k.Ref, h, protectSignV1(seed, "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", pl.InnerExitPlan)})
		outer = append(outer, stockFeeOrderedPartyV1{role, id, k.Ref, h, protectSignV1(seed, OwnerFeeExitDomainV1+outerRole+"\n", f.plan)})
	}
	q := stockFeeOrderedExitProofV1{ExternalOriginalAuthorityStillRequired: true, OriginalLeaseSHA256: p.Scope.OriginalLeaseSHA256}
	if kind == "CANCEL" {
		p.Scope.OriginalLeaseSHA256 = rnTestHash("retained original cancel lease")
		q.OriginalLeaseSHA256 = p.Scope.OriginalLeaseSHA256
		p.CancelOriginalTermsSigner = termsPolicy
		q.Terms = []stockFeeOrderedTermsProofV1{feeOrderedTermsProofFixtureV1(t, cancelTerms, termsPolicy, termsSeed)}
		add("OWNER", "first", a.First.OwnerID, first, 51)
		add("POLICY", "policy", "", policy, 52)
		kindRoster = "exit-cancel"
	} else {
		second := protectPinV1(53, "original-exit-second")
		clear := protectPinV1(54, "original-exit-clearing")
		match := protectPinV1(55, "original-exit-match")
		p.OriginalOwners[a.Second.OwnerID] = second
		p.OriginalClearing = map[string]OwnerFeeSignerPinV1{a.Clearing.OwnerID: clear}
		p.OriginalMatch = match
		add("LONG", "first", a.First.OwnerID, first, 51)
		add("SHORT", "second", a.Second.OwnerID, second, 53)
		add("POLICY", "policy", "", policy, 52)
		add("CLEARING", "clearing", a.Clearing.OwnerID, clear, 54)
		add("MATCH", "match", "", match, 55)
		ft := feeOrderedTermsProofFixtureV1(t, pl.FirstTerms, policy, 52)
		st := feeOrderedTermsProofFixtureV1(t, pl.SecondTerms, policy, 52)
		fh, sh := ownerModeDigestV3(ft.Signature), ownerModeDigestV3(st.Signature)
		q.FirstTermsSignatureSHA256, q.SecondTermsSignatureSHA256 = &fh, &sh
		q.Terms = []stockFeeOrderedTermsProofV1{ft, st}
		sort.Slice(q.Terms, func(i, j int) bool { return q.Terms[i].TermsSHA256 < q.Terms[j].TermsSHA256 })
		q.CurrentRecipientProofOriginal = mustDecodeRecoveryFixtureV3(*w.CurrentRecipientProofBytes)
		q.CurrentRecipientSignerRef, q.CurrentRecipientKeySHA256 = w.CurrentRecipientSignerRef, w.CurrentRecipientSignerKeySHA256
		q.CurrentRecipientSignature = mustDecodeRecoveryFixtureV3(*w.CurrentRecipientSignature)
	}
	q.InnerProofOriginal, q.ProofOriginal = recoveryJSONV3(t, inner), recoveryJSONV3(t, outer)
	r := StockFeeOrderedReviewV1{Actor: "FEE_EXIT", ItemRef: a.ActionRef, OuterPlanOriginal: f.plan, InnerPlanOriginal: pl.InnerExitPlan, OutcomeOriginal: outcome, ConservationOriginal: conservation, Effects: []stockFeeOrderedOriginalV1{{a.EffectID, kindRoster, "", ownerModeDigestV3(outcome), outcome}}, Postings: []stockFeeOrderedOriginalV1{}, OriginalProof: recoveryJSONV3(t, q)}
	facts := []stockFeeOrderedExitFactV1{}
	for j, x := range receipt.Legs {
		var l OwnerFeeExitLegReceiptV1
		if json.Unmarshal(x.OriginalBytes, &l) != nil || j >= len(w.Legs) {
			t.Fatal("original leg or fact missing")
		}
		fact := w.Legs[j]
		facts = append(facts, stockFeeOrderedExitFactV1{l.Role, "leg", x.OriginalSHA256, x.OriginalBytes, ownerModeDigestV3(fact), fact})
	}
	for j, x := range receipt.Postings {
		var posting OwnerFeeRecipientPostingV1
		if json.Unmarshal(x.OriginalBytes, &posting) != nil || j >= len(w.Postings) {
			t.Fatal("original posting or fact missing")
		}
		fact := w.Postings[j]
		r.Postings = append(r.Postings, stockFeeOrderedOriginalV1{a.EffectID, posting.Kind, posting.Role, x.OriginalSHA256, x.OriginalBytes})
		facts = append(facts, stockFeeOrderedExitFactV1{posting.Role, posting.Kind, x.OriginalSHA256, x.OriginalBytes, ownerModeDigestV3(fact), fact})
	}
	r.NativeFacts = recoveryJSONV3(t, facts)
	orig := NativePlanCheckpointV1{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: a.CheckpointRef, ReleaseRef: a.ReleaseRef, ReleaseEpoch: a.ReleaseEpoch, Symbol: a.Symbol, WriterID: a.WriterID, WriterGeneration: a.WriterGeneration, SourceSequence: a.SourceSequence, BookSequence: a.BookSequence, SourceSHA256: a.SourceSHA256, BookSHA256: a.BookSHA256, ObservedUnix: a.ObservedUnix - 1, ExpiresUnix: a.ExpiresUnix}
	return feeOrderedSealFixtureV1(t, r, p, recoveryJSONV3(t, f.source), mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), orig, 130)
}

func TestStockFeeOrderedIndependentExitReviewV1(t *testing.T) {
	for _, kind := range []string{"CANCEL", "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE", "FINAL_AFTER_TWO_PARTIALS"} {
		t.Run(kind, func(t *testing.T) {
			r, p, state, raw := feeOrderedExitFixtureV1(t, kind)
			if _, e := DecodeStockFeeOrderedReviewV1(raw, p.Scope, 130); e != nil {
				t.Fatal("exact retained exit response shape", e)
			}
			v, e := VerifyStockFeeOrderedIndependentReviewV1(raw, p, state, 130)
			if e != nil {
				t.Fatal("historical original authority independently verified", e)
			}
			if n, a, event, ok := v.NativeEventForReview(130); !ok || n != 1 || a != "FEE_EXIT" || !bytes.Equal(event, r.EventOriginal) {
				t.Fatal("original exit event review only")
			}
			var q stockFeeOrderedExitProofV1
			var outer []stockFeeOrderedPartyV1
			if json.Unmarshal(r.OriginalProof, &q) != nil || json.Unmarshal(q.ProofOriginal, &outer) != nil {
				t.Fatal("original proof roster")
			}
			if kind == "CANCEL" {
				q.Terms[0].Signature[0] ^= 1
			} else {
				outer[len(outer)-1].Signature[0] ^= 1
				q.ProofOriginal = recoveryJSONV3(t, outer)
			}
			r.OriginalProof = recoveryJSONV3(t, q)
			bad := recoveryJSONV3(t, r)
			p.RawReviewSHA256, p.OriginalProofSHA256 = ownerModeDigestV3(bad), ownerModeDigestV3(r.OriginalProof)
			if _, e := DecodeStockFeeOrderedReviewV1(bad, p.Scope, 130); e != nil {
				t.Fatal("matching raw original shapes alone should not be treated as proof", e)
			}
			if _, e := VerifyStockFeeOrderedIndependentReviewV1(bad, p, state, 130); e == nil {
				t.Fatal("forged original fee exit authority accepted")
			}
		})
	}
}
