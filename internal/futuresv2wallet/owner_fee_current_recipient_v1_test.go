package futuresv2wallet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"sort"
	"testing"
)

func TestOwnerFeeCurrentRecipientHeadsV1(t *testing.T) {
	f := feeMakeConservationFixtureV1(t)
	seed := sha256.Sum256([]byte("synthetic independent current recipient authority"))
	key := ed25519.NewKeyFromSeed(seed[:])
	pin := OwnerFeeSignerPinV1{"separate-current-recipient", key.Public().(ed25519.PublicKey)}
	lease := feeReceiptFixtureDigestV1("actual current lease fixture")
	build := func(p OwnerFeePlanV1, raw []byte) OwnerFeeCurrentRecipientProofV1 {
		i := f.inner
		roster, ok := feeOriginalRecipientRosterForPlanV1(p)
		if !ok {
			t.Fatal("roster")
		}
		v := OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: OwnerFeeLaneV1, SignerRef: pin.Ref, OuterPlanSHA256: ownerModeDigestV3(raw), InnerPlanSHA256: p.InnerPlanSHA256, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, LeaseSHA256: lease, CheckpointRef: i.CheckpointRef, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: i.ObservedUnix, ExpiresUnix: i.ExpiresUnix}
		for _, h := range f.heads {
			r := h.Recipient
			entry := OwnerFeeCurrentRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, CreditedRaw: h.CreditedRaw}
			for d := range roster[r.RecipientID].terms {
				entry.TermsSHA256s = append(entry.TermsSHA256s, d)
			}
			sort.Strings(entry.TermsSHA256s)
			v.Recipients = append(v.Recipients, entry)
		}
		sort.Slice(v.Recipients, func(a, b int) bool { return v.Recipients[a].RecipientID < v.Recipients[b].RecipientID })
		return v
	}
	sign := func(v OwnerFeeCurrentRecipientProofV1) ([]byte, []byte) {
		raw, e := EncodeOwnerFeeCurrentRecipientProofV1(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw, ed25519.Sign(key, append([]byte(OwnerFeeCurrentRecipientDomainV1), raw...))
	}
	v := build(f.plan, f.rawPlan)
	proof, sig := sign(v)
	verified, e := VerifyOwnerFeeCurrentRecipientProofV1(f.rawPlan, proof, sig, pin, lease, v.ObservedUnix)
	if e != nil {
		t.Fatal(e)
	}
	if !verified.VerifyConservation(f.legs, f.proofs, f.postings, f.postingPins, f.heads, f.tails) {
		t.Fatal("exact same-transaction actual heads rejected")
	}
	// A different original maker head is immutable, not repriced; current
	// separately signed posting head may advance without changing the economic allocation.
	changed := f.plan
	changed.Fills = append([]OwnerFeeFillV1(nil), changed.Fills...)
	maker := f.maker
	maker.Treasury.CustodyVersion = maker.Treasury.CustodyVersion + 1
	maker.Treasury.CustodySHA256 = feeReceiptFixtureDigestV1("historical different original treasury head")
	mr, e := EncodeOwnerFeeTermsV1(maker)
	if e != nil {
		t.Fatal(e)
	}
	changed.Fills[0].MakerTerms = mr
	changed.Fills[0].MakerTermsSHA256 = ownerModeDigestV3(mr)
	if _, e := EncodeOwnerFeePlanV1(changed); e == nil {
		t.Fatal("old strict V1 semantics weakened")
	}
	raw, e := EncodeOwnerFeeCurrentRecipientPlanProposalV1(changed)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeOwnerFeePlanV1(raw); e == nil {
		t.Fatal("legacy decode accepted distinct mutable original head")
	}
	// Independently witnessed later actual current head; both original stored
	// terms are older. The first exact fixture above covered same-version equality.
	f.heads = append([]OwnerFeeRecipientHeadV1(nil), f.heads...)
	for j := range f.heads {
		if f.heads[j].Recipient.RecipientID == maker.Treasury.RecipientID {
			f.heads[j].Recipient.CustodyVersion = 8
			f.heads[j].Recipient.CustodySHA256 = feeReceiptFixtureDigestV1("actual later treasury prehead")
		}
	}
	drift := build(changed, raw)
	proof, sig = sign(drift)
	if _, e := VerifyOwnerFeeCurrentRecipientProofV1(raw, proof, sig, pin, lease, drift.ObservedUnix); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifyOwnerFeeCurrentRecipientProofV1(raw, proof, sig, pin, feeReceiptFixtureDigestV1("wrong lease"), drift.ObservedUnix); e == nil {
		t.Fatal("wrong lease accepted")
	}
	if _, e := VerifyOwnerFeeCurrentRecipientProofV1(raw, proof, sig, pin, lease, drift.ExpiresUnix); e == nil {
		t.Fatal("expired independent current proof")
	}
	// A genuinely signed future original term cannot roll actual current
	// recipient revision backwards, even if immutable identity is unchanged.
	future := changed
	future.Fills = append([]OwnerFeeFillV1(nil), changed.Fills...)
	fm := maker
	fm.Treasury.CustodyVersion = 9
	fm.Treasury.CustodySHA256 = feeReceiptFixtureDigestV1("future original head")
	fb, _ := EncodeOwnerFeeTermsV1(fm)
	future.Fills[0].MakerTerms = fb
	future.Fills[0].MakerTermsSHA256 = ownerModeDigestV3(fb)
	futureRaw, e := EncodeOwnerFeeCurrentRecipientPlanProposalV1(future)
	if e != nil {
		t.Fatal(e)
	}
	fp := build(future, futureRaw)
	fr, fs := sign(fp)
	if _, e := VerifyOwnerFeeCurrentRecipientProofV1(futureRaw, fr, fs, pin, lease, fp.ObservedUnix); e == nil {
		t.Fatal("backwards current revision accepted")
	}
	same := build(changed, raw)
	for j := range same.Recipients {
		if same.Recipients[j].RecipientID == maker.Treasury.RecipientID {
			same.Recipients[j].CustodyVersion = maker.Treasury.CustodyVersion
			same.Recipients[j].CustodySHA256 = feeReceiptFixtureDigestV1("contradictory current digest at original revision")
		}
	}
	sr, ss := sign(same)
	if _, e := VerifyOwnerFeeCurrentRecipientProofV1(raw, sr, ss, pin, lease, same.ObservedUnix); e == nil {
		t.Fatal("same revision contradictory current digest accepted")
	}
	conflict := changed
	conflict.Fills = append([]OwnerFeeFillV1(nil), changed.Fills...)
	cm := maker
	cm.Treasury.CustodyVersion = f.taker.Treasury.CustodyVersion
	cm.Treasury.CustodySHA256 = feeReceiptFixtureDigestV1("contradictory original digest at same revision")
	cb, _ := EncodeOwnerFeeTermsV1(cm)
	conflict.Fills[0].MakerTerms = cb
	conflict.Fills[0].MakerTermsSHA256 = ownerModeDigestV3(cb)
	if _, e := EncodeOwnerFeeCurrentRecipientPlanProposalV1(conflict); e == nil {
		t.Fatal("conflicting original digest accepted")
	}

	for _, mut := range []func(*OwnerFeeCurrentRecipientProofV1){func(q *OwnerFeeCurrentRecipientProofV1) { q.Recipients[0].CustodyRef = "other-custody" }, func(q *OwnerFeeCurrentRecipientProofV1) {
		q.Recipients[0].ApprovalSHA256 = feeReceiptFixtureDigestV1("other authorization")
	}, func(q *OwnerFeeCurrentRecipientProofV1) {
		q.Recipients[0].TermsSHA256s = []string{feeReceiptFixtureDigestV1("other original terms")}
	}, func(q *OwnerFeeCurrentRecipientProofV1) {
		q.OuterPlanSHA256 = feeReceiptFixtureDigestV1("another outer plan")
	}} {
		q := build(changed, raw)
		mut(&q)
		pr, sg := sign(q)
		if _, e := VerifyOwnerFeeCurrentRecipientProofV1(raw, pr, sg, pin, lease, q.ObservedUnix); e == nil {
			t.Fatal("independently signed but incompatible current proof accepted")
		}
	}
}
