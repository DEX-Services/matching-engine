package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"sort"
	"testing"
)

func bi2xFeeFixtureTerms(t *testing.T, p OwnerModePlanV3, owner, ref, digest string) BI2XFeeTermsV1 {
	x := BI2XFeeTermsV1(feeTermsFixtureV1(p, owner, ref, digest))
	x.Lane = BI2XFeeLaneV1
	x.Symbol = bi2xAtomicSymbol
	x.ObservedUnix = p.ObservedUnix - 1
	x.ExpiresUnix = p.ExpiresUnix + 1
	if !x.Validate() {
		t.Fatal("BI2X fixture terms")
	}
	return x
}
func TestBI2XFeeMarkedOpeningAndCurrentRecipientV1(t *testing.T) {
	m, _, _ := bi2xFixtureMarkedPlan(t)
	p := &m.Plan
	p.Intent.QtyRaw = 200000000
	p.Intent.LimitPriceRaw = 10000000000
	p.Intent.MaxPriceRaw = 10000000000
	p.MatchableQtyRaw = 100000000
	p.Fills[0].MakerAvailableQtyRaw = 100000000
	p.Fills[0].QtyRaw = 100000000
	p.Fills[0].PriceRaw = 10000000000
	bindBI2XIntent(t, &m)
	inner, e := EncodeBI2XAtomicPlanV1(m)
	if e != nil {
		t.Fatal(e)
	}
	taker := bi2xFeeFixtureTerms(t, *p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	maker := bi2xFeeFixtureTerms(t, *p, p.Fills[0].MakerOwnerID, "maker-policy", p.Fills[0].MakerPolicySHA256)
	r, ok := taker.OpeningFeeReserve(p.Intent.QtyRaw, p.Intent.MaxPriceRaw)
	if !ok || r != 90000 {
		t.Fatal(r)
	}
	a, ok := maker.Allocation("MAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	if !ok || a.FeeRaw != 22500 || a.ReferralRaw != 7499 || a.TreasuryRaw != 15001 {
		t.Fatal(a)
	}
	b, ok := taker.Allocation("TAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	if !ok || b.FeeRaw != 45000 {
		t.Fatal(b)
	}
	tb, e := EncodeBI2XFeeTermsV1(taker)
	if e != nil {
		t.Fatal(e)
	}
	mb, e := EncodeBI2XFeeTermsV1(maker)
	if e != nil {
		t.Fatal(e)
	}
	o := BI2XFeeOpeningPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tb, TakerTermsSHA256: ownerModeDigestV3(tb), OpeningFeeReserveRaw: r, Fills: []OwnerFeeFillV1{{p.Fills[0].Effect.EffectID, mb, ownerModeDigestV3(mb), a, b}}}
	raw, e := EncodeBI2XFeeOpeningPlanV1(o)
	if e != nil {
		t.Fatal(e)
	}
	policyKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	makerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	policyPin := OwnerFeeSignerPinV1{"bi2x-fee-policy", policyKey.Public().(ed25519.PublicKey)}
	owners := map[string]OwnerFeeSignerPinV1{p.Intent.OwnerID: {"bi2x-fee-owner", ownerKey.Public().(ed25519.PublicKey)}, p.Fills[0].MakerOwnerID: {"bi2x-fee-maker", makerKey.Public().(ed25519.PublicKey)}}
	proof := OwnerFeePlanProofV1{PolicySignature: sign(policyKey, BI2XFeeOpeningDomainV1, raw), OwnerSignature: sign(ownerKey, BI2XFeeOwnerDomainV1, raw), TakerTermsSignature: sign(policyKey, BI2XFeeTermsDomainV1, tb), Makers: []OwnerFeeMakerProofV1{{EffectID: p.Fills[0].Effect.EffectID, TermsSignature: sign(policyKey, BI2XFeeTermsDomainV1, mb), ConsentSignature: sign(makerKey, BI2XFeeMakerDomainV1+p.Fills[0].Effect.EffectID+"\n", raw)}}}
	if !VerifyBI2XFeeOpeningProofV1(raw, proof, policyPin, owners, p.ObservedUnix) {
		t.Fatal("exact independent fee opening signatures")
	}
	wrong := owners[p.Fills[0].MakerOwnerID]
	owners[p.Fills[0].MakerOwnerID] = owners[p.Intent.OwnerID]
	if VerifyBI2XFeeOpeningProofV1(raw, proof, policyPin, owners, p.ObservedUnix) {
		t.Fatal("same signer reused")
	}
	owners[p.Fills[0].MakerOwnerID] = wrong
	if _, e := DecodeOwnerFeePlanV1(raw); e == nil {
		t.Fatal("stock codec widened")
	}
	if _, e := DecodeOwnerFeeTermsV1(tb); e == nil {
		t.Fatal("stock terms widened")
	}
	bad := o
	bad.OpeningFeeReserveRaw--
	if bad.Validate() {
		t.Fatal("one atom short reserve")
	}
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	pin := OwnerFeeSignerPinV1{"bi2x-current-fee-signer", k.Public().(ed25519.PublicKey)}
	c, ok := bi2xFeeContextV1(raw, "OPEN")
	if !ok {
		t.Fatal("context")
	}
	roster, ok := bi2xFeeOriginalRosterV1(c.terms)
	if !ok {
		t.Fatal("roster")
	}
	ids := []string{}
	for id := range roster {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	q := BI2XFeeCurrentRecipientProofV1{Version: 1, Lane: BI2XFeeLaneV1, Purpose: "OPEN", SignerRef: pin.Ref, OuterPlanSHA256: ownerModeDigestV3(raw), InnerPlanSHA256: c.innerSHA, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, LeaseSHA256: modeFixtureHashV3("e"), CheckpointRef: c.checkpoint, SourceSequence: c.sourceSeq, BookSequence: c.bookSeq, SourceSHA256: c.sourceHash, BookSHA256: c.bookHash, ObservedUnix: c.observed, ExpiresUnix: c.expires, Recipients: []OwnerFeeCurrentRecipientV1{}}
	for _, id := range ids {
		v := roster[id]
		x := v.recipient
		terms := []string{}
		for h := range v.terms {
			terms = append(terms, h)
		}
		sort.Strings(terms)
		q.Recipients = append(q.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: x.RecipientID, CustodyRef: x.CustodyRef, ApprovalRef: x.ApprovalRef, ApprovalSHA256: x.ApprovalSHA256, CustodyVersion: x.CustodyVersion + 1, CustodySHA256: modeFixtureHashV3("c"), CreditedRaw: "100", TermsSHA256s: terms})
	}
	verify := func(x BI2XFeeCurrentRecipientProofV1, lease string) error {
		b, e := EncodeBI2XFeeCurrentRecipientProofV1(x)
		if e != nil {
			return e
		}
		sig := ed25519.Sign(k, append([]byte(BI2XFeeCurrentRecipientsDomainV1), b...))
		_, e = VerifyBI2XFeeCurrentRecipientsV1(raw, b, sig, pin, lease, "OPEN", c.observed)
		return e
	}
	if e = verify(q, q.LeaseSHA256); e != nil {
		t.Fatal(e)
	}
	if e = verify(q, modeFixtureHashV3("f")); e == nil {
		t.Fatal("wrong lease")
	}
	q.Recipients[0].CustodyVersion = 1
	q.Recipients[0].CustodySHA256 = modeFixtureHashV3("f")
	if e = verify(q, q.LeaseSHA256); e == nil {
		t.Fatal("contradictory original custody")
	}
}
func TestBI2XFeeMarkedExitAndCancelV1(t *testing.T) {
	for _, kind := range []string{"CANCEL", "WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE", "FINAL_AFTER_TWO_PARTIALS"} {
		f := newBI2XExitRecoveryFixtureV1(t, kind)
		m, e := DecodeBI2XAtomicExitPlanV1(f.plan)
		if e != nil {
			t.Fatal(e)
		}
		p := AtomicV3ExitPlan(m.Plan)
		o := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan)}
		if kind == "CANCEL" {
			o.CancelOriginalTermsSHA256 = modeFixtureHashV3("a")
			o.CancelOpeningFeeRaw = 1000
			if m.Mark != nil {
				t.Fatal("cancel price dependence")
			}
		} else {
			as := feeExitTermsFixtureV1(p, p.First)
			bs := feeExitTermsFixtureV1(p, *p.Second)
			a, b := BI2XFeeTermsV1(as), BI2XFeeTermsV1(bs)
			a.Lane = BI2XFeeLaneV1
			b.Lane = BI2XFeeLaneV1
			a.Symbol = bi2xAtomicSymbol
			b.Symbol = bi2xAtomicSymbol
			a.ObservedUnix = p.ObservedUnix - 1
			b.ObservedUnix = a.ObservedUnix
			a.ExpiresUnix = p.ExpiresUnix + 1
			b.ExpiresUnix = a.ExpiresUnix
			fa, sa, ok := ComputeBI2XFeeExitAllocationsV1(m, a, b)
			if !ok {
				t.Fatal(kind)
			}
			if kind == "FINAL_AFTER_TWO_PARTIALS" && fa.EntryNotionalRaw != 100000001 {
				t.Fatal("final carry")
			}
			aa, e := EncodeBI2XFeeTermsV1(a)
			if e != nil {
				t.Fatal(e)
			}
			bb, e := EncodeBI2XFeeTermsV1(b)
			if e != nil {
				t.Fatal(e)
			}
			o.FirstTerms = aa
			o.SecondTerms = bb
			o.FirstTermsSHA256 = ownerModeDigestV3(aa)
			o.SecondTermsSHA256 = ownerModeDigestV3(bb)
			o.FirstAllocation = &fa
			o.SecondAllocation = &sa
		}
		raw, e := EncodeBI2XFeeExitPlanV1(o)
		if e != nil {
			t.Fatal(kind, e)
		}
		if kind == "CANCEL" {
			pk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
			ok := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
			pins := OwnerFeeExitPinsV1{Policy: OwnerFeeSignerPinV1{"bi2x-exit-policy", pk.Public().(ed25519.PublicKey)}, Owners: map[string]OwnerFeeSignerPinV1{p.First.OwnerID: {"bi2x-exit-owner", ok.Public().(ed25519.PublicKey)}}}
			proof := OwnerFeeExitProofV1{FirstSignature: ed25519.Sign(ok, append([]byte(BI2XFeeExitDomainV1+"first\n"), raw...)), PolicySignature: ed25519.Sign(pk, append([]byte(BI2XFeeExitDomainV1+"policy\n"), raw...))}
			if !VerifyBI2XFeeExitProofV1(raw, proof, pins, p.ObservedUnix) {
				t.Fatal("exact independent cancel signatures")
			}
			pins.Owners[p.First.OwnerID] = pins.Policy
			if VerifyBI2XFeeExitProofV1(raw, proof, pins, p.ObservedUnix) {
				t.Fatal("same signer cancel proof")
			}
		}
		if _, e := DecodeOwnerFeeExitPlanV1(raw); e == nil {
			t.Fatal("stock exit widened")
		}
		if kind == "CANCEL" {
			bad := o
			bad.FirstTerms = []byte{}
			if bad.Validate() {
				t.Fatal("cancel fee charge proof")
			}
		}
	}
}
