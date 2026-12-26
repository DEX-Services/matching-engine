package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"sort"
	"testing"
)

func v8FixtureSigner(n byte, ref string) (OwnerFeeSignerPinV1, ed25519.PrivateKey) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
	return OwnerFeeSignerPinV1{ref, k.Public().(ed25519.PublicKey)}, k
}
func v8FixtureSign(k ed25519.PrivateKey, domain string, b []byte) []byte {
	return ed25519.Sign(k, append([]byte(domain), b...))
}
func v8FixtureCP(t *testing.T, c bi2xFeePlanContextV1, k ed25519.PrivateKey) ([]byte, []byte) {
	t.Helper()
	cp := BI2XFeeCheckpointV8{8, BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1, c.checkpoint, c.release, c.epoch, c.symbol, c.writer, c.generation, c.sourceSeq, c.bookSeq, c.sourceHash, c.bookHash, c.observed, c.expires}
	b, e := json.Marshal(cp)
	if e != nil {
		t.Fatal(e)
	}
	return b, v8FixtureSign(k, BI2XFeeCheckpointDomainV8, b)
}
func TestBI2XFeeNativeV8MarkFreeCancellationTranscript(t *testing.T) {
	f := newBI2XExitRecoveryFixtureV1(t, "CANCEL")
	m, e := DecodeBI2XAtomicExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	d := AtomicV3ExitPlan(m.Plan)
	p := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), CancelOriginalTermsSHA256: modeFixtureHashV3("a"), CancelOpeningFeeRaw: 1000}
	raw, e := EncodeBI2XFeeExitPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	pol, pk := v8FixtureSigner(11, "fee-policy")
	owner, ok := v8FixtureSigner(12, "owner")
	cp, ck := v8FixtureSigner(13, "v8-checkpoint")
	c := bi2xFeePlanContextV1{purpose: "CANCEL", innerSHA: p.InnerExitPlanSHA256, release: d.ReleaseRef, symbol: d.Symbol, writer: d.WriterID, checkpoint: d.CheckpointRef, sourceHash: d.SourceSHA256, bookHash: d.BookSHA256, epoch: d.ReleaseEpoch, generation: d.WriterGeneration, sourceSeq: d.SourceSequence, bookSeq: d.BookSequence, observed: d.ObservedUnix, expires: d.ExpiresUnix}
	b, s := v8FixtureCP(t, c, ck)
	proof := BI2XFeeNativeProofV8{Exit: &OwnerFeeExitProofV1{FirstSignature: v8FixtureSign(ok, BI2XFeeExitDomainV1+"first\n", raw), PolicySignature: v8FixtureSign(pk, BI2XFeeExitDomainV1+"policy\n", raw)}, CheckpointBytes: b, CheckpointSignature: s}
	pins := BI2XFeeNativePinsV8{Policy: pol, Checkpoint: cp, Owners: map[string]OwnerFeeSignerPinV1{d.First.OwnerID: owner}}
	got, e := VerifyBI2XFeeNativeProofV8(raw, proof, pins, modeFixtureHashV3("e"), "CANCEL", d.ObservedUnix*1000)
	if e != nil {
		t.Fatal(e)
	}
	var q bi2xFeeNativeTranscriptV8
	if json.Unmarshal(got, &q) != nil || q.Kind != "CANCEL" || q.Mark != nil || q.Recipient != nil || len(q.Consents) != 0 || q.Checkpoint.ManifestSHA256 != ownerModeDigestV3(b) || q.Owner.SignatureSHA256 != ownerModeDigestV3(proof.Exit.FirstSignature) {
		t.Fatalf("transcript mismatch: %s", got)
	}
	wrong := pins
	wrong.Checkpoint = pol
	if _, e = VerifyBI2XFeeNativeProofV8(raw, proof, wrong, modeFixtureHashV3("e"), "CANCEL", d.ObservedUnix*1000); e == nil {
		t.Fatal("overlapping role")
	}
	bad := proof
	bad.ReaderLeaseBytes = []byte{}
	if _, e = VerifyBI2XFeeNativeProofV8(raw, bad, pins, modeFixtureHashV3("e"), "CANCEL", d.ObservedUnix*1000); e == nil {
		t.Fatal("cancel must not include mark lease")
	}
	if _, e = VerifyBI2XFeeNativeProofV8(raw, proof, pins, modeFixtureHashV3("e"), "CANCEL", d.ExpiresUnix*1000); e == nil {
		t.Fatal("expired cancel")
	}
}
func v8FixtureNativeOpening(t *testing.T, market, fill bool, originalHeads ...[]byte) (BI2XAtomicPlanV1, []byte, BI2XFeeNativeProofV8, BI2XFeeNativePinsV8, string) {
	t.Helper()
	m, _, markPub := bi2xFixtureMarkedPlan(t)
	p := &m.Plan
	if len(originalHeads) != 0 {
		if len(originalHeads) != 2 {
			t.Fatal("expected both original current source and Book")
		}
		var source bi2xFeeNativeSourceV8
		var book bi2xFeeNativeBookV8
		if !rnDecodeV1(originalHeads[0], &source, bi2xFeeSourceMaxV8) || !rnDecodeV1(originalHeads[1], &book, bi2xFeeBookMaxV8) {
			t.Fatal("exact synthetic native source and Book")
		}
		p.CheckpointSequence, p.BookSequence = source.SourceSequence, book.BookSequence
		p.SourceHeadSHA256, p.BookHeadSHA256 = ownerModeDigestV3(originalHeads[0]), ownerModeDigestV3(originalHeads[1])
		m.Mark.SourceSequence, m.Mark.BookSequence = p.CheckpointSequence, p.BookSequence
		m.Mark.SourceHeadSHA256, m.Mark.BookHeadSHA256 = p.SourceHeadSHA256, p.BookHeadSHA256
		b, err := BI2XAtomicMarkSignBytesV1(m.Mark)
		if err != nil {
			t.Fatal(err)
		}
		_, key := v8FixtureSigner('m', m.Mark.MarkSignerRef)
		m.MarkSHA256, m.MarkSignature = ownerModeDigestV3(b), ed25519.Sign(key, b)
	}
	p.Intent.QtyRaw = 200000000
	p.Intent.LimitPriceRaw = 10000000000
	p.Intent.MaxPriceRaw = 10000000000
	if market {
		p.Intent.OrderType = "MARKET"
		p.Intent.MarketWorstPriceRaw = p.Intent.MaxPriceRaw
		p.Intent.LimitPriceRaw = 0
	}
	if fill {
		p.MatchableQtyRaw = 100000000
		p.Fills[0].MakerAvailableQtyRaw = 100000000
		p.Fills[0].QtyRaw = 100000000
		p.Fills[0].PriceRaw = 10000000000
	} else {
		p.MatchableQtyRaw = 0
		p.Fills = []OwnerModeFillV3{}
	}
	bindBI2XIntent(t, &m)
	inner, e := EncodeBI2XAtomicPlanV1(m)
	if e != nil {
		t.Fatal(e)
	}
	taker := bi2xFeeFixtureTerms(t, *p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	r, _ := taker.OpeningFeeReserve(p.Intent.QtyRaw, p.Intent.MaxPriceRaw)
	tb, e := EncodeBI2XFeeTermsV1(taker)
	if e != nil {
		t.Fatal(e)
	}
	o := BI2XFeeOpeningPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tb, TakerTermsSHA256: ownerModeDigestV3(tb), OpeningFeeReserveRaw: r, Fills: []OwnerFeeFillV1{}}
	var mb []byte
	if fill {
		maker := bi2xFeeFixtureTerms(t, *p, p.Fills[0].MakerOwnerID, "maker-policy", p.Fills[0].MakerPolicySHA256)
		ma, _ := maker.Allocation("MAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
		ta, _ := taker.Allocation("TAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
		mb, e = EncodeBI2XFeeTermsV1(maker)
		if e != nil {
			t.Fatal(e)
		}
		o.Fills = append(o.Fills, OwnerFeeFillV1{p.Fills[0].Effect.EffectID, mb, ownerModeDigestV3(mb), ma, ta})
	}
	raw, e := EncodeBI2XFeeOpeningPlanV1(o)
	if e != nil {
		t.Fatal(e)
	}
	policy, pk := v8FixtureSigner(21, "fee-policy")
	owner, ok := v8FixtureSigner(22, "owner")
	makerPin, mk := v8FixtureSigner(23, "maker")
	cp, ck := v8FixtureSigner(24, "v8-checkpoint")
	issuer, ik := v8FixtureSigner(25, "reader-issuer")
	recipient, rk := v8FixtureSigner(26, "fee-recipient")
	proof := BI2XFeeNativeProofV8{Opening: &OwnerFeePlanProofV1{PolicySignature: v8FixtureSign(pk, BI2XFeeOpeningDomainV1, raw), OwnerSignature: v8FixtureSign(ok, BI2XFeeOwnerDomainV1, raw), TakerTermsSignature: v8FixtureSign(pk, BI2XFeeTermsDomainV1, tb)}}
	owners := map[string]OwnerFeeSignerPinV1{p.Intent.OwnerID: owner}
	if fill {
		f := p.Fills[0]
		owners[f.MakerOwnerID] = makerPin
		proof.Opening.Makers = []OwnerFeeMakerProofV1{{EffectID: f.Effect.EffectID, TermsSignature: v8FixtureSign(pk, BI2XFeeTermsDomainV1, mb), ConsentSignature: v8FixtureSign(mk, BI2XFeeMakerDomainV1+f.Effect.EffectID+"\n", raw)}}
	}
	c, yes := bi2xFeeContextV1(raw, "OPEN")
	if !yes {
		t.Fatal("context")
	}
	proof.CheckpointBytes, proof.CheckpointSignature = v8FixtureCP(t, c, ck)
	claim := bi2xFeeReaderLeaseClaimsV8{1, "BI2X_MARK_READER", m.Mark.HostRef, m.Mark.ReleaseRef, m.Mark.ReaderPolicySHA256, m.Mark.ReaderLeaseGeneration, m.Mark.ReaderLeaseStartMillis, m.Mark.ReaderLeaseEndMillis, "active"}
	cb, _ := json.Marshal(claim)
	proof.ReaderLeaseBytes, _ = json.Marshal(bi2xFeeReaderLeaseEnvelopeV8{cb, v8FixtureSign(ik, "BITDX_BI2X_STANDING_MARK_LEASE_V1\n", cb)})
	lease := modeFixtureHashV3("e")
	roster, yes := bi2xFeeOriginalRosterV1(c.terms)
	if !yes {
		t.Fatal("roster")
	}
	ids := []string{}
	for id := range roster {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rc := BI2XFeeCurrentRecipientProofV1{Version: 1, Lane: BI2XFeeLaneV1, Purpose: "OPEN", SignerRef: recipient.Ref, OuterPlanSHA256: ownerModeDigestV3(raw), InnerPlanSHA256: c.innerSHA, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, LeaseSHA256: lease, CheckpointRef: c.checkpoint, SourceSequence: c.sourceSeq, BookSequence: c.bookSeq, SourceSHA256: c.sourceHash, BookSHA256: c.bookHash, ObservedUnix: c.observed, ExpiresUnix: c.expires, Recipients: []OwnerFeeCurrentRecipientV1{}}
	for _, id := range ids {
		v := roster[id]
		x := v.recipient
		terms := []string{}
		for h := range v.terms {
			terms = append(terms, h)
		}
		sort.Strings(terms)
		rc.Recipients = append(rc.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: x.RecipientID, CustodyRef: x.CustodyRef, ApprovalRef: x.ApprovalRef, ApprovalSHA256: x.ApprovalSHA256, CustodyVersion: x.CustodyVersion + 1, CustodySHA256: modeFixtureHashV3("c"), CreditedRaw: "100", TermsSHA256s: terms})
	}
	proof.RecipientBytes, e = EncodeBI2XFeeCurrentRecipientProofV1(rc)
	if e != nil {
		t.Fatal(e)
	}
	proof.RecipientSignature = v8FixtureSign(rk, BI2XFeeCurrentRecipientsDomainV1, proof.RecipientBytes)
	pins := BI2XFeeNativePinsV8{Policy: policy, Checkpoint: cp, Mark: OwnerFeeSignerPinV1{m.Mark.MarkSignerRef, markPub}, ReaderIssuer: issuer, Recipients: recipient, Owners: owners, HostRef: m.Mark.HostRef, ReaderPolicySHA256: m.Mark.ReaderPolicySHA256}
	return m, raw, proof, pins, lease
}

func TestBI2XFeeNativeV8MarkedOpeningTranscript(t *testing.T) {
	m, raw, proof, pins, lease := v8FixtureNativeOpening(t, false, true)
	p := m.Plan
	got, e := VerifyBI2XFeeNativeProofV8(raw, proof, pins, lease, "OPEN", m.Mark.ReadAtMillis)
	if e != nil {
		t.Fatal(e)
	}
	var q bi2xFeeNativeTranscriptV8
	if json.Unmarshal(got, &q) != nil || q.Mark == nil || q.Mark.MessageSHA256 != m.MarkSHA256 || q.Recipient == nil || len(q.Consents) != 1 || q.Consents[0].EffectID != p.Fills[0].Effect.EffectID || q.Consents[0].MessageSHA256 != ownerModeDigestV3(append([]byte(BI2XFeeMakerDomainV1+p.Fills[0].Effect.EffectID+"\n"), raw...)) {
		t.Fatal("exact native transcript")
	}
	if _, e = VerifyBI2XFeeNativeProofV8(raw, proof, pins, modeFixtureHashV3("f"), "OPEN", m.Mark.ReadAtMillis); e == nil {
		t.Fatal("wrong writer lease")
	}
	bad := proof
	bad.ReaderLeaseBytes = bytes.Clone(proof.ReaderLeaseBytes)
	bad.ReaderLeaseBytes[len(bad.ReaderLeaseBytes)/2] ^= 1
	if _, e = VerifyBI2XFeeNativeProofV8(raw, bad, pins, lease, "OPEN", m.Mark.ReadAtMillis); e == nil {
		t.Fatal("modified standing reader")
	}
	if _, e = VerifyBI2XFeeNativeProofV8(raw, proof, pins, lease, "OPEN", m.Mark.ExpiresMillis); e == nil {
		t.Fatal("expired mark")
	}
}

// Actual paired close requires independent second owner, match and clearing
// signatures in addition to current checkpoint/mark/recipient.
func TestBI2XFeeNativeV8MarkedPairedCloseTranscript(t *testing.T) {
	f := newBI2XExitRecoveryFixtureV1(t, "PARTIAL_PAIRED_CLOSE")
	m, e := DecodeBI2XAtomicExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	d := AtomicV3ExitPlan(m.Plan)
	a, b := BI2XFeeTermsV1(feeExitTermsFixtureV1(d, d.First)), BI2XFeeTermsV1(feeExitTermsFixtureV1(d, *d.Second))
	for _, x := range []*BI2XFeeTermsV1{&a, &b} {
		x.Lane = BI2XFeeLaneV1
		x.Symbol = bi2xAtomicSymbol
		x.ObservedUnix = d.ObservedUnix - 1
		x.ExpiresUnix = d.ExpiresUnix + 1
	}
	fa, sa, ok := ComputeBI2XFeeExitAllocationsV1(m, a, b)
	if !ok {
		t.Fatal("fee allocations")
	}
	at, e := EncodeBI2XFeeTermsV1(a)
	if e != nil {
		t.Fatal(e)
	}
	bt, e := EncodeBI2XFeeTermsV1(b)
	if e != nil {
		t.Fatal(e)
	}
	outer := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), FirstTerms: at, SecondTerms: bt, FirstTermsSHA256: ownerModeDigestV3(at), SecondTermsSHA256: ownerModeDigestV3(bt), FirstAllocation: &fa, SecondAllocation: &sa}
	raw, e := EncodeBI2XFeeExitPlanV1(outer)
	if e != nil {
		t.Fatal(e)
	}
	pp, pk := v8FixtureSigner(31, "fee-policy")
	first, fk := v8FixtureSigner(32, "first-owner")
	second, sk := v8FixtureSigner(33, "second-owner")
	clear, cl := v8FixtureSigner(34, "clearing")
	match, mk := v8FixtureSigner(35, "match")
	cp, ck := v8FixtureSigner(36, "v8-checkpoint")
	reader, rk := v8FixtureSigner(37, "reader-issuer")
	recipient, rcKey := v8FixtureSigner(38, "recipient")
	proof := BI2XFeeNativeProofV8{Exit: &OwnerFeeExitProofV1{FirstSignature: v8FixtureSign(fk, BI2XFeeExitDomainV1+"first\n", raw), SecondSignature: v8FixtureSign(sk, BI2XFeeExitDomainV1+"second\n", raw), PolicySignature: v8FixtureSign(pk, BI2XFeeExitDomainV1+"policy\n", raw), ClearingSignature: v8FixtureSign(cl, BI2XFeeExitDomainV1+"clearing\n", raw), MatchSignature: v8FixtureSign(mk, BI2XFeeExitDomainV1+"match\n", raw), FirstTermsSignature: v8FixtureSign(pk, BI2XFeeTermsDomainV1, at), SecondTermsSignature: v8FixtureSign(pk, BI2XFeeTermsDomainV1, bt)}}
	c, ok := bi2xFeeContextV1(raw, "CLOSE")
	if !ok {
		t.Fatal("context")
	}
	proof.CheckpointBytes, proof.CheckpointSignature = v8FixtureCP(t, c, ck)
	claim := bi2xFeeReaderLeaseClaimsV8{1, "BI2X_MARK_READER", m.Mark.HostRef, m.Mark.ReleaseRef, m.Mark.ReaderPolicySHA256, m.Mark.ReaderLeaseGeneration, m.Mark.ReaderLeaseStartMillis, m.Mark.ReaderLeaseEndMillis, "active"}
	cb, _ := json.Marshal(claim)
	proof.ReaderLeaseBytes, _ = json.Marshal(bi2xFeeReaderLeaseEnvelopeV8{cb, v8FixtureSign(rk, "BITDX_BI2X_STANDING_MARK_LEASE_V1\n", cb)})
	lease := modeFixtureHashV3("e")
	roster, ok := bi2xFeeOriginalRosterV1(c.terms)
	if !ok {
		t.Fatal("roster")
	}
	ids := []string{}
	for id := range roster {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rc := BI2XFeeCurrentRecipientProofV1{Version: 1, Lane: BI2XFeeLaneV1, Purpose: "CLOSE", SignerRef: recipient.Ref, OuterPlanSHA256: ownerModeDigestV3(raw), InnerPlanSHA256: c.innerSHA, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, LeaseSHA256: lease, CheckpointRef: c.checkpoint, SourceSequence: c.sourceSeq, BookSequence: c.bookSeq, SourceSHA256: c.sourceHash, BookSHA256: c.bookHash, ObservedUnix: c.observed, ExpiresUnix: c.expires, Recipients: []OwnerFeeCurrentRecipientV1{}}
	for _, id := range ids {
		v := roster[id]
		x := v.recipient
		terms := []string{}
		for h := range v.terms {
			terms = append(terms, h)
		}
		sort.Strings(terms)
		rc.Recipients = append(rc.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: x.RecipientID, CustodyRef: x.CustodyRef, ApprovalRef: x.ApprovalRef, ApprovalSHA256: x.ApprovalSHA256, CustodyVersion: x.CustodyVersion + 1, CustodySHA256: modeFixtureHashV3("c"), CreditedRaw: "100", TermsSHA256s: terms})
	}
	proof.RecipientBytes, e = EncodeBI2XFeeCurrentRecipientProofV1(rc)
	if e != nil {
		t.Fatal(e)
	}
	proof.RecipientSignature = v8FixtureSign(rcKey, BI2XFeeCurrentRecipientsDomainV1, proof.RecipientBytes)
	pins := BI2XFeeNativePinsV8{Policy: pp, Checkpoint: cp, Mark: OwnerFeeSignerPinV1{m.Mark.MarkSignerRef, f.pin.OriginalMarkSigner}, ReaderIssuer: reader, Recipients: recipient, Match: match, Clearing: map[string]OwnerFeeSignerPinV1{d.Clearing.OwnerID: clear}, Owners: map[string]OwnerFeeSignerPinV1{d.First.OwnerID: first, d.Second.OwnerID: second}, HostRef: m.Mark.HostRef, ReaderPolicySHA256: m.Mark.ReaderPolicySHA256}
	got, e := VerifyBI2XFeeNativeProofV8(raw, proof, pins, lease, "CLOSE", m.Mark.ReadAtMillis)
	if e != nil {
		t.Fatal(e)
	}
	var q bi2xFeeNativeTranscriptV8
	if json.Unmarshal(got, &q) != nil || q.Kind != "CLOSE" || len(q.Consents) != 3 || q.Consents[0].Role != "second" || q.Consents[1].Role != "clearing" || q.Consents[2].Role != "match" || q.FirstTermsSignatureSHA256 != ownerModeDigestV3(proof.Exit.FirstTermsSignature) {
		t.Fatal("distinct close transcript")
	}
	bad := pins
	bad.Match = clear
	if _, e = VerifyBI2XFeeNativeProofV8(raw, proof, bad, lease, "CLOSE", m.Mark.ReadAtMillis); e == nil {
		t.Fatal("clearing cannot also match")
	}
}
