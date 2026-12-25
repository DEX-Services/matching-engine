package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

// Synthetic raw boundary only: these are not authoritative source images,
// signers, current credentials, or actual native receipts.
func TestBI2XFeeNativeReadV8ExactCurrentScopeAndOriginalBytes(t *testing.T) {
	m, _, _ := bi2xFixtureMarkedPlan(t)
	p := &m.Plan
	preS, preB := []byte(`{"synthetic":"pre-source"}`), []byte(`{"synthetic":"pre-book"}`)
	postS, postB := []byte(`{"synthetic":"post-source"}`), []byte(`{"synthetic":"post-book"}`)
	p.SourceHeadSHA256 = ownerModeDigestV3(preS)
	p.BookHeadSHA256 = ownerModeDigestV3(preB)
	m.Mark.SourceHeadSHA256 = p.SourceHeadSHA256
	m.Mark.BookHeadSHA256 = p.BookHeadSHA256
	msg, e := BI2XAtomicMarkSignBytesV1(m.Mark)
	if e != nil {
		t.Fatal(e)
	}
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte("m"), 32))
	m.MarkSHA256 = ownerModeDigestV3(msg)
	m.MarkSignature = ed25519.Sign(k, msg)
	p.Intent.TimeInForce = "FOK"
	p.RefusalReason = "FOK_UNFILLABLE"
	p.Reserve = nil
	p.Remainder = nil
	p.Fills = []OwnerModeFillV3{}
	bindBI2XIntent(t, &m)
	inner, e := EncodeBI2XAtomicPlanV1(m)
	if e != nil {
		t.Fatal(e)
	}
	term := bi2xFeeFixtureTerms(t, *p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	tb, e := EncodeBI2XFeeTermsV1(term)
	if e != nil {
		t.Fatal(e)
	}
	plan := BI2XFeeOpeningPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tb, TakerTermsSHA256: ownerModeDigestV3(tb), Fills: []OwnerFeeFillV1{}}
	raw, e := EncodeBI2XFeeOpeningPlanV1(plan)
	if e != nil {
		t.Fatal(e)
	}
	c, ok := bi2xFeeContextV1(raw, "OPEN")
	if !ok {
		t.Fatal("scope")
	}
	o := v8ResultTest(c, raw, p.PlanRef, "OPEN", p.Intent.QtyRaw, 0, 0, 0, p.RefusalReason)
	ob := v8RawTest(t, o)
	ev := BI2XFeeNativeEventV8{Version: 8, Lane: BI2XFeeLaneV1, Kind: "OPEN", ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, DispatchNo: 1, OuterPlanSHA256: o.OuterPlanSHA256, OutcomeSHA256: ownerModeDigestV3(ob), WriterID: c.writer, WriterGeneration: c.generation}
	eb := v8RawTest(t, ev)
	recipientBytes := []byte(`{"synthetic":"unverified original recipient proof"}`)
	recipientSig := bytes.Repeat([]byte{1}, 64)
	proof := bi2xFeeNativeTranscriptV8{Version: 8, Lane: BI2XFeeLaneV1, Kind: "OPEN", OuterPlanSHA256: o.OuterPlanSHA256, InnerPlanSHA256: c.innerSHA, Owner: bi2xFeeNativeSignerTranscriptV8{"owner", modeFixtureHashV3("a"), modeFixtureHashV3("b")}, Policy: bi2xFeeNativeSignerTranscriptV8{"policy", modeFixtureHashV3("c"), modeFixtureHashV3("d")}, Checkpoint: bi2xFeeNativeCheckpointTranscriptV8{bi2xFeeNativeSignerTranscriptV8{"cp", modeFixtureHashV3("e"), modeFixtureHashV3("f")}, modeFixtureHashV3("a")}, Mark: &bi2xFeeNativeMarkTranscriptV8{MessageSHA256: m.MarkSHA256}, Recipient: &bi2xFeeNativeCheckpointTranscriptV8{bi2xFeeNativeSignerTranscriptV8{"r", modeFixtureHashV3("b"), ownerModeDigestV3(recipientSig)}, ownerModeDigestV3(recipientBytes)}, Consents: []bi2xFeeNativeConsentTranscriptV8{}}
	pb := v8RawTest(t, proof)
	r := BI2XFeeNativeReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, OuterPlanSHA256: o.OuterPlanSHA256, InnerPlanSHA256: c.innerSHA, PlanRef: o.PlanRef, Kind: "OPEN", OutcomeSHA256: ownerModeDigestV3(ob), OutcomeBytes: ob, EventSHA256: ownerModeDigestV3(eb), EventBytes: eb, PreSourceSequence: c.sourceSeq, PreBookSequence: c.bookSeq, PostSourceSequence: o.SourceSequence, PostBookSequence: o.BookSequence, PreSourceSHA256: c.sourceHash, PreBookSHA256: c.bookHash, PreSourceBytes: preS, PreBookBytes: preB, ProofSHA256: ownerModeDigestV3(pb), ProofBytes: pb, CurrentRecipientProofBytes: recipientBytes, CurrentRecipientSignature: recipientSig, PostSourceSHA256: ownerModeDigestV3(postS), PostBookSHA256: ownerModeDigestV3(postB), PostSourceBytes: postS, PostBookBytes: postB, CurrentSourceSequence: o.SourceSequence, CurrentBookSequence: o.BookSequence, CurrentSourceSHA256: ownerModeDigestV3(postS), CurrentBookSHA256: ownerModeDigestV3(postB)}
	scope := BI2XFeeNativeReadScopeV8{ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, OuterPlanSHA256: o.OuterPlanSHA256, Kind: "OPEN"}
	b := v8RawTest(t, r)
	got, e := DecodeBI2XFeeNativeReadV8(b, raw, scope)
	if e != nil || !bytes.Equal(got.OutcomeBytes, ob) || !bytes.Equal(got.PostSourceBytes, postS) {
		t.Fatal("exact original raw scope", e)
	}
	wrong := scope
	wrong.WriterGeneration++
	if _, e = DecodeBI2XFeeNativeReadV8(b, raw, wrong); e == nil {
		t.Fatal("wrong current writer")
	}
	bad := r
	bad.PostSourceBytes = append(bytes.Clone(postS), ' ')
	if _, e = DecodeBI2XFeeNativeReadV8(v8RawTest(t, bad), raw, scope); e == nil {
		t.Fatal("changed native bytes")
	}
	bad = r
	bad.CurrentRecipientSignature = bytes.Clone(recipientSig)
	bad.CurrentRecipientSignature[0] ^= 1
	if _, e = DecodeBI2XFeeNativeReadV8(v8RawTest(t, bad), raw, scope); e == nil {
		t.Fatal("changed original proof digest")
	}
	bad = r
	bad.CurrentSourceSequence++
	if _, e = DecodeBI2XFeeNativeReadV8(v8RawTest(t, bad), raw, scope); e == nil {
		t.Fatal("inconsistent source/Book advancement")
	}
	bad = r
	bad.CurrentSourceSHA256 = ownerModeDigestV3([]byte("wrong current same generation"))
	if _, e = DecodeBI2XFeeNativeReadV8(v8RawTest(t, bad), raw, scope); e == nil {
		t.Fatal("same current sequence changed source digest")
	}
	dup := append([]byte("{\"version\":8,"), b[1:]...)
	if _, e = DecodeBI2XFeeNativeReadV8(dup, raw, scope); e == nil {
		t.Fatal("duplicate native field")
	}
}
