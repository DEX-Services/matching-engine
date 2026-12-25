package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"strconv"
	"testing"
)

type bi2xFeeRecoveryFixtureV8 struct {
	pin                                   BI2XFeeRecoveryPinV8
	proof                                 BI2XFeeNativeProofV8
	plan, checkpoint, checkpointSignature []byte
	reader                                BI2XFeeNativeReadV8
	manifest                              BI2XFeeRecoveryManifestV8
	recoveryKey                           ed25519.PrivateKey
	now                                   int64
	pre, post                             bi2xFeeNativeSourceV8
	preBook, postBook                     bi2xFeeNativeBookV8
}

func bi2xFeeSignedCancelFixtureV8(t *testing.T, observed ...int64) bi2xFeeRecoveryFixtureV8 {
	t.Helper()
	f := newBI2XExitRecoveryFixtureV1(t, "CANCEL")
	inner, e := DecodeBI2XAtomicExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	d := &inner.Plan
	if len(observed) == 1 {
		d.ObservedUnix = observed[0]
		d.ExpiresUnix = observed[0] + 60
	}
	d.SourceSequence, d.BookSequence = 2, 2
	openingTerms := rnTestHash("immutable original fee terms")
	priorOuter := rnTestHash("prior original opening")
	c := bi2xFeeNativeCustodyV8{d.First.OwnerID, d.First.CustodyRef, d.First.CustodyVersion, d.First.CustodySHA256, "100000000", strconv.FormatInt(d.First.RiskRaw+d.First.FeeRaw+1000, 10)}
	b := bi2xFeeNativeOrderV8{ID: d.First.OrderID, ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, OwnerID: d.First.OwnerID, ClientID: "long", Side: d.First.Side, PlanRef: "prior-opening", PolicyRef: d.First.PolicyRef, PolicyDigest: "\\x" + d.First.PolicySHA256, TermsDigest: "\\x" + openingTerms, OrderType: "LIMIT", TimeInForce: "GTC", LimitRaw: 10000000000, CeilingRaw: 10000000000, Leverage: 10, QtyRaw: d.First.QtyRaw, RemainingRaw: d.First.QtyRaw, RiskRaw: d.First.RiskRaw, PositionFeeRaw: d.First.FeeRaw, OpeningFeeRaw: 1000, Version: d.First.Version, CreatedNS: 1, State: "OPEN"}
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1, d.ReleaseRef, d.ReleaseEpoch, d.Symbol, d.BookSequence}
	pre := bi2xFeeNativeSourceV8{bi2xFeeImageScopeV8: scope, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration, SourceSequence: d.SourceSequence, Custody: []bi2xFeeNativeCustodyV8{c}, Identities: []bi2xFeeNativeIdentityV8{{b.ID, b.OwnerID, b.ClientID, priorOuter}}, Orders: []bi2xFeeNativeOrderV8{b}, Positions: []bi2xFeeNativeLotV8{}, FeeRecipients: []bi2xFeeNativeRecipientV8{}, Clearing: []bi2xFeeNativeClearingV8{}, Effects: []bi2xFeeNativeEffectV8{{"prior-reserve", "OWNER", priorOuter, rnTestHash("prior reserve original")}}, FeePostings: []bi2xFeeNativePostingV8{}, Outcomes: []bi2xFeeNativeOutcomeHeadV8{{priorOuter, rnTestHash("prior outcome original")}}, Outbox: []bi2xFeeNativeOutboxV8{{priorOuter, 1, rnTestHash("prior event original")}}}
	preBook := bi2xFeeNativeBookV8{scope, []bi2xFeeNativeBookRowV8{{b, c.Revision, c.CustodySHA256}}}
	preSourceRaw, preBookRaw, beforeCP := bi2xFeeImageBytesV8(t, pre, preBook, BI2XFeeCheckpointV8{})
	d.SourceSHA256, d.BookSHA256 = beforeCP.SourceSHA256, beforeCP.BookSHA256
	innerRaw, e := EncodeBI2XAtomicExitPlanV1(inner)
	if e != nil {
		t.Fatal(e)
	}
	outer := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: innerRaw, InnerExitPlanSHA256: ownerModeDigestV3(innerRaw), CancelOriginalTermsSHA256: openingTerms, CancelOpeningFeeRaw: 1000}
	plan, e := EncodeBI2XFeeExitPlanV1(outer)
	if e != nil {
		t.Fatal(e)
	}
	ctx, ref, ok := bi2xFeeRecoveryPlanContextV8(plan, "CANCEL")
	if !ok {
		t.Fatal("cancel context")
	}
	pol, pk := v8FixtureSigner(71, "original-policy")
	owner, ownerKey := v8FixtureSigner(72, "original-owner")
	originalCP, originalCPKey := v8FixtureSigner(73, "original-checkpoint")
	currentCP, currentCPKey := v8FixtureSigner(74, "current-checkpoint")
	rec, recKey := v8FixtureSigner(75, "independent-recovery")
	originalCPRaw, originalCPSig := v8FixtureCP(t, ctx, originalCPKey)
	proof := BI2XFeeNativeProofV8{Exit: &OwnerFeeExitProofV1{FirstSignature: v8FixtureSign(ownerKey, BI2XFeeExitDomainV1+"first\n", plan), PolicySignature: v8FixtureSign(pk, BI2XFeeExitDomainV1+"policy\n", plan)}, CheckpointBytes: originalCPRaw, CheckpointSignature: originalCPSig}
	origPins := BI2XFeeNativePinsV8{Policy: pol, Checkpoint: originalCP, Owners: map[string]OwnerFeeSignerPinV1{d.First.OwnerID: owner}}
	originalLease := rnTestHash("independently original lease")
	transcript, e := VerifyBI2XFeeNativeProofV8(plan, proof, origPins, originalLease, "CANCEL", d.ObservedUnix*1000)
	if e != nil {
		t.Fatal("exact original transcript", e)
	}
	result := v8ResultTest(ctx, plan, ref, "CANCEL", d.First.QtyRaw, 0, d.First.QtyRaw, 0, "")
	a := b
	a.CanceledRaw = a.RemainingRaw
	a.RemainingRaw = 0
	a.RiskRaw = 0
	a.PositionFeeRaw = 0
	a.OpeningFeeRaw = 0
	a.Version++
	a.State = "CANCELED"
	afterCustody := c
	afterCustody.Revision++
	afterCustody.CustodySHA256 = rnTestHash("actual post cancellation custody")
	afterCustody.HeldRaw = "0"
	leg := v8ExpectLeg{effect: d.EffectID, role: "OWNER", kind: "CANCEL", owner: d.First.OwnerID, order: d.First.OrderID, terms: openingTerms, qty: d.First.QtyRaw}
	body := v8LegMapTest(leg, result.OuterPlanSHA256, c.Revision, afterCustody.Revision, c.CustodySHA256, afterCustody.CustodySHA256, c.TotalRaw, afterCustody.TotalRaw, c.HeldRaw, afterCustody.HeldRaw)
	body["beforeOrder"], body["afterOrder"] = b, a
	result.Receipts = []BI2XFeeNativeLegOriginalV8{{leg.effect, leg.role, v8OriginalTest(t, body)}}
	out := v8RawTest(t, result)
	outSHA := ownerModeDigestV3(out)
	if _, e = DecodeBI2XFeeNativeOutcomeV8(out, plan, "CANCEL"); e != nil {
		t.Fatal("actual native original", e)
	}
	event := BI2XFeeNativeEventV8{Version: 8, Lane: BI2XFeeLaneV1, Kind: "CANCEL", ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, DispatchNo: 2, OuterPlanSHA256: result.OuterPlanSHA256, OutcomeSHA256: outSHA, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration}
	eventRaw := v8RawTest(t, event)
	eventSHA := ownerModeDigestV3(eventRaw)
	post := pre
	post.SourceSequence++
	post.BookSequence++
	post.Custody = []bi2xFeeNativeCustodyV8{afterCustody}
	post.Orders = []bi2xFeeNativeOrderV8{a}
	post.Effects = []bi2xFeeNativeEffectV8{{leg.effect, leg.role, result.OuterPlanSHA256, result.Receipts[0].OriginalSHA256}, pre.Effects[0]}
	post.Outcomes = append(append([]bi2xFeeNativeOutcomeHeadV8{}, pre.Outcomes...), bi2xFeeNativeOutcomeHeadV8{result.OuterPlanSHA256, outSHA})
	post.Outbox = append(append([]bi2xFeeNativeOutboxV8{}, pre.Outbox...), bi2xFeeNativeOutboxV8{result.OuterPlanSHA256, 2, eventSHA})
	postBook := bi2xFeeNativeBookV8{post.bi2xFeeImageScopeV8, []bi2xFeeNativeBookRowV8{}}
	postRaw, postBookRaw, heads := bi2xFeeImageBytesV8(t, post, postBook, BI2XFeeCheckpointV8{})
	now := d.ExpiresUnix + 10
	current := BI2XFeeCheckpointV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, CheckpointRef: "independent-current-v8", ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration, SourceSequence: post.SourceSequence, BookSequence: post.BookSequence, SourceSHA256: heads.SourceSHA256, BookSHA256: heads.BookSHA256, ObservedUnix: now, ExpiresUnix: now + 10}
	currentRaw := v8RawTest(t, current)
	currentSig := v8FixtureSign(currentCPKey, BI2XFeeCheckpointDomainV8, currentRaw)
	leaseSHA := rnTestHash("independent current lease")
	pin := BI2XFeeRecoveryPinV8{Current: OwnerModeRecoveryPinV3{ReleaseRef: d.ReleaseRef, Symbol: d.Symbol, WriterID: d.WriterID, CurrentCheckpointRef: current.CheckpointRef, ReleaseEpoch: d.ReleaseEpoch, WriterGeneration: d.WriterGeneration, CurrentSourceSequence: post.SourceSequence, CurrentBookSequence: post.BookSequence, CurrentSourceSHA256: heads.SourceSHA256, CurrentBookSHA256: heads.BookSHA256, LeaseSHA256: leaseSHA, RecoverySignerRef: rec.Ref, CheckpointSignerRef: currentCP.Ref, CheckpointSignerSHA256: ownerModeDigestV3(currentCP.Key), RecoverySigner: rec.Key, ExpiresUnix: now + 10}, CurrentCheckpointSigner: currentCP, OriginalPins: origPins, OriginalLeaseSHA256: originalLease, OriginalAuthenticationMillis: d.ObservedUnix * 1000, OuterPlanSHA256: result.OuterPlanSHA256, Kind: "CANCEL"}
	read := BI2XFeeNativeReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: d.ReleaseRef, ReleaseEpoch: d.ReleaseEpoch, Symbol: d.Symbol, WriterID: d.WriterID, WriterGeneration: d.WriterGeneration, OuterPlanSHA256: result.OuterPlanSHA256, InnerPlanSHA256: ctx.innerSHA, PlanRef: d.ActionRef, Kind: "CANCEL", OutcomeSHA256: outSHA, OutcomeBytes: out, EventSHA256: eventSHA, EventBytes: eventRaw, PreSourceSequence: d.SourceSequence, PreBookSequence: d.BookSequence, PostSourceSequence: post.SourceSequence, PostBookSequence: post.BookSequence, PreSourceSHA256: d.SourceSHA256, PreBookSHA256: d.BookSHA256, PreSourceBytes: preSourceRaw, PreBookBytes: preBookRaw, ProofSHA256: ownerModeDigestV3(transcript), ProofBytes: transcript, PostSourceSHA256: heads.SourceSHA256, PostBookSHA256: heads.BookSHA256, PostSourceBytes: postRaw, PostBookBytes: postBookRaw, CurrentSourceSequence: post.SourceSequence, CurrentBookSequence: post.BookSequence, CurrentSourceSHA256: heads.SourceSHA256, CurrentBookSHA256: heads.BookSHA256}
	m := BI2XFeeRecoveryManifestV8{Version: 8, Lane: read.Lane, CustodyLane: read.CustodyLane, SignerRef: rec.Ref, ReleaseRef: read.ReleaseRef, ReleaseEpoch: read.ReleaseEpoch, Symbol: read.Symbol, WriterID: read.WriterID, WriterGeneration: read.WriterGeneration, LeaseSHA256: leaseSHA, Kind: read.Kind, PlanRef: read.PlanRef, OuterPlanSHA256: read.OuterPlanSHA256, InnerPlanSHA256: read.InnerPlanSHA256, ProofSHA256: read.ProofSHA256, OutcomeSHA256: read.OutcomeSHA256, EventSHA256: read.EventSHA256, PreSourceSequence: read.PreSourceSequence, PreBookSequence: read.PreBookSequence, PreSourceSHA256: read.PreSourceSHA256, PreBookSHA256: read.PreBookSHA256, PostSourceSequence: read.PostSourceSequence, PostBookSequence: read.PostBookSequence, PostSourceSHA256: read.PostSourceSHA256, PostBookSHA256: read.PostBookSHA256, CurrentCheckpointRef: current.CheckpointRef, CurrentSourceSequence: read.CurrentSourceSequence, CurrentBookSequence: read.CurrentBookSequence, CurrentSourceSHA256: read.CurrentSourceSHA256, CurrentBookSHA256: read.CurrentBookSHA256, ObservedUnix: now, ExpiresUnix: now + 5}
	return bi2xFeeRecoveryFixtureV8{pin, proof, plan, currentRaw, currentSig, read, m, recKey, now, pre, post, preBook, postBook}
}
func (f bi2xFeeRecoveryFixtureV8) inputs(t *testing.T) (BI2XFeeRecoveryInputsV8, []byte, error) {
	t.Helper()
	raw := v8RawTest(t, f.reader)
	f.manifest.ReaderSHA256 = ownerModeDigestV3(raw)
	m := v8RawTest(t, f.manifest)
	sig := v8FixtureSign(f.recoveryKey, BI2XFeeRecoveryDomainV8, m)
	in, e := NewBI2XFeeRecoveryInputsV8(f.pin, f.proof, f.plan, m, sig, f.checkpoint, f.checkpointSignature, f.now)
	return in, raw, e
}
func TestBI2XFeeRecoveryV8SignedOriginalAndImmediateCurrent(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	in, raw, e := f.inputs(t)
	if e != nil {
		t.Fatal("signed current fixture", e)
	}
	v, e := VerifyBI2XFeeRecoveryV8(in, raw, f.now)
	if e != nil {
		t.Fatal("exact actual original recovery", e)
	}
	o, ok := v.OriginalOutcome()
	m, rows, current := v.CurrentBook()
	if !ok || !current || len(rows) != 0 || m.Kind != "CANCEL" || !bytes.Equal(o, f.reader.OutcomeBytes) {
		t.Fatal("native cancel original/current not recovered")
	}
	// Test the exact receipt-to-image delta gate directly: a different
	// immutable custody ref in BOTH images cannot impersonate the
	// explicitly signed original owner even with matching numeric heads.
	envelope, err := verifyBI2XFeeRecoveryEnvelopeV8(in.pin, in.original, in.plan, raw, in.manifest, in.signature, in.currentCheckpoint, in.currentCheckpointSignature, f.now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := DecodeBI2XFeeNativeOutcomeV8(envelope.read.OutcomeBytes, in.plan, "CANCEL")
	if err != nil || !verifyBI2XFeeRecoveryDeltaV8(envelope, result, in.plan) {
		t.Fatal("actual matching delta", err)
	}
	envelope.pre.Source.Custody[0].CustodyRef = "unrelated-custody"
	envelope.post.Source.Custody[0].CustodyRef = "unrelated-custody"
	if verifyBI2XFeeRecoveryDeltaV8(envelope, result, in.plan) {
		t.Fatal("foreign signed owner custody reference")
	}
	// Mutating caller signature/pin slices after input capture must not alter
	// the exact independently supplied evidence owned by the recovery attempt.
	f.proof.Exit.FirstSignature[0] ^= 1
	if _, e = VerifyBI2XFeeRecoveryV8(in, raw, f.now); e != nil {
		t.Fatal("owned evidence aliased", e)
	}
	if _, e = VerifyBI2XFeeRecoveryV8(in, raw, f.now+5); e == nil {
		t.Fatal("expired current proof")
	}
	// Even a newly signed current envelope cannot change an actual original
	// proof transcript or substitute an unrelated role.
	f = bi2xFeeSignedCancelFixtureV8(t)
	f.pin.Current.RecoverySigner = f.pin.OriginalPins.Policy.Key
	if _, _, e = f.inputs(t); e == nil {
		t.Fatal("overlapping independent role")
	}
	f = bi2xFeeSignedCancelFixtureV8(t)
	f.reader.ProofBytes[0] ^= 1
	f.reader.ProofSHA256 = ownerModeDigestV3(f.reader.ProofBytes)
	f.manifest.ProofSHA256 = f.reader.ProofSHA256
	if _, _, e = f.inputs(t); e == nil {
		t.Fatal("original independently authenticated transcript replaced")
	}
}

func (f *bi2xFeeRecoveryFixtureV8) refreshCurrent(t *testing.T, seq, bookSeq int64, source, book string) {
	t.Helper()
	var cp BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(f.checkpoint, &cp, 8192) {
		t.Fatal("fixture checkpoint")
	}
	cp.SourceSequence, cp.BookSequence, cp.SourceSHA256, cp.BookSHA256 = seq, bookSeq, source, book
	_, key := v8FixtureSigner(74, "current-checkpoint")
	f.checkpoint = v8RawTest(t, cp)
	f.checkpointSignature = v8FixtureSign(key, BI2XFeeCheckpointDomainV8, f.checkpoint)
	f.pin.Current.CurrentSourceSequence, f.pin.Current.CurrentBookSequence, f.pin.Current.CurrentSourceSHA256, f.pin.Current.CurrentBookSHA256 = seq, bookSeq, source, book
	f.reader.CurrentSourceSequence, f.reader.CurrentBookSequence, f.reader.CurrentSourceSHA256, f.reader.CurrentBookSHA256 = seq, bookSeq, source, book
	f.manifest.CurrentSourceSequence, f.manifest.CurrentBookSequence, f.manifest.CurrentSourceSHA256, f.manifest.CurrentBookSHA256 = seq, bookSeq, source, book
}
func TestBI2XFeeRecoveryV8HistoricalAndNativeDelta(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	f.refreshCurrent(t, f.reader.PostSourceSequence+1, f.reader.PostBookSequence+1, rnTestHash("independent later source"), rnTestHash("independent later book"))
	in, raw, e := f.inputs(t)
	if e != nil {
		t.Fatal("later independent checkpoint", e)
	}
	v, e := VerifyBI2XFeeRecoveryV8(in, raw, f.now)
	if e != nil {
		t.Fatal("historical verified original", e)
	}
	if o, ok := v.OriginalOutcome(); !ok || !bytes.Equal(o, f.reader.OutcomeBytes) {
		t.Fatal("historical exact original unavailable")
	}
	if _, _, ok := v.CurrentBook(); ok {
		t.Fatal("stale historical original adopted as current Book")
	}
	f = bi2xFeeSignedCancelFixtureV8(t)
	// Both raw native images and the current signer may be internally
	// consistent, but cannot replace a receipt-proven actual order field.
	f.post.Orders[0].CreatedNS++
	sb, bb, h := bi2xFeeImageBytesV8(t, f.post, f.postBook, BI2XFeeCheckpointV8{})
	f.reader.PostSourceBytes, f.reader.PostBookBytes, f.reader.PostSourceSHA256, f.reader.PostBookSHA256 = sb, bb, h.SourceSHA256, h.BookSHA256
	f.manifest.PostSourceSHA256, f.manifest.PostBookSHA256 = h.SourceSHA256, h.BookSHA256
	f.refreshCurrent(t, f.reader.PostSourceSequence, f.reader.PostBookSequence, h.SourceSHA256, h.BookSHA256)
	in, raw, e = f.inputs(t)
	if e != nil {
		t.Fatal("independently re-pinned changed image fixture", e)
	}
	if _, e = VerifyBI2XFeeRecoveryV8(in, raw, f.now); e == nil {
		t.Fatal("changed receipt-proven order accepted")
	}
}
