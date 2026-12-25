package futuresv2wallet

import (
	"bytes"
	"testing"
)

func TestBI2XFeeFreshDispatchV8PinnedCancelPrestate(t *testing.T) {
	f := bi2xFeeSignedCancelFixtureV8(t)
	p := f.pin.Current
	c, _, ok := bi2xFeeRecoveryPlanContextV8(f.plan, "CANCEL")
	if !ok {
		t.Fatal("fixture context")
	}
	p.CurrentCheckpointRef = c.checkpoint
	p.CurrentSourceSequence, p.CurrentBookSequence = c.sourceSeq, c.bookSeq
	p.CurrentSourceSHA256, p.CurrentBookSHA256 = c.sourceHash, c.bookHash
	p.LeaseSHA256 = f.pin.OriginalLeaseSHA256
	p.CheckpointSignerRef = f.pin.OriginalPins.Checkpoint.Ref
	p.CheckpointSignerSHA256 = ownerModeDigestV3(f.pin.OriginalPins.Checkpoint.Key)
	p.ExpiresUnix = c.expires
	pin := BI2XFeeFreshPinV8{Head: p, NativePins: f.pin.OriginalPins, Kind: "CANCEL", OuterPlanSHA256: f.pin.OuterPlanSHA256}
	now := c.observed * 1000
	a, e := NewBI2XFeeFreshAuthorityV8(pin, now)
	if e != nil {
		t.Fatal(e)
	}
	v, e := VerifyBI2XFeeFreshPlanV8(a, f.plan, f.proof, now)
	if e != nil {
		t.Fatal(e)
	}
	read := BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, SourceSequence: c.sourceSeq, BookSequence: c.bookSeq, SourceSHA256: c.sourceHash, BookSHA256: c.bookHash, SourceBytes: f.reader.PreSourceBytes, BookBytes: f.reader.PreBookBytes}
	raw := v8RawTest(t, read)
	image, e := VerifyBI2XFeeFreshPrestateV8(v, raw, now)
	if e != nil {
		t.Fatal("exact fresh prestate", e)
	}
	rows, ok := image.CurrentBook(v.PlanSHA256(), now)
	if !ok || len(rows) != 1 || rows[0].ID != f.pre.Orders[0].ID {
		t.Fatal("actual resting cancel target unavailable")
	}
	q, e := v.Reverify(now + 1)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := q.ProvisionalOriginalSHA256(f.reader.OutcomeBytes)
	if e != nil || digest != f.reader.OutcomeSHA256 {
		t.Fatal("exact provisional original", e)
	}
	// The captured proof cannot alias request signature bytes.
	f.proof.Exit.FirstSignature[0] ^= 1
	if _, e = v.Reverify(now + 2); e != nil {
		t.Fatal("aliased captured proof", e)
	}
	if _, e = v.Reverify(c.expires * 1000); e == nil {
		t.Fatal("expired admission")
	}
	bad := read
	bad.SourceBytes = bytes.Clone(read.SourceBytes)
	bad.SourceBytes[0] ^= 1
	if _, e = VerifyBI2XFeeFreshPrestateV8(v, v8RawTest(t, bad), now); e == nil {
		t.Fatal("changed raw prestate")
	}
	wrong := f.pin.OriginalPins
	wrong.Checkpoint = f.pin.OriginalPins.Policy
	badPin := pin
	badPin.NativePins = wrong
	if _, e = NewBI2XFeeFreshAuthorityV8(badPin, now); e == nil {
		t.Fatal("overlapping or unpinned checkpoint")
	}
	// The entire signed source image may be valid but cancellation must
	// release the exact untouched opening escrow and original terms.
	changed := f.pre
	changed.Orders = append([]bi2xFeeNativeOrderV8{}, changed.Orders...)
	changed.Orders[0].OpeningFeeRaw++
	if verifyBI2XFeeFreshImagePlanV8(v, changed) {
		t.Fatal("one atom extra cancellation release")
	}
}
