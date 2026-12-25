package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestConditionalTPCurrentRawBindingV1(t *testing.T) {
	f := newRecoveryFixtureV3(t, "post-only")
	q, e := DecodeOwnerModePlanV3(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := base64.StdEncoding.DecodeString(f.r.PostBookBytes)
	s, _ := base64.StdEncoding.DecodeString(f.r.PostSourceBytes)
	h := ConditionalProtectionHeadV1{f.r.ReleaseRef, f.r.ReleaseEpoch, f.r.Symbol, q.WriterID, q.WriterGeneration, modeFixtureHashV3("a"), "base-checkpoint", f.r.PostSourceSequence, f.r.PostBookSequence, f.r.PostSourceSHA256, f.r.PostBookSHA256}
	im, ok := readOwnerModeNativeImagesInScopeV3(h.ReleaseRef, h.Symbol, h.WriterID, h.ReleaseEpoch, h.WriterGeneration, ownerModeRecoveryReadV3{PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: h.SourceSHA256, PostBookSHA256: h.BookSHA256}, b, s, ownerModeStockScopeV3, false)
	if !ok {
		t.Fatal("actual base fixture")
	}
	rows := []tpCombinedRowV1{}
	for _, x := range im.book {
		rows = append(rows, tpCombinedRowV1{"ORDINARY_OPEN", x.ID, x.Account, x.Side, x.PriceRaw, x.RemainingRaw, x.CreatedNS, x.Version, "", "", 0, false})
	}
	combined := tpCombinedBookV1{1, ConditionalTPCombinedTypeV1, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, 7, rows}
	cb, _ := json.Marshal(combined)
	kd, _ := hex.DecodeString(modeFixtureHashV3("b"))
	sig := bytes.Repeat([]byte{42}, 64)
	p := ConditionalTPCurrentPinV1{h, "combined-checkpoint", 7, ownerModeDigestV3(cb), "combined-reader-attestor", hex.EncodeToString(kd), "", ownerModeDigestV3(sig), 130}
	cp := tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, p.CombinedCheckpointRef, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, p.ConditionalSequence, p.CombinedBookSHA256, p.CombinedSignerRef, p.CombinedSignerKeySHA256, p.ExpiresUnix}
	cpb, _ := json.Marshal(cp)
	p.CombinedCheckpointSHA256 = ownerModeDigestV3(cpb)
	r := ConditionalTPCurrentReadbackV1{b, s, cb, cpb, p.CombinedSignerRef, kd, sig}
	raw, e := EncodeConditionalTPCurrentReadbackV1(r, p, 115)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeConditionalTPCurrentReadbackV1(raw, p, 115); e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeConditionalTPCurrentReadbackV1(raw, p, 130); e == nil {
		t.Fatal("expired")
	}
	r.CombinedCheckpointSignature[0] ^= 1
	if _, e = EncodeConditionalTPCurrentReadbackV1(r, p, 115); e == nil {
		t.Fatal("tampered retained signature")
	}
	r.CombinedCheckpointSignature[0] ^= 1
	// Even independently pinned raw bytes with an omitted actual ordinary order refuse.
	if len(rows) == 0 {
		t.Fatal("expected resting native row")
	}
	combined.Orders = []tpCombinedRowV1{}
	cb, _ = json.Marshal(combined)
	p.CombinedBookSHA256 = ownerModeDigestV3(cb)
	cp.CombinedBookSHA256 = p.CombinedBookSHA256
	cpb, _ = json.Marshal(cp)
	p.CombinedCheckpointSHA256 = ownerModeDigestV3(cpb)
	r.CombinedBookOriginal = cb
	r.CombinedCheckpointOriginal = cpb
	if _, e = EncodeConditionalTPCurrentReadbackV1(r, p, 115); e == nil {
		t.Fatal("omitted actual ordinary order")
	}
}
