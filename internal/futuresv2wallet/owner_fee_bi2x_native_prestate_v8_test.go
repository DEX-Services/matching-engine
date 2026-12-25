package futuresv2wallet

import "testing"

func TestBI2XFeeNativePrestateV8UnsignedCurrentProjection(t *testing.T) {
	s, b, cp := bi2xFeeImageFixtureV8(t)
	sb, bb, cp := bi2xFeeImageBytesV8(t, s, b, cp)
	r := BI2XFeeNativePrestateReadV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: cp.ReleaseRef, ReleaseEpoch: cp.ReleaseEpoch, Symbol: cp.Symbol, WriterID: cp.WriterID, WriterGeneration: cp.WriterGeneration, SourceSequence: cp.SourceSequence, BookSequence: cp.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: sb, BookBytes: bb}
	raw := rnTestJSON(t, r)
	if _, e := DecodeBI2XFeeNativePrestateV8(raw, cp.ReleaseRef, cp.ReleaseEpoch, cp.Symbol, cp.WriterID, cp.WriterGeneration); e != nil {
		t.Fatal("exact source/Book", e)
	}
	if _, e := DecodeBI2XFeeNativePrestateV8(raw, cp.ReleaseRef, cp.ReleaseEpoch, "BTC-BI2XUSD", cp.WriterID, cp.WriterGeneration); e == nil {
		t.Fatal("stock scope")
	}
	r.SourceSHA256 = rnTestHash("altered")
	if _, e := DecodeBI2XFeeNativePrestateV8(rnTestJSON(t, r), cp.ReleaseRef, cp.ReleaseEpoch, cp.Symbol, cp.WriterID, cp.WriterGeneration); e == nil {
		t.Fatal("source digest mismatch")
	}
}
