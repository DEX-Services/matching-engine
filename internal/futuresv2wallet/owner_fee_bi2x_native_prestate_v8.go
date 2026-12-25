package futuresv2wallet

import "bytes"

const BI2XFeeNativePrestateMaxV8 = 7 << 20

type BI2XFeeNativePrestateReadV8 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	CustodyLane      string `json:"custodyLane"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	SourceBytes      []byte `json:"sourceBytes"`
	BookBytes        []byte `json:"bookBytes"`
}

// Current native unsigned projection only. No independent checkpoint
// signer, lease authority, preparation grant or positive dispatch evidence.
func DecodeBI2XFeeNativePrestateV8(raw []byte, release string, epoch int64, symbol, writer string, gen int64) (BI2XFeeNativePrestateReadV8, error) {
	var z BI2XFeeNativePrestateReadV8
	fail := func() (BI2XFeeNativePrestateReadV8, error) {
		return BI2XFeeNativePrestateReadV8{}, ErrOwnerModeInvalidV3
	}
	if len(raw) == 0 || len(raw) > BI2XFeeNativePrestateMaxV8 || symbol != bi2xAtomicSymbol || epoch < 1 || gen < 1 || !ownerModeIDsV3(release, symbol, writer) {
		return fail()
	}
	raw = bytes.Clone(raw)
	if !rnDecodeV1(raw, &z, BI2XFeeNativePrestateMaxV8) || z.Version != 8 || z.Lane != BI2XFeeLaneV1 || z.CustodyLane != BI2XAtomicCustodyLaneV1 || z.ReleaseRef != release || z.ReleaseEpoch != epoch || z.Symbol != symbol || z.WriterID != writer || z.WriterGeneration != gen || z.SourceSequence < 1 || z.BookSequence < 1 || !v8RawDigest(z.SourceBytes, z.SourceSHA256, 4194304) || !v8RawDigest(z.BookBytes, z.BookSHA256, 524288) {
		return fail()
	}
	cp := BI2XFeeCheckpointV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: release, ReleaseEpoch: epoch, Symbol: symbol, WriterID: writer, WriterGeneration: gen, SourceSequence: z.SourceSequence, BookSequence: z.BookSequence, SourceSHA256: z.SourceSHA256, BookSHA256: z.BookSHA256}
	if _, ok := parseBI2XFeeNativeImagesV8(z.SourceBytes, z.BookBytes, cp); !ok {
		return fail()
	}
	return z, nil
}
