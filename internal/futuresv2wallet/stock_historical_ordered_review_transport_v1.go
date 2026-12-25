package futuresv2wallet

import "bytes"

const HistoricalStockOrderedReviewPathV1 = "/internal/v3/futures/historical-release/stock/ordered-review"

type HistoricalStockOrderedReviewRequestV1 struct {
	Symbol string `json:"symbol"`
}

// Immutable independently admitted reader pin and existing dual-signed
// current release-only checkpoint. No native publication or writer token.
type HistoricalStockOrderedReviewScopeV1 struct {
	Pin          HistoricalStockOrderedReviewPinV1    `json:"pin"`
	CurrentProof HistoricalStockOrderedCurrentProofV1 `json:"currentProof"`
}

func OwnHistoricalStockOrderedReviewScopeV1(s HistoricalStockOrderedReviewScopeV1, now int64) (HistoricalStockOrderedReviewScopeV1, bool) {
	p, ok := historicReviewPinV1(s.Pin)
	cp := s.CurrentProof
	if !ok || now < 1 || now >= p.ExpiresUnix || len(cp.Original) == 0 || len(cp.Original) > 8192 || len(cp.ReleaseSignature) != 64 || len(cp.CheckpointSignature) != 64 {
		return HistoricalStockOrderedReviewScopeV1{}, false
	}
	cp.Original, cp.ReleaseSignature, cp.CheckpointSignature = bytes.Clone(cp.Original), bytes.Clone(cp.ReleaseSignature), bytes.Clone(cp.CheckpointSignature)
	o, h := p.Original, p.Head
	cc, e := VerifyHistoricalReleaseCurrentCheckpointV1(cp.Original, cp.ReleaseSignature, cp.CheckpointSignature, HistoricalReleaseCurrentCheckpointPinV1{Lane: o.Lane, ReleaseRef: o.ReleaseRef, Symbol: o.Symbol, AuthorityRef: o.AuthorityRef, CancelWriterID: o.WriterID, CancelLeaseSHA256: o.LeaseSHA256, ReleaseEpoch: o.ReleaseEpoch, CancelWriterGeneration: o.WriterGeneration, LatestExpiryUnix: p.CurrentCheckpointExpiresUnix, Release: HistoricalReleaseSignerPinV1{Ref: o.ReleaseSignerRef, Key: o.Release}, Checkpoint: HistoricalReleaseSignerPinV1{Ref: o.CheckpointSignerRef, Key: o.Checkpoint}}, now)
	if e != nil || cc.CurrentCheckpointRef != p.CurrentCheckpointRef || cc.CurrentSourceSequence != h.SourceSequence || cc.CurrentBookSequence != h.BookSequence || cc.CurrentSourceSHA256 != h.SourceSHA256 || cc.CurrentBookSHA256 != h.BookSHA256 || cc.ExpiresUnix != p.CurrentCheckpointExpiresUnix {
		return HistoricalStockOrderedReviewScopeV1{}, false
	}
	return HistoricalStockOrderedReviewScopeV1{p, cp}, true
}
