package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
)

const (
	HistoricalReleaseCancelPathV1              = "/internal/v1/futures/historical-release/cancel"
	HistoricalReleaseOriginalPathV1            = "/internal/v1/futures/historical-release/cancel/original"
	HistoricalReleaseObservationPathV1         = "/internal/v1/futures/historical-release/cancel/observation"
	HistoricalReleaseIndependentSignerPathV1   = "/internal/v1/futures/historical-release/recovery/cancel/sign"
	HistoricalReleaseCurrentCheckpointDomainV1 = "BITDX_FUTURES_HISTORICAL_RELEASE_CURRENT_CHECKPOINT_V1/"
)

type HistoricalReleaseCurrentCheckpointV1 struct {
	Version                int    `json:"version"`
	Lane                   string `json:"lane"`
	ReleaseRef             string `json:"releaseRef"`
	ReleaseEpoch           int64  `json:"releaseEpoch"`
	Symbol                 string `json:"symbol"`
	AuthorityRef           string `json:"authorityRef"`
	CancelWriterID         string `json:"cancelWriterId"`
	CancelWriterGeneration int64  `json:"cancelWriterGeneration"`
	CancelLeaseSHA256      string `json:"cancelLeaseSha256"`
	CurrentCheckpointRef   string `json:"currentCheckpointRef"`
	CurrentSourceSequence  int64  `json:"currentSourceSequence"`
	CurrentBookSequence    int64  `json:"currentBookSequence"`
	CurrentSourceSHA256    string `json:"currentSourceSha256"`
	CurrentBookSHA256      string `json:"currentBookSha256"`
	ObservedUnix           int64  `json:"observedUnix"`
	ExpiresUnix            int64  `json:"expiresUnix"`
}
type HistoricalReleaseCancelRequestV1 struct {
	Symbol              string `json:"symbol"`
	Plan                []byte `json:"plan"`
	OwnerSignature      []byte `json:"ownerSignature"`
	ReleaseSignature    []byte `json:"releaseSignature"`
	CheckpointSignature []byte `json:"checkpointSignature"`
}
type HistoricalReleaseOriginalRequestV1 struct {
	Symbol string `json:"symbol"`
	Plan   []byte `json:"plan"`
}
type HistoricalReleaseObservationRequestV1 struct {
	HistoricalReleaseCancelRequestV1
	CurrentCheckpoint          []byte `json:"currentCheckpoint"`
	CurrentReleaseSignature    []byte `json:"currentReleaseSignature"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
}
type HistoricalReleaseIndependentSignRequestV1 struct {
	HistoricalReleaseObservationRequestV1
	Reader             []byte `json:"reader"`
	CurrentLeaseSHA256 string `json:"currentLeaseSha256"`
}
type HistoricalReleaseIndependentSignReplyV1 struct {
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}
type HistoricalReleaseSignedObservationReplyV1 struct {
	Reader    []byte `json:"reader"`
	Manifest  []byte `json:"manifest"`
	Signature []byte `json:"signature"`
}

type HistoricalReleaseSignerPinV1 struct {
	Ref string
	Key ed25519.PublicKey
}
type HistoricalReleaseCurrentCheckpointPinV1 struct {
	Lane, ReleaseRef, Symbol, AuthorityRef, CancelWriterID, CancelLeaseSHA256 string
	ReleaseEpoch, CancelWriterGeneration, LatestExpiryUnix                    int64
	Release, Checkpoint                                                       HistoricalReleaseSignerPinV1
}

func VerifyHistoricalReleaseCurrentCheckpointV1(raw, releaseSig, checkpointSig []byte, pin HistoricalReleaseCurrentCheckpointPinV1, now int64) (HistoricalReleaseCurrentCheckpointV1, error) {
	var z HistoricalReleaseCurrentCheckpointV1
	if len(raw) == 0 || len(raw) > 8192 || len(releaseSig) != 64 || len(checkpointSig) != 64 || len(pin.Release.Key) != 32 || len(pin.Checkpoint.Key) != 32 {
		return z, ErrHistoricalReleaseV1
	}
	raw, releaseSig, checkpointSig = bytes.Clone(raw), bytes.Clone(releaseSig), bytes.Clone(checkpointSig)
	pin.Release.Key = bytes.Clone(pin.Release.Key)
	pin.Checkpoint.Key = bytes.Clone(pin.Checkpoint.Key)
	if !ownerModeIDsV3(pin.Release.Ref, pin.Checkpoint.Ref) || pin.Release.Ref == pin.Checkpoint.Ref || bytes.Equal(pin.Release.Key, pin.Checkpoint.Key) || bytes.Equal(pin.Release.Key, make([]byte, 32)) || bytes.Equal(pin.Checkpoint.Key, make([]byte, 32)) {
		return z, ErrHistoricalReleaseV1
	}
	var q HistoricalReleaseCurrentCheckpointV1
	if !ownerModeDecodeV3(raw, &q, 8192) || q.Version != 1 || q.Lane != pin.Lane || q.ReleaseRef != pin.ReleaseRef || q.ReleaseEpoch != pin.ReleaseEpoch || q.Symbol != pin.Symbol || q.AuthorityRef != pin.AuthorityRef || q.CancelWriterID != pin.CancelWriterID || q.CancelWriterGeneration != pin.CancelWriterGeneration || q.CancelLeaseSHA256 != pin.CancelLeaseSHA256 ||
		q.ReleaseEpoch <= 0 || q.CancelWriterGeneration <= 0 || q.CurrentSourceSequence <= 0 || q.CurrentBookSequence <= 0 || !ownerModeIDsV3(q.ReleaseRef, q.Symbol, q.AuthorityRef, q.CancelWriterID, q.CurrentCheckpointRef) || !ownerModeDigestsV3(q.CancelLeaseSHA256, q.CurrentSourceSHA256, q.CurrentBookSHA256) ||
		q.ObservedUnix <= 0 || q.ObservedUnix > now || q.ExpiresUnix <= now || q.ExpiresUnix <= q.ObservedUnix || q.ExpiresUnix > pin.LatestExpiryUnix || q.ExpiresUnix > 999999999999 {
		return z, ErrHistoricalReleaseV1
	}
	switch q.Lane {
	case "BI2X_ONLY":
		if q.Symbol != "BI2X-BI2XUSD" {
			return z, ErrHistoricalReleaseV1
		}
	case "STOCK_ZERO_V3", "STOCK_FEE_V1":
		if !ownerModeStockV3(q.Symbol) {
			return z, ErrHistoricalReleaseV1
		}
	default:
		return z, ErrHistoricalReleaseV1
	}
	if !ed25519.Verify(pin.Release.Key, append([]byte(HistoricalReleaseCurrentCheckpointDomainV1+"release\n"), raw...), releaseSig) || !ed25519.Verify(pin.Checkpoint.Key, append([]byte(HistoricalReleaseCurrentCheckpointDomainV1+"checkpoint\n"), raw...), checkpointSig) {
		return z, ErrHistoricalReleaseV1
	}
	return q, nil
}
