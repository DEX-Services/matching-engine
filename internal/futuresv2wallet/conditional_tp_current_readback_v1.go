package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const ConditionalTPCurrentPathV1 = "/internal/v3/futures/conditional/tp/current"
const ConditionalTPCurrentMaxV1 = 5 << 20
const ConditionalTPCombinedTypeV1 = "STOCK_CONDITIONAL_COMBINED_BOOK_V1"

var ErrConditionalTPCurrentV1 = errors.New("invalid independently scoped combined TP current raw readback")

// No new combined checkpoint signing protocol is assumed. Exact independently
// authenticated retained original manifest/key/signature digests are required.
type ConditionalTPCurrentPinV1 struct {
	Head                     ConditionalProtectionHeadV1 `json:"head"`
	CombinedCheckpointRef    string                      `json:"combinedCheckpointRef"`
	ConditionalSequence      int64                       `json:"conditionalSequence"`
	CombinedBookSHA256       string                      `json:"combinedBookSha256"`
	CombinedSignerRef        string                      `json:"combinedSignerRef"`
	CombinedSignerKeySHA256  string                      `json:"combinedSignerKeySha256"`
	CombinedCheckpointSHA256 string                      `json:"combinedCheckpointSha256"`
	CombinedSignatureSHA256  string                      `json:"combinedSignatureSha256"`
	ExpiresUnix              int64                       `json:"expiresUnix"`
}

func OwnConditionalTPCurrentPinV1(p ConditionalTPCurrentPinV1) (ConditionalTPCurrentPinV1, bool) {
	h := p.Head
	if !ownerModeStockV3(h.Symbol) || h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || p.ConditionalSequence < 1 || p.ExpiresUnix <= 0 || !ownerModeIDsV3(h.ReleaseRef, h.WriterID, h.CheckpointRef, p.CombinedCheckpointRef, p.CombinedSignerRef) || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.CombinedBookSHA256, p.CombinedSignerKeySHA256, p.CombinedCheckpointSHA256, p.CombinedSignatureSHA256) {
		return ConditionalTPCurrentPinV1{}, false
	}
	return p, true
}

type ConditionalTPCurrentRequestV1 struct {
	Symbol                string `json:"symbol"`
	CombinedCheckpointRef string `json:"combinedCheckpointRef"`
}
type ConditionalTPCurrentReadbackV1 struct {
	BaseBookOriginal            []byte `json:"baseBookOriginal"`
	BaseSourceOriginal          []byte `json:"baseSourceOriginal"`
	CombinedBookOriginal        []byte `json:"combinedBookOriginal"`
	CombinedCheckpointOriginal  []byte `json:"combinedCheckpointOriginal"`
	CombinedCheckpointSignerRef string `json:"combinedCheckpointSignerRef"`
	CombinedCheckpointKeyDigest []byte `json:"combinedCheckpointKeyDigest"`
	CombinedCheckpointSignature []byte `json:"combinedCheckpointSignature"`
}
type tpCombinedCheckpointV1 struct {
	Version             int    `json:"version"`
	Type                string `json:"type"`
	CheckpointRef       string `json:"checkpointRef"`
	BaseCheckpointRef   string `json:"baseCheckpointRef"`
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	Symbol              string `json:"symbol"`
	WriterID            string `json:"writerId"`
	WriterGeneration    int64  `json:"writerGeneration"`
	LeaseSHA256         string `json:"leaseSha256"`
	BaseSourceSequence  int64  `json:"baseSourceSequence"`
	BaseBookSequence    int64  `json:"baseBookSequence"`
	BaseSourceSHA256    string `json:"baseSourceSha256"`
	BaseBookSHA256      string `json:"baseBookSha256"`
	ConditionalSequence int64  `json:"conditionalSequence"`
	CombinedBookSHA256  string `json:"combinedBookSha256"`
	SignerRef           string `json:"signerRef"`
	SignerKeySHA256     string `json:"signerKeySha256"`
	ApprovedUntilUnix   int64  `json:"approvedUntilUnix"`
}
type tpCombinedRowV1 struct {
	Kind         string `json:"kind"`
	ID           string `json:"id"`
	OwnerID      string `json:"ownerId"`
	Side         string `json:"side"`
	PriceRaw     int64  `json:"priceRaw"`
	RemainingRaw int64  `json:"remainingRaw"`
	CreatedNS    int64  `json:"createdNS"`
	OrderVersion int64  `json:"orderVersion"`
	GroupRef     string `json:"groupRef"`
	LotID        string `json:"lotId"`
	LotVersion   int64  `json:"lotVersion"`
	RiskReducing bool   `json:"riskReducing"`
}
type tpCombinedBookV1 struct {
	Version             int               `json:"version"`
	Type                string            `json:"type"`
	ReleaseRef          string            `json:"releaseRef"`
	ReleaseEpoch        int64             `json:"releaseEpoch"`
	Symbol              string            `json:"symbol"`
	WriterID            string            `json:"writerId"`
	WriterGeneration    int64             `json:"writerGeneration"`
	BaseSourceSequence  int64             `json:"baseSourceSequence"`
	BaseBookSequence    int64             `json:"baseBookSequence"`
	BaseSourceSHA256    string            `json:"baseSourceSha256"`
	BaseBookSHA256      string            `json:"baseBookSha256"`
	ConditionalSequence int64             `json:"conditionalSequence"`
	Orders              []tpCombinedRowV1 `json:"orders"`
}

func checkConditionalTPCurrentV1(r ConditionalTPCurrentReadbackV1, p ConditionalTPCurrentPinV1, now int64) bool {
	p, ok := OwnConditionalTPCurrentPinV1(p)
	h := p.Head
	if !ok || now < 1 || now >= p.ExpiresUnix || len(r.BaseBookOriginal) == 0 || len(r.BaseBookOriginal) > 512<<10 || len(r.BaseSourceOriginal) == 0 || len(r.BaseSourceOriginal) > 2<<20 || len(r.CombinedBookOriginal) == 0 || len(r.CombinedBookOriginal) > 512<<10 || len(r.CombinedCheckpointOriginal) == 0 || len(r.CombinedCheckpointOriginal) > 8192 || len(r.CombinedCheckpointKeyDigest) != 32 || len(r.CombinedCheckpointSignature) != 64 {
		return false
	}
	if ownerModeDigestV3(r.BaseBookOriginal) != h.BookSHA256 || ownerModeDigestV3(r.BaseSourceOriginal) != h.SourceSHA256 || ownerModeDigestV3(r.CombinedBookOriginal) != p.CombinedBookSHA256 || ownerModeDigestV3(r.CombinedCheckpointOriginal) != p.CombinedCheckpointSHA256 || r.CombinedCheckpointSignerRef != p.CombinedSignerRef || hex.EncodeToString(r.CombinedCheckpointKeyDigest) != p.CombinedSignerKeySHA256 || ownerModeDigestV3(r.CombinedCheckpointSignature) != p.CombinedSignatureSHA256 {
		return false
	}
	var c tpCombinedCheckpointV1
	if !rnDecodeV1(r.CombinedCheckpointOriginal, &c, 8192) || c != (tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, p.CombinedCheckpointRef, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, p.ConditionalSequence, p.CombinedBookSHA256, p.CombinedSignerRef, p.CombinedSignerKeySHA256, p.ExpiresUnix}) {
		return false
	}
	var b tpCombinedBookV1
	if !rnDecodeV1(r.CombinedBookOriginal, &b, 512<<10) || b.Version != 1 || b.Type != ConditionalTPCombinedTypeV1 || b.ReleaseRef != h.ReleaseRef || b.ReleaseEpoch != h.ReleaseEpoch || b.Symbol != h.Symbol || b.WriterID != h.WriterID || b.WriterGeneration != h.WriterGeneration || b.BaseSourceSequence != h.SourceSequence || b.BaseBookSequence != h.BookSequence || b.BaseSourceSHA256 != h.SourceSHA256 || b.BaseBookSHA256 != h.BookSHA256 || b.ConditionalSequence != p.ConditionalSequence || b.Orders == nil || len(b.Orders) > 512 {
		return false
	}
	im, ok := readOwnerModeNativeImagesInScopeV3(h.ReleaseRef, h.Symbol, h.WriterID, h.ReleaseEpoch, h.WriterGeneration, ownerModeRecoveryReadV3{PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: h.SourceSHA256, PostBookSHA256: h.BookSHA256}, r.BaseBookOriginal, r.BaseSourceOriginal, ownerModeStockScopeV3, false)
	if !ok {
		return false
	}
	ids, groups, lots := map[string]bool{}, map[string]bool{}, map[string]bool{}
	ordinary := 0
	var last int64
	prior := ""
	for _, o := range b.Orders {
		if !ownerModeIDsV3(o.ID, o.OwnerID) || !ownerModeSideV3(o.Side) || o.PriceRaw <= 0 || o.RemainingRaw <= 0 || o.OrderVersion < 1 || o.CreatedNS < 1 || o.CreatedNS < last || (o.CreatedNS == last && o.ID <= prior) || ids[o.ID] {
			return false
		}
		ids[o.ID] = true
		last = o.CreatedNS
		prior = o.ID
		switch o.Kind {
		case "ORDINARY_OPEN":
			x, ok := im.orders[o.ID]
			if !ok || o.RiskReducing || o.GroupRef != "" || o.LotID != "" || o.LotVersion != 0 || o.OwnerID != x.Account || o.Side != x.Side || o.PriceRaw != x.PriceRaw || o.RemainingRaw != x.RemainingRaw || o.CreatedNS != x.CreatedNS || o.OrderVersion != x.Version {
				return false
			}
			ordinary++
		case "REDUCE_ONLY_PROTECTION":
			l, ok := im.lots[o.LotID]
			if !ok || !o.RiskReducing || !ownerModeIDsV3(o.GroupRef, o.LotID) || groups[o.GroupRef] || lots[o.LotID] || l.Account != o.OwnerID || l.Side == o.Side || l.Version != o.LotVersion || o.RemainingRaw > l.QtyRaw {
				return false
			}
			groups[o.GroupRef] = true
			lots[o.LotID] = true
		default:
			return false
		}
	}
	return ordinary == len(im.orders)
}
func DecodeConditionalTPCurrentReadbackV1(raw []byte, p ConditionalTPCurrentPinV1, now int64) (ConditionalTPCurrentReadbackV1, error) {
	var r ConditionalTPCurrentReadbackV1
	if len(raw) == 0 || len(raw) > ConditionalTPCurrentMaxV1 {
		return r, ErrConditionalTPCurrentV1
	}
	if !ownerModeDecodeV3(bytes.Clone(raw), &r, ConditionalTPCurrentMaxV1) || !checkConditionalTPCurrentV1(r, p, now) {
		return ConditionalTPCurrentReadbackV1{}, ErrConditionalTPCurrentV1
	}
	return r, nil
}
func EncodeConditionalTPCurrentReadbackV1(r ConditionalTPCurrentReadbackV1, p ConditionalTPCurrentPinV1, now int64) ([]byte, error) {
	if len(r.BaseBookOriginal) > 512<<10 || len(r.BaseSourceOriginal) > 2<<20 || len(r.CombinedBookOriginal) > 512<<10 || len(r.CombinedCheckpointOriginal) > 8192 || len(r.CombinedCheckpointSignerRef) > 120 || len(r.CombinedCheckpointKeyDigest) != 32 || len(r.CombinedCheckpointSignature) != 64 {
		return nil, ErrConditionalTPCurrentV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ConditionalTPCurrentMaxV1 {
		return nil, ErrConditionalTPCurrentV1
	}
	if _, e = DecodeConditionalTPCurrentReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
