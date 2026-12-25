package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
)

var ErrHistoricalReleaseV1 = errors.New("historical release-only cancellation denied")

const HistoricalReleaseDomainV1 = "BITDX_FUTURES_HISTORICAL_RELEASE_CANCEL_V1/"

type HistoricalReleasePlanV1 struct {
	Version                      int    `json:"version"`
	Lane                         string `json:"lane"`
	ActionRef                    string `json:"actionRef"`
	EffectID                     string `json:"effectId"`
	ReleaseRef                   string `json:"releaseRef"`
	ReleaseEpoch                 int64  `json:"releaseEpoch"`
	Symbol                       string `json:"symbol"`
	OwnerID                      string `json:"ownerId"`
	ClientID                     string `json:"clientId"`
	OrderID                      string `json:"orderId"`
	OrderVersion                 int64  `json:"orderVersion"`
	OriginalPlanSHA256           string `json:"originalPlanSha256"`
	OriginalReserveReceiptSHA256 string `json:"originalReserveReceiptSha256"`
	OriginalPolicyRef            string `json:"originalPolicyRef"`
	OriginalPolicySHA256         string `json:"originalPolicySha256"`
	OriginalFeeTermsSHA256       string `json:"originalFeeTermsSha256"`
	RemainingQtyRaw              int64  `json:"remainingQtyRaw"`
	RiskRaw                      int64  `json:"riskRaw"`
	PositionFeeRaw               int64  `json:"positionFeeRaw"`
	OpeningFeeRaw                int64  `json:"openingFeeRaw"`
	Asset                        string `json:"asset"`
	CustodyRef                   string `json:"custodyRef"`
	CustodyVersion               int64  `json:"custodyVersion"`
	CustodySHA256                string `json:"custodySha256"`
	TotalRaw                     string `json:"totalRaw"`
	HeldRaw                      string `json:"heldRaw"`
	OriginalWriterID             string `json:"originalWriterId"`
	OriginalWriterGeneration     int64  `json:"originalWriterGeneration"`
	SourceSequence               int64  `json:"sourceSequence"`
	BookSequence                 int64  `json:"bookSequence"`
	SourceSHA256                 string `json:"sourceSha256"`
	BookSHA256                   string `json:"bookSha256"`
	ReleaseAuthorityRef          string `json:"releaseAuthorityRef"`
	ReleaseAuthoritySHA256       string `json:"releaseAuthoritySha256"`
	CancelWriterID               string `json:"cancelWriterId"`
	CancelWriterGeneration       int64  `json:"cancelWriterGeneration"`
	CancelLeaseSHA256            string `json:"cancelLeaseSha256"`
	CheckpointRef                string `json:"checkpointRef"`
	ObservedUnix                 int64  `json:"observedUnix"`
	ExpiresUnix                  int64  `json:"expiresUnix"`
}

// HistoricalReleaseProofV1 binds the same canonical bytes independently under
// owner, release-authority, and actual current source/checkpoint roles. A
// signature alone neither provisions a cancellation lease nor proves custody.
type HistoricalReleaseProofV1 struct {
	OwnerSignature      []byte `json:"ownerSignature"`
	ReleaseSignature    []byte `json:"releaseSignature"`
	CheckpointSignature []byte `json:"checkpointSignature"`
}
type HistoricalReleasePinV1 struct {
	OwnerID, OwnerSignerRef, ReleaseSignerRef, CheckpointSignerRef                                string
	Owner, Release, Checkpoint                                                                    ed25519.PublicKey
	Lane, ReleaseRef, Symbol, AuthorityRef, AuthoritySHA256, WriterID, LeaseSHA256, CheckpointRef string
	ReleaseEpoch, WriterGeneration, LatestExpiryUnix                                              int64
}

func historicalAmountV1(s string) (*big.Int, bool) {
	if len(s) == 0 || len(s) > 38 || (len(s) > 1 && s[0] == '0') {
		return nil, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, false
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	return n, ok
}

func (p HistoricalReleasePlanV1) Validate() error {
	if p.Version != 1 || p.Asset != "BI2XUSD" || !ownerModeIDsV3(p.ActionRef, p.EffectID, p.ReleaseRef, p.OwnerID, p.ClientID, p.OrderID, p.OriginalPolicyRef, p.CustodyRef, p.OriginalWriterID, p.ReleaseAuthorityRef, p.CancelWriterID, p.CheckpointRef) ||
		!ownerModeDigestsV3(p.OriginalPlanSHA256, p.OriginalReserveReceiptSHA256, p.OriginalPolicySHA256, p.CustodySHA256, p.SourceSHA256, p.BookSHA256, p.ReleaseAuthoritySHA256, p.CancelLeaseSHA256) ||
		p.ReleaseEpoch <= 0 || p.OrderVersion <= 0 || p.OrderVersion == math.MaxInt64 || p.CustodyVersion <= 0 || p.CustodyVersion == math.MaxInt64 || p.OriginalWriterGeneration <= 0 || p.CancelWriterGeneration <= 0 || p.SourceSequence <= 0 || p.SourceSequence == math.MaxInt64 || p.BookSequence <= 0 || p.BookSequence == math.MaxInt64 || p.RemainingQtyRaw <= 0 || p.RiskRaw <= 0 || p.PositionFeeRaw < 0 || p.OpeningFeeRaw < 0 || p.ObservedUnix <= 0 || p.ExpiresUnix <= p.ObservedUnix {
		return ErrHistoricalReleaseV1
	}
	switch p.Lane {
	case "STOCK_ZERO_V3":
		if !ownerModeStockV3(p.Symbol) || p.OpeningFeeRaw != 0 || p.OriginalFeeTermsSHA256 != "" {
			return ErrHistoricalReleaseV1
		}
	case "STOCK_FEE_V1":
		if !ownerModeStockV3(p.Symbol) || !ownerModeValidDigestV3(p.OriginalFeeTermsSHA256) {
			return ErrHistoricalReleaseV1
		}
	case "BI2X_ONLY":
		if p.Symbol != "BI2X-BI2XUSD" || p.OpeningFeeRaw != 0 || p.OriginalFeeTermsSHA256 != "" {
			return ErrHistoricalReleaseV1
		}
	default:
		return ErrHistoricalReleaseV1
	}
	idraw, _ := json.Marshal([4]string{p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID})
	id := sha256.Sum256(idraw)
	if p.OrderID != "v2-"+hex.EncodeToString(id[:]) {
		return ErrHistoricalReleaseV1
	}
	held, ok := historicalAmountV1(p.HeldRaw)
	if !ok {
		return ErrHistoricalReleaseV1
	}
	total, ok := historicalAmountV1(p.TotalRaw)
	if !ok || held.Cmp(total) > 0 {
		return ErrHistoricalReleaseV1
	}
	if _, err := p.ReleasedHeld(); err != nil {
		return err
	}
	return nil
}
func (p HistoricalReleasePlanV1) ReleasedHeld() (string, error) {
	held, ok := historicalAmountV1(p.HeldRaw)
	if !ok || p.RiskRaw <= 0 || p.PositionFeeRaw < 0 || p.OpeningFeeRaw < 0 {
		return "", ErrHistoricalReleaseV1
	}
	sum := big.NewInt(p.RiskRaw)
	sum.Add(sum, big.NewInt(p.PositionFeeRaw))
	sum.Add(sum, big.NewInt(p.OpeningFeeRaw))
	if held.Cmp(sum) < 0 {
		return "", ErrHistoricalReleaseV1
	}
	return new(big.Int).Sub(held, sum).String(), nil
}
func EncodeHistoricalReleasePlanV1(p HistoricalReleasePlanV1) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}
func DecodeHistoricalReleasePlanV1(raw []byte) (HistoricalReleasePlanV1, error) {
	var p HistoricalReleasePlanV1
	if !ownerModeDecodeV3(raw, &p, 16384) || p.Validate() != nil {
		return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
	}
	return p, nil
}

func VerifyHistoricalReleasePlanV1(raw []byte, proof HistoricalReleaseProofV1, pin HistoricalReleasePinV1, now int64) (HistoricalReleasePlanV1, error) {
	if len(raw) == 0 || len(raw) > 16384 || len(proof.OwnerSignature) != 64 || len(proof.ReleaseSignature) != 64 || len(proof.CheckpointSignature) != 64 || len(pin.Owner) != 32 || len(pin.Release) != 32 || len(pin.Checkpoint) != 32 {
		return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
	}
	raw = bytes.Clone(raw)
	sigs := [][]byte{bytes.Clone(proof.OwnerSignature), bytes.Clone(proof.ReleaseSignature), bytes.Clone(proof.CheckpointSignature)}
	keys := []ed25519.PublicKey{bytes.Clone(pin.Owner), bytes.Clone(pin.Release), bytes.Clone(pin.Checkpoint)}
	p, err := DecodeHistoricalReleasePlanV1(raw)
	if err != nil || now <= 0 || p.ObservedUnix > now || p.ExpiresUnix <= now || p.ExpiresUnix > pin.LatestExpiryUnix || p.Lane != pin.Lane || p.ReleaseRef != pin.ReleaseRef || p.ReleaseEpoch != pin.ReleaseEpoch || p.Symbol != pin.Symbol || p.OwnerID != pin.OwnerID || p.ReleaseAuthorityRef != pin.AuthorityRef || p.ReleaseAuthoritySHA256 != pin.AuthoritySHA256 || p.CancelWriterID != pin.WriterID || p.CancelWriterGeneration != pin.WriterGeneration || p.CancelLeaseSHA256 != pin.LeaseSHA256 || p.CheckpointRef != pin.CheckpointRef {
		return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
	}
	refs := []string{pin.OwnerSignerRef, pin.ReleaseSignerRef, pin.CheckpointSignerRef}
	roles := []string{"owner", "release", "checkpoint"}
	for i, key := range keys {
		if !ownerModeIDsV3(refs[i]) || bytes.Equal(key, make([]byte, 32)) {
			return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
		}
		for j := 0; j < i; j++ {
			if refs[i] == refs[j] || bytes.Equal(key, keys[j]) {
				return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
			}
		}
		msg := append([]byte(HistoricalReleaseDomainV1+roles[i]+"\n"), raw...)
		if !ed25519.Verify(key, msg, sigs[i]) {
			return HistoricalReleasePlanV1{}, ErrHistoricalReleaseV1
		}
	}
	return p, nil
}

// The original native receipt is expected to come from independently verified
// same-transaction storage. This check validates exact arithmetic and original
// plan linkage; it is not a signer, reconciliation observation or proof of
// native origin.
type HistoricalReleaseReceiptV1 struct {
	Version                int    `json:"version"`
	Lane                   string `json:"lane"`
	PlanSHA256             string `json:"planSha256"`
	ActionRef              string `json:"actionRef"`
	EffectID               string `json:"effectId"`
	OrderID                string `json:"orderId"`
	OwnerID                string `json:"ownerId"`
	OrderVersionBefore     int64  `json:"orderVersionBefore"`
	OrderVersionAfter      int64  `json:"orderVersionAfter"`
	CustodyVersionBefore   int64  `json:"custodyVersionBefore"`
	CustodyVersionAfter    int64  `json:"custodyVersionAfter"`
	CustodySHA256Before    string `json:"custodySha256Before"`
	CustodySHA256After     string `json:"custodySha256After"`
	TotalBeforeRaw         string `json:"totalBeforeRaw"`
	TotalAfterRaw          string `json:"totalAfterRaw"`
	HeldBeforeRaw          string `json:"heldBeforeRaw"`
	HeldAfterRaw           string `json:"heldAfterRaw"`
	CanceledQtyRaw         int64  `json:"canceledQtyRaw"`
	RiskReleasedRaw        int64  `json:"riskReleasedRaw"`
	PositionFeeReleasedRaw int64  `json:"positionFeeReleasedRaw"`
	OpeningFeeReleasedRaw  int64  `json:"openingFeeReleasedRaw"`
	RevenueRaw             int64  `json:"revenueRaw"`
	FeeRaw                 int64  `json:"feeRaw"`
	TreasuryRaw            int64  `json:"treasuryRaw"`
	Status                 string `json:"status"`
}

func VerifyHistoricalReleaseReceiptV1(planRaw, original []byte) (HistoricalReleaseReceiptV1, error) {
	var r HistoricalReleaseReceiptV1
	if len(planRaw) == 0 || len(planRaw) > 16384 || len(original) == 0 || len(original) > 8192 {
		return r, ErrHistoricalReleaseV1
	}
	planRaw, original = bytes.Clone(planRaw), bytes.Clone(original)
	p, e := DecodeHistoricalReleasePlanV1(planRaw)
	if e != nil {
		return r, ErrHistoricalReleaseV1
	}
	// Native JSONB text retains the original bytes; strict field coverage,
	// no duplicate keys, no remarshal-as-original.
	if !ownerModeReadObjectV3(original, &r, "version", "lane", "planSha256", "actionRef", "effectId", "orderId", "ownerId", "orderVersionBefore", "orderVersionAfter", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw", "canceledQtyRaw", "riskReleasedRaw", "positionFeeReleasedRaw", "openingFeeReleasedRaw", "revenueRaw", "feeRaw", "treasuryRaw", "status") {
		return HistoricalReleaseReceiptV1{}, ErrHistoricalReleaseV1
	}
	held, e := p.ReleasedHeld()
	if e != nil || r.Version != 1 || r.Lane != p.Lane || r.PlanSHA256 != ownerModeDigestV3(planRaw) || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.OrderID != p.OrderID || r.OwnerID != p.OwnerID || r.OrderVersionBefore != p.OrderVersion || r.OrderVersionAfter != p.OrderVersion+1 || r.CustodyVersionBefore != p.CustodyVersion || r.CustodyVersionAfter != p.CustodyVersion+1 || r.CustodySHA256Before != p.CustodySHA256 || !ownerModeValidDigestV3(r.CustodySHA256After) || r.CustodySHA256After == r.CustodySHA256Before || r.TotalBeforeRaw != p.TotalRaw || r.TotalAfterRaw != p.TotalRaw || r.HeldBeforeRaw != p.HeldRaw || r.HeldAfterRaw != held || r.CanceledQtyRaw != p.RemainingQtyRaw || r.RiskReleasedRaw != p.RiskRaw || r.PositionFeeReleasedRaw != p.PositionFeeRaw || r.OpeningFeeReleasedRaw != p.OpeningFeeRaw || r.RevenueRaw != 0 || r.FeeRaw != 0 || r.TreasuryRaw != 0 || r.Status != "CANCELED" {
		return HistoricalReleaseReceiptV1{}, ErrHistoricalReleaseV1
	}
	return r, nil
}
