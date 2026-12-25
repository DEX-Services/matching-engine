package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"errors"
)

const StockPublicationActivePreflightPathV1 = "/internal/v3/futures/atomic/publication/preflight"
const StockPublicationHistoricalPreflightPathV1 = "/internal/v3/futures/historical-release/stock/ordered-preflight"
const StockPublicationPreflightProofMaxV1 = 32 << 20
const StockPublicationPreflightMaxV1 = 64 << 20
const StockPublicationActiveReviewModeV1 = "ACTIVE_STOCK_UNION"
const StockPublicationHistoricalReviewModeV1 = "HISTORICAL_STOCK_RELEASE_ONLY"
const StockPublicationPreflightKindV1 = "STOCK_V3_PUBLICATION_REVIEW_PREFLIGHT"
const StockPublicationPreflightHoldV1 = "ACTOR_AWARE_BROKER_RECEIPT_AND_CURSOR_UNAVAILABLE"

var ErrStockPublicationPreflightV1 = errors.New("invalid independently retained stock publication preflight")

// Physical identity is the exact immutable outbox row. It is deliberately
// not a legacy book-/close- EffectID, trade, command or Kafka receipt.
type StockPublicationPreflightReferenceV1 struct {
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	Symbol              string `json:"symbol"`
	AuthorityRef        string `json:"authorityRef"`
	GrantEpoch          int64  `json:"grantEpoch"`
	GrantSHA256         string `json:"grantSha256"`
	Destination         string `json:"destination"`
	PreviousDispatch    int64  `json:"previousDispatch"`
	PreviousEventSHA256 string `json:"previousEventSha256"`
	PreviousActor       string `json:"previousActor"`
	PreviousNativeTxID  string `json:"previousNativeTxID"`
	DispatchNo          int64  `json:"dispatchNo"`
	Actor               string `json:"actor"`
	ItemRef             string `json:"itemRef"`
	NativeTxID          string `json:"nativeTxID"`
	PlanSHA256          string `json:"planSha256"`
	OutcomeSHA256       string `json:"outcomeSha256"`
	EventSHA256         string `json:"eventSha256"`
}

// The immutable independently provisioned pin and exact retained proof bytes
// are transport inputs only. An independently authenticated original proof
// DTO must still be verified at the receiving worker; a digest is not a
// signer or broker receipt. The two reader modes are mutually exclusive.
type StockPublicationPreflightPinV1 struct {
	Mode                           string                               `json:"mode"`
	Active                         *StockUnionPublicationReviewPinV1    `json:"active"`
	Historical                     *HistoricalStockOrderedReviewScopeV1 `json:"historical"`
	Reference                      StockPublicationPreflightReferenceV1 `json:"reference"`
	NativeReviewSHA256             string                               `json:"nativeReviewSha256"`
	RetainedProofSHA256            string                               `json:"retainedProofSha256"`
	IndependentProofApprovalRef    string                               `json:"independentProofApprovalRef"`
	IndependentProofApprovalSHA256 string                               `json:"independentProofApprovalSha256"`
	ExpiresUnix                    int64                                `json:"expiresUnix"`
}

func stockPublicationKnownActorV1(k string) bool {
	return k == "OPEN_OWNER" || k == "OPEN_BOT" || k == "EXIT_OWNER" || k == "EXIT_BOT_CANCEL" || k == "EXIT_UNEQUAL_PAIRED"
}
func OwnStockPublicationPreflightPinV1(p StockPublicationPreflightPinV1, now int64) (StockPublicationPreflightPinV1, bool) {
	z := StockPublicationPreflightPinV1{}
	r := p.Reference
	if now < 1 || p.ExpiresUnix <= now || p.ExpiresUnix > 999999999999 || !ownerModeIDsV3(r.ReleaseRef, r.Symbol, r.Destination, r.ItemRef, p.IndependentProofApprovalRef) || !ownerModeStockV3(r.Symbol) || r.ReleaseEpoch < 1 || r.PreviousDispatch < 0 || r.PreviousDispatch >= 2048 || r.DispatchNo != r.PreviousDispatch+1 || !historicReviewTxV1(r.NativeTxID) || !ownerModeDigestsV3(r.GrantSHA256, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256, p.NativeReviewSHA256, p.RetainedProofSHA256, p.IndependentProofApprovalSHA256) || p.NativeReviewSHA256 == p.RetainedProofSHA256 || p.IndependentProofApprovalSHA256 == p.NativeReviewSHA256 || p.IndependentProofApprovalSHA256 == p.RetainedProofSHA256 {
		return z, false
	}
	if r.PreviousDispatch == 0 {
		if r.PreviousEventSHA256 != "" || r.PreviousActor != "" || r.PreviousNativeTxID != "" {
			return z, false
		}
	} else if !ownerModeDigestsV3(r.PreviousEventSHA256) || !historicReviewTxV1(r.PreviousNativeTxID) {
		return z, false
	}
	switch p.Mode {
	case StockPublicationActiveReviewModeV1:
		if p.Active == nil || p.Historical != nil {
			return z, false
		}
		a, ok := OwnStockUnionPublicationReviewPinV1(*p.Active)
		h := a.Head
		if !ok || p.ExpiresUnix > a.ExpiresUnix || r.AuthorityRef != "" || r.GrantEpoch != a.GrantEpoch || r.GrantSHA256 != a.GrantSHA256 || r.Destination != a.Destination || r.ReleaseRef != h.ReleaseRef || r.ReleaseEpoch != h.ReleaseEpoch || r.Symbol != h.Symbol || r.PreviousDispatch != a.PreviousDispatch || r.PreviousEventSHA256 != a.PreviousEventSHA256 || r.DispatchNo != a.NextDispatch || !stockPublicationKnownActorV1(r.Actor) || (r.PreviousDispatch > 0 && !stockPublicationKnownActorV1(r.PreviousActor)) || p.IndependentProofApprovalRef == a.ReadApprovalRef || p.IndependentProofApprovalSHA256 == a.ReadApprovalSHA256 {
			return z, false
		}
		p.Active = &a
	case StockPublicationHistoricalReviewModeV1:
		if p.Active != nil || p.Historical == nil {
			return z, false
		}
		h, ok := OwnHistoricalStockOrderedReviewScopeV1(*p.Historical, now)
		a := h.Pin
		o := a.Original
		if !ok || p.ExpiresUnix > a.ExpiresUnix || r.AuthorityRef != o.AuthorityRef || r.GrantEpoch != 0 || r.GrantSHA256 != a.GrantSHA256 || r.Destination != a.Destination || r.ReleaseRef != o.ReleaseRef || r.ReleaseEpoch != o.ReleaseEpoch || r.Symbol != o.Symbol || r.PreviousDispatch != a.PreviousDispatch || r.PreviousEventSHA256 != a.PreviousEventSHA256 || r.DispatchNo != a.NextDispatch || r.Actor != "HISTORICAL_RELEASE_ONLY" || (r.PreviousDispatch > 0 && !stockPublicationKnownActorV1(r.PreviousActor) && r.PreviousActor != "HISTORICAL_RELEASE_ONLY") || p.IndependentProofApprovalRef == a.ApprovalRef || p.IndependentProofApprovalSHA256 == a.ApprovalSHA256 {
			return z, false
		}
		p.Historical = &h
	default:
		return z, false
	}
	return p, true
}
func ValidStockPublicationPreflightProofV1(raw []byte, p StockPublicationPreflightPinV1, now int64) bool {
	if len(raw) == 0 || len(raw) > StockPublicationPreflightProofMaxV1 {
		return false
	}
	p, ok := OwnStockPublicationPreflightPinV1(p, now)
	if !ok {
		return false
	}
	raw = bytes.Clone(raw)
	return raw[0] == '{' && raw[len(raw)-1] == '}' && json.Valid(raw) && ownerModeDigestV3(raw) == p.RetainedProofSHA256
}
func stockPublicationPreflightReferenceV1(raw []byte, p StockPublicationPreflightPinV1, now int64) (StockPublicationPreflightReferenceV1, bool) {
	z := StockPublicationPreflightReferenceV1{}
	if len(raw) == 0 || len(raw) > HistoricalStockOrderedReviewMaxV1 || ownerModeDigestV3(raw) != p.NativeReviewSHA256 {
		return z, false
	}
	if p.Mode == StockPublicationActiveReviewModeV1 {
		r, e := DecodeStockUnionPublicationReviewV1(raw, *p.Active, now)
		if e != nil || !r.ReviewOnly || r.PublicationAuthorized {
			return z, false
		}
		h := r.Head
		return StockPublicationPreflightReferenceV1{h.ReleaseRef, h.ReleaseEpoch, h.Symbol, "", r.GrantEpoch, r.GrantSHA256, r.Destination, r.PreviousDispatch, r.PreviousEventSHA256, r.PreviousActor, r.PreviousNativeTxID, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256}, true
	}
	if p.Mode == StockPublicationHistoricalReviewModeV1 {
		h := p.Historical
		r, e := DecodeHistoricalStockOrderedReviewV1(raw, h.Pin, h.CurrentProof, now)
		if e != nil {
			return z, false
		}
		prevActor, prevTx := "", ""
		if r.PreviousDispatch > 0 {
			var prefix []historicalStockPrefixV1
			if !rnDecodeV1(r.PrefixOriginal, &prefix, 2<<20) || int64(len(prefix)) != r.PreviousDispatch {
				return z, false
			}
			prev := prefix[len(prefix)-1]
			prevActor, prevTx = prev.Actor, prev.NativeTxID
		}
		return StockPublicationPreflightReferenceV1{r.ReleaseRef, r.ReleaseEpoch, r.Symbol, r.AuthorityRef, 0, r.GrantSHA256, r.Destination, r.PreviousDispatch, h.Pin.PreviousEventSHA256, prevActor, prevTx, r.DispatchNo, "HISTORICAL_RELEASE_ONLY", r.ActionRef, r.NativeTxID, ownerModeDigestV3(r.PlanOriginal), ownerModeDigestV3(r.ReceiptOriginal), ownerModeDigestV3(r.EventOriginal)}, true
	}
	return z, false
}

type StockPublicationPreflightV1 struct {
	Version                        int                                  `json:"version"`
	Kind                           string                               `json:"kind"`
	Mode                           string                               `json:"mode"`
	Reference                      StockPublicationPreflightReferenceV1 `json:"reference"`
	NativeReviewOriginal           []byte                               `json:"nativeReviewOriginal"`
	RetainedProofOriginal          []byte                               `json:"retainedProofOriginal"`
	RetainedProofSHA256            string                               `json:"retainedProofSha256"`
	IndependentProofApprovalRef    string                               `json:"independentProofApprovalRef"`
	IndependentProofApprovalSHA256 string                               `json:"independentProofApprovalSha256"`
	ExpiresUnix                    int64                                `json:"expiresUnix"`
	PublicationAuthorized          bool                                 `json:"publicationAuthorized"`
	AckAuthorized                  bool                                 `json:"ackAuthorized"`
	HoldReason                     string                               `json:"holdReason"`
}

func validateStockPublicationPreflightV1(r StockPublicationPreflightV1, p StockPublicationPreflightPinV1, now int64) bool {
	if r.Version != 1 || r.Kind != StockPublicationPreflightKindV1 || r.Mode != p.Mode || r.Reference != p.Reference || r.ExpiresUnix != p.ExpiresUnix || r.PublicationAuthorized || r.AckAuthorized || r.HoldReason != StockPublicationPreflightHoldV1 || r.RetainedProofSHA256 != p.RetainedProofSHA256 || r.IndependentProofApprovalRef != p.IndependentProofApprovalRef || r.IndependentProofApprovalSHA256 != p.IndependentProofApprovalSHA256 || !ValidStockPublicationPreflightProofV1(r.RetainedProofOriginal, p, now) {
		return false
	}
	ref, ok := stockPublicationPreflightReferenceV1(r.NativeReviewOriginal, p, now)
	return ok && ref == p.Reference
}

// All native raw bytes and proof inputs are immutable owned snapshots.
// This envelope cannot produce a legacy broker event, send or ACK.
func EncodeStockPublicationPreflightV1(first, second, proof []byte, p StockPublicationPreflightPinV1, now int64) ([]byte, error) {
	p, ok := OwnStockPublicationPreflightPinV1(p, now)
	if !ok || len(first) == 0 || len(first) > HistoricalStockOrderedReviewMaxV1 || len(first) != len(second) || len(proof) == 0 || len(proof) > StockPublicationPreflightProofMaxV1 {
		return nil, ErrStockPublicationPreflightV1
	}
	first, second, proof = bytes.Clone(first), bytes.Clone(second), bytes.Clone(proof)
	if !bytes.Equal(first, second) {
		return nil, ErrStockPublicationPreflightV1
	}
	r := StockPublicationPreflightV1{1, StockPublicationPreflightKindV1, p.Mode, p.Reference, first, proof, p.RetainedProofSHA256, p.IndependentProofApprovalRef, p.IndependentProofApprovalSHA256, p.ExpiresUnix, false, false, StockPublicationPreflightHoldV1}
	if !validateStockPublicationPreflightV1(r, p, now) {
		return nil, ErrStockPublicationPreflightV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > StockPublicationPreflightMaxV1 {
		return nil, ErrStockPublicationPreflightV1
	}
	return raw, nil
}
func DecodeStockPublicationPreflightV1(raw []byte, p StockPublicationPreflightPinV1, now int64) (StockPublicationPreflightV1, error) {
	var r StockPublicationPreflightV1
	p, ok := OwnStockPublicationPreflightPinV1(p, now)
	if !ok || len(raw) == 0 || len(raw) > StockPublicationPreflightMaxV1 {
		return r, ErrStockPublicationPreflightV1
	}
	if !ownerModeDecodeV3(bytes.Clone(raw), &r, StockPublicationPreflightMaxV1) || !validateStockPublicationPreflightV1(r, p, now) {
		return StockPublicationPreflightV1{}, ErrStockPublicationPreflightV1
	}
	return r, nil
}
