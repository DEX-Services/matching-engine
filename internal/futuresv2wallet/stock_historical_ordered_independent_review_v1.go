package futuresv2wallet

import "bytes"

// These external authentication commitments must be independently retained
// and pre-admitted. They are not obtained by hashing the response just read,
// and the raw database correspondence cannot issue a publication grant.
// In particular, the original ordinary grant is historical prefix evidence,
// not current trading/writer authority. No new signature domain is inferred.
type HistoricalStockIndependentReviewPinV1 struct {
	Scope                                                                                                    HistoricalStockOrderedReviewScopeV1
	RawReviewSHA256, IndependentReadApprovalProofSHA256, IndependentHistoricalGrantProofSHA256               string
	IndependentOrdinaryGrantProofSHA256, IndependentPreviousCursorProofSHA256, IndependentSameXIDProofSHA256 string
	ActionRef, EffectID, NativeTxID, PlanSHA256, ReceiptSHA256, EventSHA256                                  string
	PreviousActor, PreviousNativeTxID                                                                        string
}

func OwnHistoricalStockIndependentReviewPinV1(p HistoricalStockIndependentReviewPinV1, now int64) (HistoricalStockIndependentReviewPinV1, bool) {
	var z HistoricalStockIndependentReviewPinV1
	s, ok := OwnHistoricalStockOrderedReviewScopeV1(p.Scope, now)
	if !ok || !ownerModeIDsV3(p.ActionRef, p.EffectID) || !historicReviewTxV1(p.NativeTxID) || !ownerModeDigestsV3(p.RawReviewSHA256, p.IndependentReadApprovalProofSHA256, p.IndependentHistoricalGrantProofSHA256, p.IndependentSameXIDProofSHA256, p.PlanSHA256, p.ReceiptSHA256, p.EventSHA256) {
		return z, false
	}
	if s.Pin.OrdinaryGrantEpoch == 0 {
		if p.IndependentOrdinaryGrantProofSHA256 != "" {
			return z, false
		}
	} else if !ownerModeDigestsV3(p.IndependentOrdinaryGrantProofSHA256) {
		return z, false
	}
	if s.Pin.PreviousDispatch == 0 {
		if p.PreviousActor != "" || p.PreviousNativeTxID != "" || p.IndependentPreviousCursorProofSHA256 != "" {
			return z, false
		}
	} else {
		switch p.PreviousActor {
		case "HISTORICAL_RELEASE_ONLY", "OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL", "EXIT_UNEQUAL_PAIRED":
		default:
			return z, false
		}
		if !historicReviewTxV1(p.PreviousNativeTxID) || !ownerModeDigestsV3(p.IndependentPreviousCursorProofSHA256) {
			return z, false
		}
	}
	p.Scope = s
	return p, true
}

// Opaque, read-only exact original event. No publisher/ACK/cursor or Book
// capability, grant issuance, or native commit-time certification.
type HistoricalStockVerifiedReviewV1 struct {
	event             []byte
	dispatch          int64
	observed, expires int64
}

func (v HistoricalStockVerifiedReviewV1) NativeEventForReview(now int64) (int64, string, []byte, bool) {
	if len(v.event) == 0 || now < v.observed || now >= v.expires {
		return 0, "", nil, false
	}
	return v.dispatch, "HISTORICAL_RELEASE_ONLY", bytes.Clone(v.event), true
}
func VerifyHistoricalStockIndependentReviewV1(raw []byte, p HistoricalStockIndependentReviewPinV1, now int64) (HistoricalStockVerifiedReviewV1, error) {
	var z HistoricalStockVerifiedReviewV1
	p, ok := OwnHistoricalStockIndependentReviewPinV1(p, now)
	if !ok || len(raw) == 0 || len(raw) > HistoricalStockOrderedReviewMaxV1 {
		return z, ErrHistoricalStockOrderedReviewV1
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.RawReviewSHA256 {
		return z, ErrHistoricalStockOrderedReviewV1
	}
	s := p.Scope
	r, e := DecodeHistoricalStockOrderedReviewV1(raw, s.Pin, s.CurrentProof, now)
	if e != nil || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.NativeTxID != p.NativeTxID || ownerModeDigestV3(r.PlanOriginal) != p.PlanSHA256 || ownerModeDigestV3(r.ReceiptOriginal) != p.ReceiptSHA256 || ownerModeDigestV3(r.EventOriginal) != p.EventSHA256 {
		return z, ErrHistoricalStockOrderedReviewV1
	}
	if s.Pin.PreviousDispatch > 0 {
		var prefix []historicalStockPrefixV1
		if !rnDecodeV1(r.PrefixOriginal, &prefix, 2<<20) || int64(len(prefix)) != s.Pin.PreviousDispatch {
			return z, ErrHistoricalStockOrderedReviewV1
		}
		prev := prefix[len(prefix)-1]
		if prev.Actor != p.PreviousActor || prev.NativeTxID != p.PreviousNativeTxID {
			return z, ErrHistoricalStockOrderedReviewV1
		}
	}
	return HistoricalStockVerifiedReviewV1{bytes.Clone(r.EventOriginal), r.DispatchNo, now, s.Pin.ExpiresUnix}, nil
}
