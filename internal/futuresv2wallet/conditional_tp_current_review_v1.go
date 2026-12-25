package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

// Exact independently admitted retained combined signature/original raw
// and complete resting protective roster proof. No guessed signature
// domain: external proof pins must come from legitimate independent source.
type ConditionalTPCurrentReviewPinV1 struct {
	Scope                                                                                                              ConditionalTPCurrentPinV1
	OriginalReadSHA256, IndependentCombinedProofSHA256, ProtectionRosterSHA256, IndependentProtectionRosterProofSHA256 string
}
type VerifiedConditionalTPCurrentV1 struct {
	scope ConditionalTPCurrentPinV1
	base  NativePlanVerifiedPrestateV1
	rows  []StockConditionalBookRowV1
	valid bool
}

func (v VerifiedConditionalTPCurrentV1) CurrentRows(now int64) ([]StockConditionalBookRowV1, bool) {
	if !v.valid || !conditionalStockCurrentV1(v.base, now) || now >= v.scope.ExpiresUnix {
		return nil, false
	}
	return append([]StockConditionalBookRowV1{}, v.rows...), true
}

// Correlate exact actual base read to already independently verified
// base prestate, exact combined checkpoint and independently expected
// complete protective roster (not reconstructed from the reply).
func VerifyConditionalTPCurrentV1(raw []byte, p ConditionalTPCurrentReviewPinV1, base NativePlanVerifiedPrestateV1, protection []StockConditionalBookRowV1, now int64) (VerifiedConditionalTPCurrentV1, error) {
	var z VerifiedConditionalTPCurrentV1
	fail := ErrConditionalTPCurrentV1
	s, ok := OwnConditionalTPCurrentPinV1(p.Scope)
	if !ok || len(raw) == 0 || len(raw) > ConditionalTPCurrentMaxV1 || protection == nil || len(protection) > 512 || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentCombinedProofSHA256, p.ProtectionRosterSHA256, p.IndependentProtectionRosterProofSHA256) || !conditionalStockCurrentV1(base, now) || conditionalHeadV1(base) != s.Head || s.ExpiresUnix > min(base.pin.ExpiresUnix, base.checkpoint.ExpiresUnix) || s.CombinedCheckpointRef == s.Head.CheckpointRef || s.CombinedSignerRef == base.pin.CheckpointSignerRef || s.CombinedSignerKeySHA256 == ownerModeDigestV3(base.pin.CheckpointSigner) {
		return z, fail
	}
	raw = bytes.Clone(raw)
	protection = append([]StockConditionalBookRowV1{}, protection...)
	roster, e := json.Marshal(protection)
	if e != nil || ownerModeDigestV3(roster) != p.ProtectionRosterSHA256 || ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	r, e := DecodeConditionalTPCurrentReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	rows, ok := compareStockConditionalBookV1(base, r.CombinedBookOriginal, stockConditionalBookComparisonPinV1{Head: s.Head, ConditionalSequence: s.ConditionalSequence, CombinedBookSHA256: s.CombinedBookSHA256, ExpiresUnix: s.ExpiresUnix}, protection, now)
	if !ok {
		return z, fail
	}
	return VerifiedConditionalTPCurrentV1{s, base, rows, true}, nil
}

// The voluntary taker's independently authenticated native no-protection
// proof must cover BOTH dormant SL and resting TP groups at this exact
// head. Combined Book omits dormant stops, so absence there is insufficient.
type ConditionalTPUnencumberedTakerPinV1 struct {
	Head                                                ConditionalProtectionHeadV1
	CombinedCheckpointRef, CombinedBookSHA256           string
	OwnerID, LotID                                      string
	LotVersion, RequestedQtyRaw                         int64
	ClosePlanSHA256, IndependentNoProtectionProofSHA256 string
}

// Exact ec5071e native 14-key match document. Unsigned proposal only;
// independent actual MATCH approval, owner/party/policy/clearing, durable
// group intent admission and native same-XID receipt still mandatory.
type ConditionalTPMatchProposalV1 struct {
	Version               int    `json:"version"`
	Type                  string `json:"type"`
	CombinedCheckpointRef string `json:"combinedCheckpointRef"`
	CombinedBookSHA256    string `json:"combinedBookSha256"`
	GroupRef              string `json:"groupRef"`
	MakerOrderID          string `json:"makerOrderId"`
	MakerVersion          int64  `json:"makerVersion"`
	TakerLotID            string `json:"takerLotId"`
	TakerLotVersion       int64  `json:"takerLotVersion"`
	TakerLimitRaw         int64  `json:"takerLimitRaw"`
	RequestedQtyRaw       int64  `json:"requestedQtyRaw"`
	ActualQtyRaw          int64  `json:"actualQtyRaw"`
	ActualPriceRaw        int64  `json:"actualPriceRaw"`
	ClosePlanSHA256       string `json:"closePlanSha256"`
}

func PrepareConditionalTPMatchV1(v VerifiedConditionalTPCurrentV1, pending VerifiedConditionalIntentV1, closePlan []byte, taker ConditionalTPUnencumberedTakerPinV1, nowMS int64) ([]byte, error) {
	fail := ErrConditionalTPCurrentV1
	now := nowMS / 1000
	rows, ok := v.CurrentRows(now)
	i, s, a := pending.intent, pending.state, pending.arm
	h := v.scope.Head
	if !ok || len(closePlan) == 0 || len(closePlan) > 16384 || !a.valid || len(pending.raw) == 0 || i.Role != "TP" || i.MarkSHA256 != "" || i.Head != h || nowMS < i.NotBeforeMS || nowMS >= i.ExpiresMS || i.Head != taker.Head || taker.CombinedCheckpointRef != v.scope.CombinedCheckpointRef || taker.CombinedBookSHA256 != v.scope.CombinedBookSHA256 || taker.ClosePlanSHA256 != i.ClosePlanSHA256 || !ownerModeDigestsV3(taker.IndependentNoProtectionProofSHA256) || !ownerModeIDsV3(taker.OwnerID, taker.LotID) || taker.RequestedQtyRaw <= 0 || pending.originalCheckpointSignerRef != v.base.pin.CheckpointSignerRef || pending.originalCheckpointSignerSHA256 != ownerModeDigestV3(v.base.pin.CheckpointSigner) {
		return nil, fail
	}
	// Combined signer is independent from actual owner/policy/group/mark
	// and original recovery, as required by native paired TP guard.
	for _, key := range []OwnerFeeSignerPinV1{a.pins.Owner, a.pins.Policy, a.pins.Group, a.pins.Mark} {
		if v.scope.CombinedSignerRef == key.Ref || v.scope.CombinedSignerKeySHA256 == ownerModeDigestV3(key.Key) {
			return nil, fail
		}
	}
	if v.scope.CombinedSignerRef == a.pins.OriginalRecoveryRef || v.scope.CombinedSignerKeySHA256 == a.pins.OriginalRecoveryKeySHA256 {
		return nil, fail
	}
	closePlan = bytes.Clone(closePlan)
	if ownerModeDigestV3(closePlan) != i.ClosePlanSHA256 {
		return nil, fail
	}
	p, e := DecodeAtomicV3ExitPlan(closePlan)
	if e != nil || p.Kind == "CANCEL" || p.Second == nil || p.Clearing == nil || p.MakerSide != a.grant.PositionSide || p.PriceRaw != a.grant.TakeProfitRaw || !conditionalLotMatchesV1(v.base, p.First) || !conditionalLotMatchesV1(v.base, *p.Second) {
		return nil, fail
	}
	leg, other := p.First, *p.Second
	if a.grant.PositionSide == "SHORT" {
		leg, other = other, leg
	}
	if leg.LotID != a.grant.LotID || other.LotID != taker.LotID || other.OwnerID != taker.OwnerID || other.Version != taker.LotVersion || taker.RequestedQtyRaw > other.QtyRaw || other.OwnerID == leg.OwnerID {
		return nil, fail
	}
	for _, r := range rows {
		if r.Kind == "REDUCE_ONLY_PROTECTION" && r.LotID == other.LotID {
			return nil, fail
		}
	}
	first, q, ok := firstCombinedTPV1(rows, i.WinningOrderID, other.OwnerID, a.grant.PositionSide, other.LimitRaw, taker.RequestedQtyRaw)
	if !ok || first.GroupRef != i.GroupRef || first.OwnerID != leg.OwnerID || first.LotID != leg.LotID || first.LotVersion != leg.Version || first.OrderVersion != s.GroupVersion || first.RemainingRaw != s.ProtectedRemainingRaw || first.PriceRaw != p.PriceRaw || q != i.QtyRaw {
		return nil, fail
	}
	actualQ := leg.QtyRaw
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		actualQ = p.CloseQtyRaw
	}
	if q != actualQ {
		return nil, fail
	}
	return json.Marshal(ConditionalTPMatchProposalV1{1, "ACTUAL_PAIRED_TP_MATCH", v.scope.CombinedCheckpointRef, v.scope.CombinedBookSHA256, first.GroupRef, first.ID, first.OrderVersion, other.LotID, other.Version, other.LimitRaw, taker.RequestedQtyRaw, q, first.PriceRaw, i.ClosePlanSHA256})
}
