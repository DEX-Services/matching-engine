package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"io"
)

const OwnerFeeCheckpointDomainV5 = "BITDX_FUTURES_FEE_CHECKPOINT_V1\n"
const OwnerFeeRecoveryDomainV5 = "BITDX_FUTURES_FEE_RECOVERY_V1\n"
const OwnerFeeSourceVersionV5 = 5
const ownerFeeOutcomeMaxV1 = 2 << 20

type OwnerFeeCheckpointManifestV5 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}

func DecodeOwnerFeeCheckpointV5(raw []byte, p OwnerFeePlanV1) (OwnerFeeCheckpointManifestV5, error) {
	return decodeOwnerFeeCheckpointRecipientModeV5(raw, p, false)
}
func decodeOwnerFeeCheckpointRecipientModeV5(raw []byte, p OwnerFeePlanV1, current bool) (OwnerFeeCheckpointManifestV5, error) {
	var c OwnerFeeCheckpointManifestV5
	if !p.validateRecipientModeV1(current) || !ownerModeDecodeV3(raw, &c, 8192) {
		return c, ErrOwnerModeInvalidV3
	}
	i, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || c.Version != OwnerFeeSourceVersionV5 || c.Lane != OwnerFeeLaneV1 || c.CheckpointRef != i.CheckpointRef || c.ReleaseRef != i.Intent.ReleaseRef || c.ReleaseEpoch != i.Intent.ReleaseEpoch || c.Symbol != i.Intent.Symbol || c.WriterID != i.WriterID || c.WriterGeneration != i.WriterGeneration || c.SourceSequence != i.CheckpointSequence || c.BookSequence != i.BookSequence || c.SourceSHA256 != i.SourceHeadSHA256 || c.BookSHA256 != i.BookHeadSHA256 || c.ObservedUnix < 1 || c.ObservedUnix > i.ObservedUnix || c.ExpiresUnix < i.ExpiresUnix || c.ExpiresUnix > 999999999999 {
		return OwnerFeeCheckpointManifestV5{}, ErrOwnerModeInvalidV3
	}
	return c, nil
}

type OwnerFeeOriginalV1 struct {
	OriginalBytes  []byte `json:"originalBytes"`
	OriginalSHA256 string `json:"originalSha256"`
}
type OwnerFeeOutcomeV1 struct {
	Version                int                  `json:"version"`
	Lane                   string               `json:"lane"`
	OuterPlanSHA256        string               `json:"outerPlanSha256"`
	InnerPlanSHA256        string               `json:"innerPlanSha256"`
	Outcome                string               `json:"outcome"`
	RefusalReason          string               `json:"refusalReason"`
	DecisionUnix           int64                `json:"decisionUnix"`
	WriterGeneration       int64                `json:"writerGeneration"`
	FilledRaw              int64                `json:"filledRaw"`
	CanceledRaw            int64                `json:"canceledRaw"`
	RestingRaw             int64                `json:"restingRaw"`
	Reserve                *OwnerFeeOriginalV1  `json:"reserve"`
	Fills                  []OwnerFeeOriginalV1 `json:"fills"`
	Remainder              *OwnerFeeOriginalV1  `json:"remainder"`
	AtomicCommitRef        string               `json:"atomicCommitRef"`
	DecisionEvidenceSHA256 string               `json:"decisionEvidenceSha256"`
}
type OwnerFeeEffectReceiptV1 struct {
	Version         int                  `json:"version"`
	Lane            string               `json:"lane"`
	OuterPlanSHA256 string               `json:"outerPlanSha256"`
	EffectID        string               `json:"effectId"`
	CommandSHA256   string               `json:"commandSha256"`
	Maker           OwnerFeeOriginalV1   `json:"maker"`
	Taker           OwnerFeeOriginalV1   `json:"taker"`
	Postings        []OwnerFeeOriginalV1 `json:"postings"`
}

// Original PostgreSQL JSONB bytes are not canonical Go JSON. Exact closed
// key recognition plus original hash, with only explicitly typed nulls.
func feeReadOutcomeObjectV1(raw []byte, out any, keys []string, nullable map[string]bool) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return false
	}
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
	}
	fields := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		k, ok := tok.(string)
		if e != nil || !ok || !allowed[k] || fields[k] {
			return false
		}
		fields[k] = true
		var v json.RawMessage
		if d.Decode(&v) != nil || (!nullable[k] && bytes.Equal(bytes.TrimSpace(v), []byte("null"))) {
			return false
		}
	}
	if tok, e = d.Token(); e != nil || tok != json.Delim('}') || len(fields) != len(keys) {
		return false
	}
	if _, e = d.Token(); e != io.EOF {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF
}
func feeOriginalValidV1(o OwnerFeeOriginalV1, max int) bool {
	return len(o.OriginalBytes) > 0 && len(o.OriginalBytes) <= max && ownerModeValidDigestV3(o.OriginalSHA256) && ownerModeDigestV3(o.OriginalBytes) == o.OriginalSHA256
}
func feeOrderOriginalV1(o *OwnerFeeOriginalV1, planSHA string, p OwnerModePlanV3, termsSHA, kind string, qty int64) bool {
	if o == nil || !feeOriginalValidV1(*o, 8192) {
		return false
	}
	var r struct {
		Version                 int    `json:"version"`
		Lane                    string `json:"lane"`
		OuterPlanSHA256         string `json:"outerPlanSha256"`
		EffectID                string `json:"effectId"`
		Kind                    string `json:"kind"`
		TermsSHA256             string `json:"termsSha256"`
		OrderID                 string `json:"orderId"`
		OwnerID                 string `json:"ownerId"`
		CustodyRef              string `json:"custodyRef"`
		QtyRaw                  int64  `json:"qtyRaw"`
		PriceRaw                int64  `json:"priceRaw"`
		OrderVersionBefore      int64  `json:"orderVersionBefore"`
		OrderVersionAfter       int64  `json:"orderVersionAfter"`
		CustodyVersionBefore    int64  `json:"custodyVersionBefore"`
		CustodyVersionAfter     int64  `json:"custodyVersionAfter"`
		CustodySHA256Before     string `json:"custodySha256Before"`
		CustodySHA256After      string `json:"custodySha256After"`
		TotalBeforeRaw          string `json:"totalBeforeRaw"`
		TotalAfterRaw           string `json:"totalAfterRaw"`
		HeldBeforeRaw           string `json:"heldBeforeRaw"`
		HeldAfterRaw            string `json:"heldAfterRaw"`
		RemainingBeforeRaw      int64  `json:"remainingBeforeRaw"`
		RemainingAfterRaw       int64  `json:"remainingAfterRaw"`
		CeilingRaw              int64  `json:"ceilingRaw"`
		Leverage                int64  `json:"leverage"`
		PositionReserveRateRaw8 int64  `json:"positionReserveRateRaw8"`
		RiskBeforeRaw           int64  `json:"riskBeforeRaw"`
		RiskAfterRaw            int64  `json:"riskAfterRaw"`
		PositionFeeBeforeRaw    int64  `json:"positionFeeBeforeRaw"`
		PositionFeeAfterRaw     int64  `json:"positionFeeAfterRaw"`
		OpeningBeforeRaw        int64  `json:"openingBeforeRaw"`
		OpeningAfterRaw         int64  `json:"openingAfterRaw"`
		FeeRaw                  int64  `json:"feeRaw"`
		ReferralRaw             int64  `json:"referralRaw"`
		TreasuryRaw             int64  `json:"treasuryRaw"`
	}
	// fee order receipt intentionally represents native numeric(38,0) as strings.
	keys := []string{"version", "lane", "outerPlanSha256", "effectId", "kind", "termsSha256", "orderId", "ownerId", "custodyRef", "qtyRaw", "priceRaw", "orderVersionBefore", "orderVersionAfter", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw", "remainingBeforeRaw", "remainingAfterRaw", "ceilingRaw", "leverage", "positionReserveRateRaw8", "riskBeforeRaw", "riskAfterRaw", "positionFeeBeforeRaw", "positionFeeAfterRaw", "openingBeforeRaw", "openingAfterRaw", "feeRaw", "referralRaw", "treasuryRaw"}
	if !feeReadOutcomeObjectV1(o.OriginalBytes, &r, keys, nil) || r.Version != 1 || r.Lane != OwnerFeeLaneV1 || r.OuterPlanSHA256 != planSHA || r.TermsSHA256 != termsSHA || r.OrderID != p.Intent.OrderID || r.OwnerID != p.Intent.OwnerID || r.CustodyRef != p.Intent.CustodyRef || r.Kind != kind || r.QtyRaw != qty || r.CeilingRaw != p.Intent.MaxPriceRaw || r.Leverage != p.Intent.Leverage || r.FeeRaw != 0 || r.ReferralRaw != 0 || r.TreasuryRaw != 0 || r.TotalBeforeRaw != r.TotalAfterRaw || !ownerModeDigestsV3(r.CustodySHA256Before, r.CustodySHA256After) || r.CustodyVersionBefore < 1 || r.CustodyVersionBefore == 1<<63-1 || r.CustodyVersionAfter != r.CustodyVersionBefore+1 {
		return false
	}
	if kind == "reserve" {
		return p.Reserve != nil && r.EffectID == p.Reserve.EffectID && r.PriceRaw == p.Intent.MaxPriceRaw && r.OrderVersionBefore == 0 && r.OrderVersionAfter == 1 && r.CustodyVersionBefore == p.Intent.CustodyVersion && r.CustodySHA256Before == p.Intent.CustodySHA256 && r.RemainingBeforeRaw == 0 && r.RemainingAfterRaw == qty
	}
	return kind == "cancel" && p.Remainder != nil && r.EffectID == p.Remainder.EffectID && r.PriceRaw == 0 && r.OrderVersionBefore > 0 && r.OrderVersionBefore < 1<<63-1 && r.OrderVersionAfter == r.OrderVersionBefore+1 && r.RemainingBeforeRaw == qty && r.RemainingAfterRaw == 0 && r.RiskAfterRaw == 0 && r.PositionFeeAfterRaw == 0 && r.OpeningAfterRaw == 0
}
func feeEffectOriginalV1(o OwnerFeeOriginalV1, outerSHA string, p OwnerFeePlanV1, inner OwnerModePlanV3, n int) bool {
	if !feeOriginalValidV1(o, 65536) {
		return false
	}
	var e OwnerFeeEffectReceiptV1
	if !ownerModeReadObjectV3(o.OriginalBytes, &e, "version", "lane", "outerPlanSha256", "effectId", "commandSha256", "maker", "taker", "postings") ||
		e.Version != 1 || e.Lane != OwnerFeeLaneV1 || e.OuterPlanSHA256 != outerSHA || e.EffectID != inner.Fills[n].Effect.EffectID || e.CommandSHA256 != inner.Fills[n].Effect.CommandSHA256 || e.Postings == nil || len(e.Postings) > 4 {
		return false
	}
	// Nested wrapper duplicate/unknown keys cannot be normalized into valid
	// originals. Native conservation and independent source readback remain
	// separately required, not inferred from this structural check.
	var nested struct {
		Maker, Taker json.RawMessage
		Postings     []json.RawMessage
	}
	if json.Unmarshal(o.OriginalBytes, &nested) != nil || !ownerModeReadObjectV3(nested.Maker, &e.Maker, "originalBytes", "originalSha256") || !ownerModeReadObjectV3(nested.Taker, &e.Taker, "originalBytes", "originalSha256") || len(nested.Postings) != len(e.Postings) {
		return false
	}
	for i, raw := range nested.Postings {
		if !ownerModeReadObjectV3(raw, &e.Postings[i], "originalBytes", "originalSha256") || !feeOriginalValidV1(e.Postings[i], 8192) {
			return false
		}
	}
	for _, pair := range []struct {
		r                         OwnerFeeOriginalV1
		role, owner, order, terms string
		a                         OwnerFeeAllocationV1
	}{
		{e.Maker, "MAKER", inner.Fills[n].MakerOwnerID, inner.Fills[n].MakerOrderID, p.Fills[n].MakerTermsSHA256, p.Fills[n].MakerAllocation},
		{e.Taker, "TAKER", inner.Intent.OwnerID, inner.Intent.OrderID, p.TakerTermsSHA256, p.Fills[n].TakerAllocation},
	} {
		var r OwnerFeeLegReceiptV1
		if !feeOriginalValidV1(pair.r, 8192) || !feeReadOutcomeObjectV1(pair.r.OriginalBytes, &r, []string{"version", "lane", "outerPlanSha256", "effectId", "role", "termsSha256", "orderId", "ownerId", "custodyRef", "qtyRaw", "priceRaw", "orderVersionBefore", "orderVersionAfter", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw", "remainingBeforeRaw", "remainingAfterRaw", "ceilingRaw", "leverage", "positionReserveRateRaw8", "riskBeforeRaw", "riskAfterRaw", "positionFeeBeforeRaw", "positionFeeAfterRaw", "openingBeforeRaw", "openingAfterRaw", "lotId", "lotVersionAfter", "lotEntryNotionalRaw", "lotRiskRaw", "lotFeeRaw", "notionalRaw", "effectiveRateRaw8", "feeRaw", "referralRaw", "treasuryRaw"}, nil) ||
			r.Version != 1 || r.Lane != OwnerFeeLaneV1 || r.OuterPlanSHA256 != outerSHA || r.EffectID != e.EffectID || r.Role != pair.role || r.OwnerID != pair.owner || r.OrderID != pair.order || r.TermsSHA256 != pair.terms || r.QtyRaw != inner.Fills[n].QtyRaw || r.PriceRaw != inner.Fills[n].PriceRaw ||
			(OwnerFeeAllocationV1{r.NotionalRaw, r.EffectiveRateRaw8, r.FeeRaw, r.ReferralRaw, r.TreasuryRaw}) != pair.a {
			return false
		}
	}
	return true
}

// Decode exact native originals for structural correlation. Actual independent
// signed fee recovery and VerifyOwnerFeeFillReceiptConservationV1 must still
// authenticate real source/custody/recipient state before adopting a mirror.
func DecodeOwnerFeeOutcomeV1(raw, rawPlan []byte) (OwnerFeeOutcomeV1, error) {
	return decodeOwnerFeeOutcomeRecipientModeV1(raw, rawPlan, false)
}
func decodeOwnerFeeOutcomeRecipientModeV1(raw, rawPlan []byte, current bool) (OwnerFeeOutcomeV1, error) {
	var out OwnerFeeOutcomeV1
	if len(raw) == 0 || len(raw) > ownerFeeOutcomeMaxV1 || !feeReadOutcomeObjectV1(raw, &out, []string{"version", "lane", "outerPlanSha256", "innerPlanSha256", "outcome", "refusalReason", "decisionUnix", "writerGeneration", "filledRaw", "canceledRaw", "restingRaw", "reserve", "fills", "remainder", "atomicCommitRef", "decisionEvidenceSha256"}, map[string]bool{"reserve": true, "remainder": true}) {
		return out, ErrOwnerModeInvalidV3
	}
	p, e := decodeOwnerFeePlanRecipientModeV1(rawPlan, current)
	if e != nil {
		return OwnerFeeOutcomeV1{}, e
	}
	i, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || out.Version != 1 || out.Lane != OwnerFeeLaneV1 || out.OuterPlanSHA256 != ownerModeDigestV3(rawPlan) || out.InnerPlanSHA256 != p.InnerPlanSHA256 || out.RefusalReason != i.RefusalReason || out.DecisionUnix < i.ObservedUnix || out.DecisionUnix >= i.ExpiresUnix || out.WriterGeneration != i.WriterGeneration || !ownerModeValidDigestV3(out.DecisionEvidenceSHA256) || out.Fills == nil {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	if out.Outcome == "REFUSED" {
		if i.RefusalReason == "" || out.Reserve != nil || out.Remainder != nil || len(out.Fills) != 0 || out.FilledRaw != 0 || out.CanceledRaw != 0 || out.RestingRaw != 0 || out.AtomicCommitRef != "" {
			return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
		}
		return out, nil
	}
	if out.Outcome != "COMMITTED" || i.RefusalReason != "" || out.AtomicCommitRef != "fee-atomic-"+out.OuterPlanSHA256 || len(out.Fills) != len(p.Fills) || !feeOrderOriginalV1(out.Reserve, out.OuterPlanSHA256, i, p.TakerTermsSHA256, "reserve", i.Intent.QtyRaw) {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	var nested struct {
		Reserve, Remainder json.RawMessage
		Fills              []json.RawMessage
	}
	if json.Unmarshal(raw, &nested) != nil || !ownerModeReadObjectV3(nested.Reserve, out.Reserve, "originalBytes", "originalSha256") || len(nested.Fills) != len(out.Fills) {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	remaining := i.Intent.QtyRaw
	for n, f := range out.Fills {
		if !ownerModeReadObjectV3(nested.Fills[n], &out.Fills[n], "originalBytes", "originalSha256") || !feeEffectOriginalV1(f, out.OuterPlanSHA256, p, i, n) || i.Fills[n].QtyRaw > remaining {
			return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
		}
		remaining -= i.Fills[n].QtyRaw
	}
	if out.FilledRaw != i.Intent.QtyRaw-remaining {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	if i.Intent.PostOnly {
		if out.RestingRaw != remaining || out.CanceledRaw != 0 || out.Remainder != nil {
			return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
		}
	} else if remaining > 0 {
		if i.Intent.TimeInForce != "IOC" || out.RestingRaw != 0 || out.CanceledRaw != remaining || !feeOrderOriginalV1(out.Remainder, out.OuterPlanSHA256, i, p.TakerTermsSHA256, "cancel", remaining) || !ownerModeReadObjectV3(nested.Remainder, out.Remainder, "originalBytes", "originalSha256") {
			return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
		}
	} else if out.RestingRaw != 0 || out.CanceledRaw != 0 || out.Remainder != nil {
		return OwnerFeeOutcomeV1{}, ErrOwnerModeInvalidV3
	}
	return out, nil
}
