package futuresv2wallet

import (
	"math/big"
)

// Source-only peer validation for the distinct STOCK_FEE_V1 native original
// receipts. These types do NOT supply the actual receipts, custody heads,
// role/approval verification, recipient enrollment or a transaction. All
// proof arguments must come from independently authenticated original
// same-Tx native witness/readback, not from the submitted response.
const ownerFeeReceiptMaxV1 = 8192

type OwnerFeeLegReceiptV1 struct {
	Version                 int    `json:"version"`
	Lane                    string `json:"lane"`
	OuterPlanSHA256         string `json:"outerPlanSha256"`
	EffectID                string `json:"effectId"`
	Role                    string `json:"role"`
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
	LotID                   string `json:"lotId"`
	LotVersionAfter         int64  `json:"lotVersionAfter"`
	LotEntryNotionalRaw     int64  `json:"lotEntryNotionalRaw"`
	LotRiskRaw              int64  `json:"lotRiskRaw"`
	LotFeeRaw               int64  `json:"lotFeeRaw"`
	NotionalRaw             int64  `json:"notionalRaw"`
	EffectiveRateRaw8       int64  `json:"effectiveRateRaw8"`
	FeeRaw                  int64  `json:"feeRaw"`
	ReferralRaw             int64  `json:"referralRaw"`
	TreasuryRaw             int64  `json:"treasuryRaw"`
}

// Native independently verified locked order/policy, not receipt claims or
// mutable request fields. Custody digest includes the actual row identity
// and revision. The policy proof must also bind actual fee configuration,
// discount, account class and permanent referral/recipient entitlement.
type OwnerFeeLegPolicyV1 struct {
	OrderID, OwnerID, CustodyRef, Side, PolicyRef, PolicySHA256, TermsSHA256 string
	LimitPriceRaw, CeilingRaw, Leverage, PositionReserveRateRaw8             int64
}
type OwnerFeeLegStateV1 struct {
	OrderVersion, CustodyVersion                      int64
	CustodySHA256, TotalRaw, HeldRaw                  string
	RemainingRaw, RiskRaw, PositionFeeRaw, OpeningRaw int64
}
type OwnerFeeNativeLegProofV1 struct {
	OriginalSHA256                                              string
	Policy                                                      OwnerFeeLegPolicyV1
	Before, After                                               OwnerFeeLegStateV1
	LotID                                                       string
	LotVersionAfter, LotEntryNotionalRaw, LotRiskRaw, LotFeeRaw int64
}

type OwnerFeeRecipientPostingV1 struct {
	Version              int    `json:"version"`
	Lane                 string `json:"lane"`
	OuterPlanSHA256      string `json:"outerPlanSha256"`
	EffectID             string `json:"effectId"`
	Role                 string `json:"role"`
	Kind                 string `json:"kind"`
	RecipientID          string `json:"recipientId"`
	CustodyRef           string `json:"custodyRef"`
	ApprovalRef          string `json:"approvalRef"`
	ApprovalSHA256       string `json:"approvalSha256"`
	CustodyVersionBefore int64  `json:"custodyVersionBefore"`
	CustodyVersionAfter  int64  `json:"custodyVersionAfter"`
	CustodySHA256Before  string `json:"custodySha256Before"`
	CustodySHA256After   string `json:"custodySha256After"`
	CreditedBeforeRaw    string `json:"creditedBeforeRaw"`
	CreditedAfterRaw     string `json:"creditedAfterRaw"`
	CreditRaw            int64  `json:"creditRaw"`
}
type OwnerFeeRecipientHeadV1 struct {
	Recipient   OwnerFeeRecipientV1
	CreditedRaw string
}

func feeDecimal38V1(s string) (*big.Int, bool) {
	if len(s) == 0 || len(s) > 38 || len(s) > 1 && s[0] == '0' {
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
func feeSumV1(values ...int64) *big.Int {
	n := new(big.Int)
	for _, v := range values {
		n.Add(n, big.NewInt(v))
	}
	return n
}
func feeNextV1(before, after int64) bool { return before >= 0 && before < 1<<63-1 && after == before+1 }
func feeStateValidV1(s OwnerFeeLegStateV1) bool {
	t, tOK := feeDecimal38V1(s.TotalRaw)
	h, hOK := feeDecimal38V1(s.HeldRaw)
	return tOK && hOK && t.Cmp(h) >= 0 && s.OrderVersion >= 0 && s.CustodyVersion > 0 && ownerModeDigestsV3(s.CustodySHA256) &&
		s.RemainingRaw >= 0 && s.RiskRaw >= 0 && s.PositionFeeRaw >= 0 && s.OpeningRaw >= 0 &&
		feeSumV1(s.RiskRaw, s.PositionFeeRaw, s.OpeningRaw).Cmp(h) <= 0 &&
		(s.RemainingRaw > 0 && s.RiskRaw > 0 || s.RemainingRaw == 0 && s.RiskRaw == 0 && s.PositionFeeRaw == 0 && s.OpeningRaw == 0)
}
func feePolicyValidV1(t OwnerFeeTermsV1, p OwnerFeeLegPolicyV1) bool {
	raw, e := EncodeOwnerFeeTermsV1(t)
	return e == nil && ownerModeDigestV3(raw) == p.TermsSHA256 && p.OwnerID == t.OwnerID && p.PolicyRef == t.PolicyRef && p.PolicySHA256 == t.PolicySHA256 &&
		ownerModeIDsV3(p.OrderID, p.OwnerID, p.CustodyRef) && ownerModeDigestsV3(p.TermsSHA256) &&
		(p.Side == "LONG" || p.Side == "SHORT") && p.CeilingRaw > 0 && p.LimitPriceRaw >= 0 && p.LimitPriceRaw <= p.CeilingRaw &&
		p.Leverage >= 1 && p.Leverage <= 100 && validFeeRateV1(p.PositionReserveRateRaw8)
}
func feePositionHoldV1(n, lev, rate int64) (int64, int64, bool) {
	if n <= 0 || lev < 1 || lev > 100 || !validFeeRateV1(rate) {
		return 0, 0, false
	}
	risk, ok := feeMulDivV1(n, 1, lev, true)
	f, fOK := feeMulDivV1(n, rate, feeRateScaleV1, true)
	return risk, f, ok && fOK && risk > 0 && feeSumV1(risk, f).IsInt64()
}
func feeRemainderHoldsV1(t OwnerFeeTermsV1, p OwnerFeeLegPolicyV1, q int64) (int64, int64, int64, bool) {
	if q == 0 {
		return 0, 0, 0, true
	}
	if q < 0 {
		return 0, 0, 0, false
	}
	n, ok := feeMulDivV1(q, p.CeilingRaw, feeNotionalDenV1, true)
	if !ok {
		return 0, 0, 0, false
	}
	r, f, ok := feePositionHoldV1(n, p.Leverage, p.PositionReserveRateRaw8)
	o, oOK := t.OpeningFeeReserve(q, p.CeilingRaw)
	return r, f, o, ok && oOK
}

// Pure reserve/cancel state equation support for the forthcoming separate
// native order-only receipt. The caller still binds the exact reserve or
// remainder effect identity, approved qty, actual original/canonical receipt,
// current lease, own order and same-transaction state. No revenue generated,
// no position/other component borrowed, no authority created.
func CheckOwnerFeeOrderOnlyV1(kind string, qty int64, t OwnerFeeTermsV1, p OwnerFeeLegPolicyV1, b, a OwnerFeeLegStateV1, revenue, referral, treasury int64) bool {
	if !feePolicyValidV1(t, p) || !feeStateValidV1(b) || !feeStateValidV1(a) || qty <= 0 ||
		revenue != 0 || referral != 0 || treasury != 0 || b.TotalRaw != a.TotalRaw ||
		!feeNextV1(b.OrderVersion, a.OrderVersion) || !feeNextV1(b.CustodyVersion, a.CustodyVersion) || b.CustodySHA256 == a.CustodySHA256 {
		return false
	}
	bh, _ := feeDecimal38V1(b.HeldRaw)
	ah, _ := feeDecimal38V1(a.HeldRaw)
	switch kind {
	case "reserve":
		r, f, o, ok := feeRemainderHoldsV1(t, p, qty)
		return ok && b.OrderVersion == 0 && b.RemainingRaw == 0 && a.RemainingRaw == qty &&
			a.RiskRaw == r && a.PositionFeeRaw == f && a.OpeningRaw == o && new(big.Int).Add(bh, feeSumV1(r, f, o)).Cmp(ah) == 0
	case "cancel":
		return b.OrderVersion > 0 && b.RemainingRaw == qty && a.RemainingRaw == 0 &&
			new(big.Int).Sub(bh, feeSumV1(b.RiskRaw, b.PositionFeeRaw, b.OpeningRaw)).Cmp(ah) == 0
	default:
		return false
	}
}

func feeReceiptStatesMatchV1(r OwnerFeeLegReceiptV1, b, a OwnerFeeLegStateV1) bool {
	return r.OrderVersionBefore == b.OrderVersion && r.OrderVersionAfter == a.OrderVersion &&
		r.CustodyVersionBefore == b.CustodyVersion && r.CustodyVersionAfter == a.CustodyVersion &&
		r.CustodySHA256Before == b.CustodySHA256 && r.CustodySHA256After == a.CustodySHA256 &&
		r.TotalBeforeRaw == b.TotalRaw && r.TotalAfterRaw == a.TotalRaw && r.HeldBeforeRaw == b.HeldRaw && r.HeldAfterRaw == a.HeldRaw &&
		r.RemainingBeforeRaw == b.RemainingRaw && r.RemainingAfterRaw == a.RemainingRaw &&
		r.RiskBeforeRaw == b.RiskRaw && r.RiskAfterRaw == a.RiskRaw && r.PositionFeeBeforeRaw == b.PositionFeeRaw && r.PositionFeeAfterRaw == a.PositionFeeRaw &&
		r.OpeningBeforeRaw == b.OpeningRaw && r.OpeningAfterRaw == a.OpeningRaw
}
func feeVerifyLegV1(raw []byte, planSHA string, inner OwnerModePlanV3, f OwnerModeFillV3, wire OwnerFeeFillV1, t OwnerFeeTermsV1, termsSHA, role string, proof OwnerFeeNativeLegProofV1, makerPrehead feeCustodyStepV1) bool {
	var r OwnerFeeLegReceiptV1
	if len(raw) == 0 || len(raw) > ownerFeeReceiptMaxV1 ||
		!ownerModeReadObjectV3(raw, &r, "version", "lane", "outerPlanSha256", "effectId", "role", "termsSha256", "orderId", "ownerId", "custodyRef",
			"qtyRaw", "priceRaw", "orderVersionBefore", "orderVersionAfter", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After",
			"totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw", "remainingBeforeRaw", "remainingAfterRaw", "ceilingRaw", "leverage", "positionReserveRateRaw8",
			"riskBeforeRaw", "riskAfterRaw", "positionFeeBeforeRaw", "positionFeeAfterRaw", "openingBeforeRaw", "openingAfterRaw", "lotId", "lotVersionAfter",
			"lotEntryNotionalRaw", "lotRiskRaw", "lotFeeRaw", "notionalRaw", "effectiveRateRaw8", "feeRaw", "referralRaw", "treasuryRaw") ||
		!ownerModeDigestsV3(proof.OriginalSHA256) || ownerModeDigestV3(raw) != proof.OriginalSHA256 {
		return false
	}
	p, b, a := proof.Policy, proof.Before, proof.After
	if !feePolicyValidV1(t, p) || p.TermsSHA256 != termsSHA || !feeStateValidV1(b) || !feeStateValidV1(a) ||
		!feeNextV1(b.OrderVersion, a.OrderVersion) || b.OrderVersion <= 0 || !feeNextV1(b.CustodyVersion, a.CustodyVersion) ||
		b.CustodySHA256 == a.CustodySHA256 || f.QtyRaw <= 0 || f.QtyRaw > b.RemainingRaw || f.PriceRaw > p.CeilingRaw || a.RemainingRaw != b.RemainingRaw-f.QtyRaw {
		return false
	}
	expected := wire.MakerAllocation
	switch role {
	case "MAKER":
		if p.OrderID != f.MakerOrderID || p.OwnerID != f.MakerOwnerID || p.Side != f.MakerSide || p.PolicySHA256 != f.MakerPolicySHA256 ||
			b.OrderVersion != f.MakerOrderVersion || makerPrehead.version != f.MakerCustodyVersion || makerPrehead.digest != f.MakerCustodySHA256 ||
			b.RemainingRaw != f.MakerAvailableQtyRaw || p.LimitPriceRaw != f.PriceRaw {
			return false
		}
	case "TAKER":
		expected = wire.TakerAllocation
		if p.OrderID != inner.Intent.OrderID || p.OwnerID != inner.Intent.OwnerID || p.CustodyRef != inner.Intent.CustodyRef || p.Side != inner.Intent.Side ||
			p.PolicyRef != inner.Intent.PolicyRef || p.PolicySHA256 != inner.Intent.PolicySHA256 || p.CeilingRaw != inner.Intent.MaxPriceRaw ||
			p.Leverage != inner.Intent.Leverage || p.LimitPriceRaw != inner.Intent.LimitPriceRaw {
			return false
		}
	default:
		return false
	}
	got, ok := t.Allocation(role, f.QtyRaw, f.PriceRaw)
	if !ok || got != expected || r.Version != OwnerFeeVersionV1 || r.Lane != OwnerFeeLaneV1 || r.OuterPlanSHA256 != planSHA ||
		r.EffectID != f.Effect.EffectID || r.Role != role || r.TermsSHA256 != termsSHA || r.OrderID != p.OrderID || r.OwnerID != p.OwnerID || r.CustodyRef != p.CustodyRef ||
		r.QtyRaw != f.QtyRaw || r.PriceRaw != f.PriceRaw || r.CeilingRaw != p.CeilingRaw || r.Leverage != p.Leverage || r.PositionReserveRateRaw8 != p.PositionReserveRateRaw8 ||
		!feeReceiptStatesMatchV1(r, b, a) || r.NotionalRaw != got.NotionalRaw || r.EffectiveRateRaw8 != got.EffectiveRateRaw8 || r.FeeRaw != got.FeeRaw || r.ReferralRaw != got.ReferralRaw || r.TreasuryRaw != got.TreasuryRaw {
		return false
	}
	er, ef, ok := feePositionHoldV1(got.NotionalRaw, p.Leverage, p.PositionReserveRateRaw8)
	rr, rf, ro, rOK := feeRemainderHoldsV1(t, p, a.RemainingRaw)
	if !ok || !rOK || r.LotID != f.TradeID+":"+p.Side || r.LotID != proof.LotID || r.LotVersionAfter != 1 || r.LotVersionAfter != proof.LotVersionAfter ||
		r.LotEntryNotionalRaw != got.NotionalRaw || r.LotEntryNotionalRaw != proof.LotEntryNotionalRaw || r.LotRiskRaw != er || r.LotRiskRaw != proof.LotRiskRaw ||
		r.LotFeeRaw != ef || r.LotFeeRaw != proof.LotFeeRaw || a.RiskRaw != rr || a.PositionFeeRaw != rf || a.OpeningRaw != ro {
		return false
	}
	// Three separate component budgets. No funding from released risk or
	// prospective referral credit to make up one missing opening-fee atom.
	if feeSumV1(er, rr).Cmp(big.NewInt(b.RiskRaw)) > 0 || feeSumV1(ef, rf).Cmp(big.NewInt(b.PositionFeeRaw)) > 0 ||
		feeSumV1(got.FeeRaw, ro).Cmp(big.NewInt(b.OpeningRaw)) > 0 {
		return false
	}
	bt, _ := feeDecimal38V1(b.TotalRaw)
	at, _ := feeDecimal38V1(a.TotalRaw)
	bh, _ := feeDecimal38V1(b.HeldRaw)
	ah, _ := feeDecimal38V1(a.HeldRaw)
	if new(big.Int).Sub(bt, big.NewInt(got.FeeRaw)).Cmp(at) != 0 {
		return false
	}
	wantHeld := new(big.Int).Sub(bh, feeSumV1(b.RiskRaw, b.PositionFeeRaw, b.OpeningRaw))
	wantHeld.Add(wantHeld, feeSumV1(er, ef, rr, rf, ro))
	return wantHeld.Cmp(ah) == 0
}

type feeCustodyStepV1 struct {
	version             int64
	digest, total, held string
}

func feeCustodyStepOfV1(s OwnerFeeLegStateV1) feeCustodyStepV1 {
	return feeCustodyStepV1{s.CustodyVersion, s.CustodySHA256, s.TotalRaw, s.HeldRaw}
}

type feeExpectedPostingV1 struct {
	effect, role, kind string
	recipient          OwnerFeeRecipientV1
	amount             int64
}

func feeAppendPostingsV1(out []feeExpectedPostingV1, effect, role string, t OwnerFeeTermsV1, a OwnerFeeAllocationV1) []feeExpectedPostingV1 {
	if t.Referral != nil {
		out = append(out, feeExpectedPostingV1{effect, role, "REFERRAL", *t.Referral, a.ReferralRaw})
	}
	return append(out, feeExpectedPostingV1{effect, role, "TREASURY", t.Treasury, a.TreasuryRaw})
}
func feeHeadValidV1(h OwnerFeeRecipientHeadV1) bool {
	_, ok := feeDecimal38V1(h.CreditedRaw)
	return ok && feeRecipientValidV1(h.Recipient)
}

// PostgreSQL JSONB::text key order and spacing are preserved. Strict closed
// JSON object shape/types are decoded without Go reserialization; the original
// byte SHA must equal its independently authenticated storage pin.
// Validate actual native ORIGINAL per-leg receipts, ordered MAKER then
// TAKER for every exact plan fill, and original per-role fee postings,
// referral (only when admitted) then treasury. Heads/tails and all
// original byte hashes must be independently authenticated from the actual
// immutable native storage + same-Tx witness by the caller. This helper
// cannot certify that coordinate or actual independent authority by itself.
// Do not use it in lieu of native role, current lease, source/checkpoint,
// receipt/outbox, reserve/cancel and complete post-image verification.
func VerifyOwnerFeeFillReceiptConservationV1(rawPlan []byte, legOriginals [][]byte, proofs []OwnerFeeNativeLegProofV1,
	postingOriginals [][]byte, postingSHA256 []string, heads, tails []OwnerFeeRecipientHeadV1) bool {
	return verifyOwnerFeeFillConservationRecipientModeV1(rawPlan, legOriginals, proofs, postingOriginals, postingSHA256, heads, tails, nil)
}
func verifyOwnerFeeFillConservationRecipientModeV1(rawPlan []byte, legOriginals [][]byte, proofs []OwnerFeeNativeLegProofV1, postingOriginals [][]byte, postingSHA256 []string, heads, tails []OwnerFeeRecipientHeadV1, currentProof *VerifiedOwnerFeeCurrentRecipientsV1) bool {
	p, e := decodeOwnerFeePlanRecipientModeV1(rawPlan, currentProof != nil)
	if e != nil || len(legOriginals) != 2*len(p.Fills) || len(proofs) != len(legOriginals) ||
		len(postingSHA256) != len(postingOriginals) || len(postingOriginals) > 4*len(p.Fills) {
		return false
	}
	inner, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil {
		return false
	}
	taker, e := DecodeOwnerFeeTermsV1(p.TakerTerms)
	if e != nil {
		return false
	}
	planSHA := ownerModeDigestV3(rawPlan)
	planRecipients := map[string]OwnerFeeRecipientV1{}
	addRecipients := func(t OwnerFeeTermsV1) {
		planRecipients[t.Treasury.RecipientID] = t.Treasury
		if t.Referral != nil {
			planRecipients[t.Referral.RecipientID] = *t.Referral
		}
	}
	addRecipients(taker)
	lastOrders := map[string]OwnerFeeLegStateV1{}
	lastCustodies := map[string]feeCustodyStepV1{}
	// Each maker consent binds the original same-owner custody prehead.
	// Distinct FIFO orders from that owner then debit the actual contiguous
	// same-transaction custody chain, never reset it to that signed prehead.
	makerPreheads := map[string]feeCustodyStepV1{}
	traderCustodies := map[string]string{inner.Intent.CustodyRef: inner.Intent.OwnerID}
	traderOwnerCustody := map[string]string{inner.Intent.OwnerID: inner.Intent.CustodyRef}
	var expected []feeExpectedPostingV1
	usedOriginal := map[string]bool{}
	for j, f := range inner.Fills {
		w := p.Fills[j]
		maker, e := DecodeOwnerFeeTermsV1(w.MakerTerms)
		if e != nil {
			return false
		}
		addRecipients(maker)
		for k, leg := range []struct {
			role, digest string
			t            OwnerFeeTermsV1
			allocation   OwnerFeeAllocationV1
		}{
			{"MAKER", w.MakerTermsSHA256, maker, w.MakerAllocation}, {"TAKER", p.TakerTermsSHA256, taker, w.TakerAllocation},
		} {
			idx := 2*j + k
			n := proofs[idx]
			order, ref, owner := n.Policy.OrderID, n.Policy.CustodyRef, n.Policy.OwnerID
			var makerPrehead feeCustodyStepV1
			if leg.role == "MAKER" {
				var found bool
				makerPrehead, found = makerPreheads[owner]
				if !found {
					makerPrehead = feeCustodyStepOfV1(n.Before)
					makerPreheads[owner] = makerPrehead
				}
			}
			if usedOriginal[n.OriginalSHA256] || !feeVerifyLegV1(legOriginals[idx], planSHA, inner, f, w, leg.t, leg.digest, leg.role, n, makerPrehead) {
				return false
			}
			usedOriginal[n.OriginalSHA256] = true
			if old, ok := traderCustodies[ref]; ok && old != owner {
				return false
			}
			if old, ok := traderOwnerCustody[owner]; ok && old != ref {
				return false
			}
			traderCustodies[ref] = owner
			traderOwnerCustody[owner] = ref
			if prev, ok := lastOrders[order]; ok && prev != n.Before {
				return false
			}
			if prev, ok := lastCustodies[ref]; ok && prev != feeCustodyStepOfV1(n.Before) {
				return false
			}
			if j == 0 && leg.role == "TAKER" && (n.Before.OrderVersion != 1 || !feeNextV1(inner.Intent.CustodyVersion, n.Before.CustodyVersion) ||
				n.Before.RemainingRaw != inner.Intent.QtyRaw || n.Before.OpeningRaw != p.OpeningFeeReserveRaw) {
				return false
			}
			lastOrders[order] = n.After
			lastCustodies[ref] = feeCustodyStepOfV1(n.After)
			expected = feeAppendPostingsV1(expected, w.EffectID, leg.role, leg.t, leg.allocation)
		}
	}
	if len(expected) != len(postingOriginals) || len(heads) != len(planRecipients) || len(tails) != len(planRecipients) {
		return false
	}
	current := map[string]OwnerFeeRecipientHeadV1{}
	for _, h := range heads {
		r := h.Recipient
		original, ok := planRecipients[r.RecipientID]
		if !ok || !feeHeadValidV1(h) || current[r.RecipientID].Recipient.RecipientID != "" || traderCustodies[r.CustodyRef] != "" {
			return false
		}
		if currentProof == nil && original != r || currentProof != nil && (!sameFeeRecipientIdentityV1(original, r) || currentProof.heads[r.RecipientID] != h) {
			return false
		}
		current[r.RecipientID] = h
	}
	for j, want := range expected {
		var r OwnerFeeRecipientPostingV1
		raw := postingOriginals[j]
		pin := postingSHA256[j]
		if len(raw) == 0 || len(raw) > ownerFeeReceiptMaxV1 ||
			!ownerModeReadObjectV3(raw, &r, "version", "lane", "outerPlanSha256", "effectId", "role", "kind", "recipientId", "custodyRef", "approvalRef", "approvalSha256",
				"custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "creditedBeforeRaw", "creditedAfterRaw", "creditRaw") ||
			!ownerModeDigestsV3(pin) || ownerModeDigestV3(raw) != pin || usedOriginal[pin] {
			return false
		}
		usedOriginal[pin] = true
		old := current[want.recipient.RecipientID]
		id := old.Recipient
		if r.Version != OwnerFeeVersionV1 || r.Lane != OwnerFeeLaneV1 || r.OuterPlanSHA256 != planSHA || r.EffectID != want.effect || r.Role != want.role || r.Kind != want.kind ||
			r.RecipientID != id.RecipientID || r.CustodyRef != id.CustodyRef || r.ApprovalRef != id.ApprovalRef || r.ApprovalSHA256 != id.ApprovalSHA256 ||
			r.CustodyVersionBefore != id.CustodyVersion || r.CustodySHA256Before != id.CustodySHA256 || r.CreditedBeforeRaw != old.CreditedRaw ||
			r.CreditRaw != want.amount || r.CreditRaw < 0 || !ownerModeDigestsV3(r.CustodySHA256After) {
			return false
		}
		before, bOK := feeDecimal38V1(r.CreditedBeforeRaw)
		after, aOK := feeDecimal38V1(r.CreditedAfterRaw)
		if !bOK || !aOK || new(big.Int).Add(before, big.NewInt(r.CreditRaw)).Cmp(after) != 0 {
			return false
		}
		if r.CreditRaw == 0 {
			if r.CustodyVersionAfter != r.CustodyVersionBefore || r.CustodySHA256After != r.CustodySHA256Before {
				return false
			}
		} else if !feeNextV1(r.CustodyVersionBefore, r.CustodyVersionAfter) || r.CustodySHA256After == r.CustodySHA256Before {
			return false
		}
		id.CustodyVersion = r.CustodyVersionAfter
		id.CustodySHA256 = r.CustodySHA256After
		current[r.RecipientID] = OwnerFeeRecipientHeadV1{id, r.CreditedAfterRaw}
	}
	for _, h := range tails {
		id := h.Recipient.RecipientID
		want, ok := current[id]
		if !ok || want != h || !feeHeadValidV1(h) {
			return false
		}
		delete(current, id)
	}
	return len(current) == 0
}
