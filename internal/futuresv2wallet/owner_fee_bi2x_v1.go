package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Distinct BI2X fee economics over an already independently marked plan.
// The stock fee and existing BI2X zero-fee validators stay unchanged.
const BI2XFeeLaneV1 = "BI2X_FEE_V1"
const BI2XFeeNativeVersionV8 = 8
const BI2XFeeTermsDomainV1 = "BITDX_FUTURES_BI2X_FEE_TERMS_V1\n"
const BI2XFeeOpeningDomainV1 = "BITDX_FUTURES_BI2X_FEE_OPEN_V1\n"
const BI2XFeeOwnerDomainV1 = "BITDX_FUTURES_BI2X_FEE_OWNER_V1\n"
const BI2XFeeMakerDomainV1 = "BITDX_FUTURES_BI2X_FEE_MAKER_V1\n"
const BI2XFeeExitDomainV1 = "BITDX_FUTURES_BI2X_FEE_EXIT_V1/"
const BI2XFeeCurrentRecipientsDomainV1 = "BITDX_FUTURES_BI2X_FEE_CURRENT_RECIPIENTS_V1\n"
const BI2XFeeCheckpointDomainV8 = "BITDX_FUTURES_BI2X_FEE_CHECKPOINT_V1\n"
const BI2XFeeRecoveryDomainV8 = "BITDX_FUTURES_BI2X_FEE_RECOVERY_V1\n"

// The wire fields and atom formulas are deliberately identical to the
// approved ordinary fee shape, but version/lane/contract/domain are distinct.
type BI2XFeeTermsV1 OwnerFeeTermsV1
type BI2XFeeOpeningPlanV1 OwnerFeePlanV1
type BI2XFeeExitPlanV1 OwnerFeeExitPlanV1

func (t BI2XFeeTermsV1) Validate() bool {
	if t.Version != OwnerFeeVersionV1 || t.Lane != BI2XFeeLaneV1 || t.Symbol != bi2xAtomicSymbol || t.ReleaseEpoch < 1 ||
		!ownerModeIDsV3(t.ReleaseRef, t.OwnerID, t.PolicyRef, t.ConfigurationRef, t.AccountClassRef, t.DiscountRef, t.ReferralRef) ||
		!ownerModeDigestsV3(t.PolicySHA256, t.ConfigurationSHA256, t.AccountClassSHA256, t.DiscountSHA256, t.ReferralSHA256) ||
		!validFeeRateV1(t.GlobalMakerRateRaw8) || !validFeeRateV1(t.GlobalTakerRateRaw8) || !validFeeRateV1(t.SymbolMakerRateRaw8) || !validFeeRateV1(t.SymbolTakerRateRaw8) || !validFeeRateV1(t.DiscountRaw8) ||
		t.ObservedUnix < 1 || t.ExpiresUnix <= t.ObservedUnix || !feeRecipientValidV1(t.Treasury) || t.Treasury.RecipientID == t.OwnerID || t.ReferralShareRaw4 < 0 || t.ReferralShareRaw4 > feeShareScaleV1 {
		return false
	}
	// Classification is independently proved; no prefix-based exemption.
	switch t.AccountClass {
	case "NORMAL":
		if t.OwnerID == "propfirm-master" {
			return false
		}
	case "TRUSTED_PLATFORM_MM":
		if t.OwnerID != "mm:"+strings.TrimSuffix(t.Symbol, "-BI2XUSD")+":futures" {
			return false
		}
	case "PROPFIRM_MASTER":
		if t.OwnerID != "propfirm-master" {
			return false
		}
	default:
		return false
	}
	m, k := t.GlobalMakerRateRaw8, t.GlobalTakerRateRaw8
	if t.SymbolMakerRateRaw8 > 0 || t.SymbolTakerRateRaw8 > 0 {
		m, k = t.SymbolMakerRateRaw8, t.SymbolTakerRateRaw8
	}
	if m > 5000000 || k > 5000000 {
		return false
	}
	if t.ReferralShareRaw4 == 0 {
		return t.Referral == nil
	}
	return t.Referral != nil && feeRecipientValidV1(*t.Referral) && t.Referral.RecipientID != t.OwnerID && t.Referral.RecipientID != t.Treasury.RecipientID && t.Referral.CustodyRef != t.Treasury.CustodyRef
}
func EncodeBI2XFeeTermsV1(t BI2XFeeTermsV1) ([]byte, error) {
	if !t.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	b, e := json.Marshal(t)
	if e != nil || len(b) > feeMaxTermsBytesV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return b, nil
}
func DecodeBI2XFeeTermsV1(raw []byte) (BI2XFeeTermsV1, error) {
	var t BI2XFeeTermsV1
	if !ownerModeDecodeV3(raw, &t, feeMaxTermsBytesV1) || !t.Validate() {
		return BI2XFeeTermsV1{}, ErrOwnerModeInvalidV3
	}
	return t, nil
}
func (t BI2XFeeTermsV1) EffectiveRates() (int64, int64, bool) {
	if !t.Validate() {
		return 0, 0, false
	}
	if t.AccountClass == "TRUSTED_PLATFORM_MM" {
		return 0, 0, true
	}
	m, k := t.GlobalMakerRateRaw8, t.GlobalTakerRateRaw8
	if t.SymbolMakerRateRaw8 > 0 || t.SymbolTakerRateRaw8 > 0 {
		m, k = t.SymbolMakerRateRaw8, t.SymbolTakerRateRaw8
	}
	// Preserve original observed discount even when product excludes this
	// exact independently verified account category from its use.
	discount := t.DiscountRaw8
	if t.AccountClass == "PROPFIRM_MASTER" {
		discount = 0
	}
	// Rates <=1e8; multiplication fits int64 exactly.
	return m * (feeRateScaleV1 - discount) / feeRateScaleV1, k * (feeRateScaleV1 - discount) / feeRateScaleV1, true
}
func (t BI2XFeeTermsV1) OpeningFeeReserve(q, ceiling int64) (int64, bool) {
	m, k, ok := t.EffectiveRates()
	if !ok || q < 1 || ceiling < 1 {
		return 0, false
	}
	if k > m {
		m = k
	}
	n, ok := feeMulDivV1(q, ceiling, feeNotionalDenV1, true)
	if !ok || n < 1 {
		return 0, false
	}
	return feeMulDivV1(n, m, feeRateScaleV1, true)
}

func (t BI2XFeeTermsV1) Allocation(role string, q, price int64) (OwnerFeeAllocationV1, bool) {
	m, k, ok := t.EffectiveRates()
	if !ok || q < 1 || price < 1 {
		return OwnerFeeAllocationV1{}, false
	}
	rate := m
	if role == "TAKER" {
		rate = k
	} else if role != "MAKER" {
		return OwnerFeeAllocationV1{}, false
	}
	n, ok := feeMulDivV1(q, price, feeNotionalDenV1, false)
	if !ok || n < 1 {
		return OwnerFeeAllocationV1{}, false
	}
	f, ok := feeMulDivV1(n, rate, feeRateScaleV1, true)
	if !ok {
		return OwnerFeeAllocationV1{}, false
	}
	ref, ok := feeMulDivV1(f, t.ReferralShareRaw4, feeShareScaleV1, false)
	if !ok || ref > f {
		return OwnerFeeAllocationV1{}, false
	}
	return OwnerFeeAllocationV1{n, rate, f, ref, f - ref}, true
}

func (t BI2XFeeTermsV1) bindsPlan(p OwnerModePlanV3, owner, policyDigest string) bool {
	return t.ReleaseRef == p.Intent.ReleaseRef && t.ReleaseEpoch == p.Intent.ReleaseEpoch && t.Symbol == p.Intent.Symbol && t.OwnerID == owner && t.PolicySHA256 == policyDigest && t.ObservedUnix <= p.ObservedUnix && t.ExpiresUnix >= p.ExpiresUnix
}
func (p BI2XFeeOpeningPlanV1) Validate() bool { return p.validateBI2XRecipientModeV1(true) }
func (p BI2XFeeOpeningPlanV1) validateBI2XRecipientModeV1(current bool) bool {
	if p.Version != OwnerFeeVersionV1 || p.Lane != BI2XFeeLaneV1 || len(p.InnerPlan) > ownerModeMaxPlanBytesV3 || len(p.TakerTerms) > feeMaxTermsBytesV1 || p.Fills == nil || len(p.Fills) > OwnerModeMaxFillsV3 ||
		!ownerModeDigestsV3(p.InnerPlanSHA256, p.TakerTermsSHA256) || ownerModeDigestV3(p.InnerPlan) != p.InnerPlanSHA256 || ownerModeDigestV3(p.TakerTerms) != p.TakerTermsSHA256 {
		return false
	}
	marked, e := DecodeBI2XAtomicPlanV1(p.InnerPlan)
	inner := marked.Plan
	if e != nil || inner.Intent.ReduceOnly || len(p.Fills) != len(inner.Fills) {
		return false
	}
	taker, e := DecodeBI2XFeeTermsV1(p.TakerTerms)
	if e != nil || !taker.bindsPlan(inner, inner.Intent.OwnerID, inner.Intent.PolicySHA256) || taker.PolicyRef != inner.Intent.PolicyRef {
		return false
	}
	// Same admitted recipient must have one exact prehead custody identity
	// across both legs and every fill. Native updates are ordered after it.
	recipients := map[string]OwnerFeeRecipientV1{}
	custodyIDs := map[string]string{}
	checkRecipient := func(r OwnerFeeRecipientV1) bool {
		if old, ok := recipients[r.RecipientID]; ok && ((!current && old != r) || (current && !sameFeeRecipientIdentityV1(old, r))) {
			return false
		}
		if old, ok := custodyIDs[r.CustodyRef]; ok && old != r.RecipientID {
			return false
		}
		recipients[r.RecipientID] = r
		custodyIDs[r.CustodyRef] = r.RecipientID
		return true
	}
	checkTermsRecipients := func(t BI2XFeeTermsV1) bool {
		return checkRecipient(t.Treasury) && (t.Referral == nil || checkRecipient(*t.Referral))
	}
	if !checkTermsRecipients(taker) {
		return false
	}
	reserve := int64(0)
	if inner.Reserve != nil {
		r, ok := taker.OpeningFeeReserve(inner.Intent.QtyRaw, inner.Intent.MaxPriceRaw)
		if !ok {
			return false
		}
		reserve = r
	}
	if p.OpeningFeeReserveRaw != reserve {
		return false
	}
	remaining := inner.Intent.QtyRaw
	// Match actual fee role, order and quantity. Each remainder is separately
	// rounded: one-extra-atom shortfalls cannot borrow risk/position reserves.
	for i, f := range p.Fills {
		leg := inner.Fills[i]
		if len(f.MakerTerms) > feeMaxTermsBytesV1 || !ownerModeValidDigestV3(f.MakerTermsSHA256) || ownerModeDigestV3(f.MakerTerms) != f.MakerTermsSHA256 || f.EffectID != leg.Effect.EffectID {
			return false
		}
		maker, e := DecodeBI2XFeeTermsV1(f.MakerTerms)
		if e != nil || !maker.bindsPlan(inner, leg.MakerOwnerID, leg.MakerPolicySHA256) || !checkTermsRecipients(maker) {
			return false
		}
		ma, ok := maker.Allocation("MAKER", leg.QtyRaw, leg.PriceRaw)
		if !ok || ma != f.MakerAllocation {
			return false
		}
		ta, ok := taker.Allocation("TAKER", leg.QtyRaw, leg.PriceRaw)
		if !ok || ta != f.TakerAllocation {
			return false
		}
		remaining -= leg.QtyRaw
		rest := int64(0)
		if remaining > 0 {
			rest, ok = taker.OpeningFeeReserve(remaining, inner.Intent.MaxPriceRaw)
			if !ok {
				return false
			}
		}
		if reserve < rest || ta.FeeRaw > reserve-rest {
			return false
		}
		reserve = rest
	}
	return true
}
func EncodeBI2XFeeOpeningPlanV1(p BI2XFeeOpeningPlanV1) ([]byte, error) {
	if !p.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > feeMaxPlanBytesV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return b, nil
}
func DecodeBI2XFeeOpeningPlanV1(raw []byte) (BI2XFeeOpeningPlanV1, error) {
	return decodeBI2XFeeOpeningRecipientModeV1(raw, true)
}
func decodeBI2XFeeOpeningRecipientModeV1(raw []byte, current bool) (BI2XFeeOpeningPlanV1, error) {
	var p BI2XFeeOpeningPlanV1
	if !ownerModeDecodeV3(raw, &p, feeMaxPlanBytesV1) || !p.validateBI2XRecipientModeV1(current) {
		return BI2XFeeOpeningPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}

func (t BI2XFeeTermsV1) bindsExit(p AtomicV3ExitPlan, l AtomicV3ExitLeg) bool {
	return t.ReleaseRef == p.ReleaseRef && t.ReleaseEpoch == p.ReleaseEpoch && t.Symbol == p.Symbol && t.OwnerID == l.OwnerID && t.PolicyRef == l.PolicyRef && t.PolicySHA256 == l.PolicySHA256 && t.ObservedUnix <= p.ObservedUnix && t.ExpiresUnix >= p.ExpiresUnix
}
func computeBI2XFeeExitAllocationsV1(p AtomicV3ExitPlan, first, second BI2XFeeTermsV1) (OwnerFeeExitAllocationV1, OwnerFeeExitAllocationV1, bool) {
	var a, b OwnerFeeExitAllocationV1
	if p.Kind == "CANCEL" || p.Second == nil || !first.bindsExit(p, p.First) || !second.bindsExit(p, *p.Second) {
		return a, b, false
	}
	la, sa, _, ok := atomicV3ExitAllocatedLegs(p)
	if !ok {
		return a, b, false
	}
	lp, sp, _, _, ok := atomicV3WholeCloseMath(p)
	if !ok {
		return a, b, false
	}
	role := func(side string) string {
		if side == p.MakerSide {
			return "MAKER"
		}
		return "TAKER"
	}
	lrole, srole := role(la.Side), role(sa.Side)
	lfee, ok := first.Allocation(lrole, la.QtyRaw, p.PriceRaw)
	if !ok {
		return a, b, false
	}
	sfee, ok := second.Allocation(srole, sa.QtyRaw, p.PriceRaw)
	if !ok {
		return a, b, false
	}
	return OwnerFeeExitAllocationV1{la.QtyRaw, la.EntryNotionalRaw, la.RiskRaw, la.FeeRaw, lp, lrole, lfee}, OwnerFeeExitAllocationV1{sa.QtyRaw, sa.EntryNotionalRaw, sa.RiskRaw, sa.FeeRaw, sp, srole, sfee}, true
}
func (p BI2XFeeExitPlanV1) Validate() bool {
	if p.Version != 1 || p.Lane != BI2XFeeLaneV1 || len(p.InnerExitPlan) == 0 || len(p.InnerExitPlan) > 16384 || !ownerModeValidDigestV3(p.InnerExitPlanSHA256) || ownerModeDigestV3(p.InnerExitPlan) != p.InnerExitPlanSHA256 {
		return false
	}
	marked, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	i := AtomicV3ExitPlan(marked.Plan)
	if e != nil {
		return false
	}
	if i.Kind == "CANCEL" {
		held := feeSumV1(i.First.RiskRaw, i.First.FeeRaw, p.CancelOpeningFeeRaw)
		return ownerModeValidDigestV3(p.CancelOriginalTermsSHA256) && p.CancelOpeningFeeRaw >= 0 && held.IsInt64() && held.Sign() > 0 && p.FirstTerms == nil && p.SecondTerms == nil && p.FirstTermsSHA256 == "" && p.SecondTermsSHA256 == "" && p.FirstAllocation == nil && p.SecondAllocation == nil
	}
	if p.CancelOriginalTermsSHA256 != "" || p.CancelOpeningFeeRaw != 0 || len(p.FirstTerms) > feeMaxTermsBytesV1 || len(p.SecondTerms) > feeMaxTermsBytesV1 || !ownerModeDigestsV3(p.FirstTermsSHA256, p.SecondTermsSHA256) || ownerModeDigestV3(p.FirstTerms) != p.FirstTermsSHA256 || ownerModeDigestV3(p.SecondTerms) != p.SecondTermsSHA256 || p.FirstAllocation == nil || p.SecondAllocation == nil {
		return false
	}
	a, e := DecodeBI2XFeeTermsV1(p.FirstTerms)
	if e != nil {
		return false
	}
	b, e := DecodeBI2XFeeTermsV1(p.SecondTerms)
	if e != nil {
		return false
	}
	recipients := map[string]OwnerFeeRecipientV1{}
	custodies := map[string]string{}
	add := func(r OwnerFeeRecipientV1) bool {
		if old, ok := recipients[r.RecipientID]; ok && !sameFeeRecipientIdentityV1(old, r) {
			return false
		}
		if old, ok := custodies[r.CustodyRef]; ok && old != r.RecipientID {
			return false
		}
		recipients[r.RecipientID] = r
		custodies[r.CustodyRef] = r.RecipientID
		return true
	}
	for _, t := range []BI2XFeeTermsV1{a, b} {
		if !add(t.Treasury) || (t.Referral != nil && !add(*t.Referral)) {
			return false
		}
	}
	fa, sa, ok := computeBI2XFeeExitAllocationsV1(i, a, b)
	return ok && fa == *p.FirstAllocation && sa == *p.SecondAllocation
}
func EncodeBI2XFeeExitPlanV1(p BI2XFeeExitPlanV1) ([]byte, error) {
	if !p.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 65536 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeBI2XFeeExitPlanV1(raw []byte) (BI2XFeeExitPlanV1, error) {
	var p BI2XFeeExitPlanV1
	if !ownerModeDecodeV3(raw, &p, 65536) || !p.Validate() {
		return BI2XFeeExitPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}

// Same approved voluntary isolated close math: trading loss may consume only
// allocated risk principal; ordinary actual-trade fee is paid from cash
// available after that exact owned lot risk/position-fee release and PnL.
// Neither another order/lot hold nor a clearing pool funds the fee.
// Own each participating independently configured key once. Callers must
// not concurrently mutate input during capture; no caller slice retained.
func ownBI2XFeeSignerV1(p OwnerFeeSignerPinV1) (OwnerFeeSignerPinV1, bool) {
	if len(p.Key) != 32 {
		return OwnerFeeSignerPinV1{}, false
	}
	p.Key = bytes.Clone(p.Key)
	return p, feeSignerPinGoodV1(p)
}
func VerifyBI2XFeeOpeningProofV1(raw []byte, proof OwnerFeePlanProofV1, policy OwnerFeeSignerPinV1, owners map[string]OwnerFeeSignerPinV1, now int64) bool {
	// Capture exact bounded owned inputs before decoding or verification.
	if len(raw) == 0 || len(raw) > feeMaxPlanBytesV1 || len(proof.Makers) > OwnerModeMaxFillsV3 ||
		len(proof.PolicySignature) != 64 || len(proof.OwnerSignature) != 64 || len(proof.TakerTermsSignature) != 64 || len(policy.Key) != 32 {
		return false
	}
	raw = bytes.Clone(raw)
	policy, ok := ownBI2XFeeSignerV1(policy)
	if !ok {
		return false
	}
	proof.PolicySignature = bytes.Clone(proof.PolicySignature)
	proof.OwnerSignature = bytes.Clone(proof.OwnerSignature)
	proof.TakerTermsSignature = bytes.Clone(proof.TakerTermsSignature)
	makers := make([]OwnerFeeMakerProofV1, len(proof.Makers))
	for i, m := range proof.Makers {
		if !ownerModeIDsV3(m.EffectID) || len(m.TermsSignature) != 64 || len(m.ConsentSignature) != 64 {
			return false
		}
		makers[i] = OwnerFeeMakerProofV1{m.EffectID, bytes.Clone(m.TermsSignature), bytes.Clone(m.ConsentSignature)}
	}
	proof.Makers = makers
	p, e := DecodeBI2XFeeOpeningPlanV1(raw)
	if e != nil || now < 1 || len(proof.Makers) != len(p.Fills) {
		return false
	}
	marked, e := DecodeBI2XAtomicPlanV1(p.InnerPlan)
	inner := marked.Plan
	if e != nil || now < inner.ObservedUnix || now >= inner.ExpiresUnix {
		return false
	}
	owner, ok := ownBI2XFeeSignerV1(owners[inner.Intent.OwnerID])
	if !ok {
		return false
	}
	if !feeSignerPinGoodV1(owner) || owner.Ref == policy.Ref || bytes.Equal(owner.Key, policy.Key) ||
		!feeVerifyV1(policy, BI2XFeeOpeningDomainV1, raw, proof.PolicySignature) || !feeVerifyV1(owner, BI2XFeeOwnerDomainV1, raw, proof.OwnerSignature) ||
		!feeVerifyV1(policy, BI2XFeeTermsDomainV1, p.TakerTerms, proof.TakerTermsSignature) {
		return false
	}
	refs := map[string]string{owner.Ref: inner.Intent.OwnerID}
	keys := map[string]string{string(owner.Key): inner.Intent.OwnerID}
	ownedMakers := map[string]OwnerFeeSignerPinV1{}
	for i, leg := range inner.Fills {
		maker, exists := ownedMakers[leg.MakerOwnerID]
		if !exists {
			maker, ok = ownBI2XFeeSignerV1(owners[leg.MakerOwnerID])
			if !ok {
				return false
			}
			ownedMakers[leg.MakerOwnerID] = maker
		}
		mp := proof.Makers[i]
		if mp.EffectID != leg.Effect.EffectID || !feeSignerPinGoodV1(maker) || maker.Ref == policy.Ref || bytes.Equal(maker.Key, policy.Key) {
			return false
		}
		if prev, ok := refs[maker.Ref]; ok && prev != leg.MakerOwnerID {
			return false
		}
		if prev, ok := keys[string(maker.Key)]; ok && prev != leg.MakerOwnerID {
			return false
		}
		refs[maker.Ref] = leg.MakerOwnerID
		keys[string(maker.Key)] = leg.MakerOwnerID
		if !feeVerifyV1(policy, BI2XFeeTermsDomainV1, p.Fills[i].MakerTerms, mp.TermsSignature) || !feeVerifyV1(maker, BI2XFeeMakerDomainV1+mp.EffectID+"\n", raw, mp.ConsentSignature) {
			return false
		}
	}
	return true
}
func VerifyBI2XFeeExitProofV1(raw []byte, proof OwnerFeeExitProofV1, pins OwnerFeeExitPinsV1, now int64) bool {
	if len(raw) == 0 || len(raw) > 65536 || len(proof.FirstSignature) != 64 || len(proof.PolicySignature) != 64 {
		return false
	}
	raw = bytes.Clone(raw)
	proof.FirstSignature = bytes.Clone(proof.FirstSignature)
	proof.PolicySignature = bytes.Clone(proof.PolicySignature)
	for _, b := range [][]byte{proof.SecondSignature, proof.ClearingSignature, proof.MatchSignature, proof.FirstTermsSignature, proof.SecondTermsSignature} {
		if b != nil && len(b) != 64 {
			return false
		}
	}
	proof.SecondSignature = bytes.Clone(proof.SecondSignature)
	proof.ClearingSignature = bytes.Clone(proof.ClearingSignature)
	proof.MatchSignature = bytes.Clone(proof.MatchSignature)
	proof.FirstTermsSignature = bytes.Clone(proof.FirstTermsSignature)
	proof.SecondTermsSignature = bytes.Clone(proof.SecondTermsSignature)
	p, e := DecodeBI2XFeeExitPlanV1(raw)
	if e != nil {
		return false
	}
	marked, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	i := AtomicV3ExitPlan(marked.Plan)
	if e != nil || now < i.ObservedUnix || now >= i.ExpiresUnix {
		return false
	}
	policy, ok := ownBI2XFeeSignerV1(pins.Policy)
	if !ok {
		return false
	}
	first, ok := ownBI2XFeeSignerV1(pins.Owners[i.First.OwnerID])
	if !ok {
		return false
	}
	pinsSeen := map[string]bool{}
	keys := map[string]bool{}
	add := func(x OwnerFeeSignerPinV1) bool {
		if !feeSignerPinGoodV1(x) || pinsSeen[x.Ref] || keys[string(x.Key)] {
			return false
		}
		pinsSeen[x.Ref] = true
		keys[string(x.Key)] = true
		return true
	}
	if !add(policy) || !add(first) || !feeVerifyV1(first, BI2XFeeExitDomainV1+"first\n", raw, proof.FirstSignature) || !feeVerifyV1(policy, BI2XFeeExitDomainV1+"policy\n", raw, proof.PolicySignature) {
		return false
	}
	if i.Kind == "CANCEL" {
		return proof.SecondSignature == nil && proof.ClearingSignature == nil && proof.MatchSignature == nil && proof.FirstTermsSignature == nil && proof.SecondTermsSignature == nil
	}
	if i.Second == nil || i.Clearing == nil {
		return false
	}
	second, ok := ownBI2XFeeSignerV1(pins.Owners[i.Second.OwnerID])
	if !ok {
		return false
	}
	clear, ok := ownBI2XFeeSignerV1(pins.Clearing[i.Clearing.OwnerID])
	if !ok {
		return false
	}
	match, ok := ownBI2XFeeSignerV1(pins.Match)
	if !ok {
		return false
	}
	return add(second) && add(clear) && add(match) && feeVerifyV1(second, BI2XFeeExitDomainV1+"second\n", raw, proof.SecondSignature) && feeVerifyV1(clear, BI2XFeeExitDomainV1+"clearing\n", raw, proof.ClearingSignature) && feeVerifyV1(match, BI2XFeeExitDomainV1+"match\n", raw, proof.MatchSignature) && feeVerifyV1(policy, BI2XFeeTermsDomainV1, p.FirstTerms, proof.FirstTermsSignature) && feeVerifyV1(policy, BI2XFeeTermsDomainV1, p.SecondTerms, proof.SecondTermsSignature)
}

// Public arithmetic entry point requires the distinct decoded marked
// exit envelope; this does not verify the current mark or wallet authority.
func ComputeBI2XFeeExitAllocationsV1(p BI2XAtomicExitPlanV1, first, second BI2XFeeTermsV1) (OwnerFeeExitAllocationV1, OwnerFeeExitAllocationV1, bool) {
	if p.ValidateEnvelope() != nil {
		return OwnerFeeExitAllocationV1{}, OwnerFeeExitAllocationV1{}, false
	}
	return computeBI2XFeeExitAllocationsV1(AtomicV3ExitPlan(p.Plan), first, second)
}

type BI2XFeeCurrentRecipientProofV1 struct {
	Version          int                          `json:"version"`
	Lane             string                       `json:"lane"`
	Purpose          string                       `json:"purpose"`
	SignerRef        string                       `json:"signerRef"`
	OuterPlanSHA256  string                       `json:"outerPlanSha256"`
	InnerPlanSHA256  string                       `json:"innerPlanSha256"`
	ReleaseRef       string                       `json:"releaseRef"`
	ReleaseEpoch     int64                        `json:"releaseEpoch"`
	Symbol           string                       `json:"symbol"`
	WriterID         string                       `json:"writerId"`
	WriterGeneration int64                        `json:"writerGeneration"`
	LeaseSHA256      string                       `json:"leaseSha256"`
	CheckpointRef    string                       `json:"checkpointRef"`
	SourceSequence   int64                        `json:"sourceSequence"`
	BookSequence     int64                        `json:"bookSequence"`
	SourceSHA256     string                       `json:"sourceSha256"`
	BookSHA256       string                       `json:"bookSha256"`
	ObservedUnix     int64                        `json:"observedUnix"`
	ExpiresUnix      int64                        `json:"expiresUnix"`
	Recipients       []OwnerFeeCurrentRecipientV1 `json:"recipients"`
}

func bi2xFeeCurrentRecipientShapeV1(p BI2XFeeCurrentRecipientProofV1) bool {
	if p.Version != 1 || p.Lane != BI2XFeeLaneV1 || p.Symbol != bi2xAtomicSymbol || (p.Purpose != "OPEN" && p.Purpose != "CLOSE") || p.ReleaseEpoch <= 0 || p.WriterGeneration <= 0 || p.SourceSequence <= 0 || p.BookSequence <= 0 || p.ObservedUnix <= 0 || p.ExpiresUnix <= p.ObservedUnix || p.ExpiresUnix > 999999999999 ||
		!ownerModeIDsV3(p.SignerRef, p.ReleaseRef, p.Symbol, p.WriterID, p.CheckpointRef) || !ownerModeDigestsV3(p.OuterPlanSHA256, p.InnerPlanSHA256, p.LeaseSHA256, p.SourceSHA256, p.BookSHA256) || p.Recipients == nil || len(p.Recipients) == 0 || len(p.Recipients) > 130 {
		return false
	}
	for i, r := range p.Recipients {
		if !feeRecipientValidV1(OwnerFeeRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256}) || len(r.TermsSHA256s) == 0 || len(r.TermsSHA256s) > 65 {
			return false
		}
		if _, ok := feeDecimal38V1(r.CreditedRaw); !ok {
			return false
		}
		if i > 0 && p.Recipients[i-1].RecipientID >= r.RecipientID {
			return false
		}
		for j, d := range r.TermsSHA256s {
			if !ownerModeValidDigestV3(d) || j > 0 && r.TermsSHA256s[j-1] >= d {
				return false
			}
		}
	}
	return true
}

type bi2xFeePlanContextV1 struct {
	purpose, innerSHA, release, symbol, writer, checkpoint, sourceHash, bookHash string
	epoch, generation, sourceSeq, bookSeq, observed, expires                     int64
	terms                                                                        [][]byte
}

func bi2xFeeContextV1(raw []byte, purpose string) (bi2xFeePlanContextV1, bool) {
	if purpose == "OPEN" {
		outer, e := DecodeBI2XFeeOpeningPlanV1(raw)
		if e != nil {
			return bi2xFeePlanContextV1{}, false
		}
		m, e := DecodeBI2XAtomicPlanV1(outer.InnerPlan)
		if e != nil {
			return bi2xFeePlanContextV1{}, false
		}
		p := m.Plan
		v := bi2xFeePlanContextV1{"OPEN", outer.InnerPlanSHA256, p.Intent.ReleaseRef, p.Intent.Symbol, p.WriterID, p.CheckpointRef, p.SourceHeadSHA256, p.BookHeadSHA256, p.Intent.ReleaseEpoch, p.WriterGeneration, p.CheckpointSequence, p.BookSequence, p.ObservedUnix, p.ExpiresUnix, [][]byte{outer.TakerTerms}}
		for _, x := range outer.Fills {
			v.terms = append(v.terms, x.MakerTerms)
		}
		return v, true
	}
	if purpose == "CLOSE" {
		outer, e := DecodeBI2XFeeExitPlanV1(raw)
		if e != nil {
			return bi2xFeePlanContextV1{}, false
		}
		m, e := DecodeBI2XAtomicExitPlanV1(outer.InnerExitPlan)
		if e != nil || m.Plan.Kind == "CANCEL" {
			return bi2xFeePlanContextV1{}, false
		}
		p := m.Plan
		return bi2xFeePlanContextV1{"CLOSE", outer.InnerExitPlanSHA256, p.ReleaseRef, p.Symbol, p.WriterID, p.CheckpointRef, p.SourceSHA256, p.BookSHA256, p.ReleaseEpoch, p.WriterGeneration, p.SourceSequence, p.BookSequence, p.ObservedUnix, p.ExpiresUnix, [][]byte{outer.FirstTerms, outer.SecondTerms}}, true
	}
	return bi2xFeePlanContextV1{}, false
}
func bi2xFeeOriginalRosterV1(terms [][]byte) (map[string]feeOriginalRecipientRosterV1, bool) {
	out := map[string]feeOriginalRecipientRosterV1{}
	custodies := map[string]string{}
	for _, raw := range terms {
		t, e := DecodeBI2XFeeTermsV1(raw)
		if e != nil {
			return nil, false
		}
		digest := ownerModeDigestV3(raw)
		rs := []OwnerFeeRecipientV1{t.Treasury}
		if t.Referral != nil {
			rs = append(rs, *t.Referral)
		}
		for _, r := range rs {
			v, ok := out[r.RecipientID]
			if ok && !sameFeeRecipientIdentityV1(v.recipient, r) {
				return nil, false
			}
			if id, exists := custodies[r.CustodyRef]; exists && id != r.RecipientID {
				return nil, false
			}
			custodies[r.CustodyRef] = r.RecipientID
			if !ok {
				v = feeOriginalRecipientRosterV1{recipient: r, terms: map[string]bool{}, originalHeads: map[int64]string{}}
			}
			if prior, ok := v.originalHeads[r.CustodyVersion]; ok && prior != r.CustodySHA256 {
				return nil, false
			}
			v.originalHeads[r.CustodyVersion] = r.CustodySHA256
			v.terms[digest] = true
			out[r.RecipientID] = v
		}
	}
	return out, len(out) > 0
}
func EncodeBI2XFeeCurrentRecipientProofV1(p BI2XFeeCurrentRecipientProofV1) ([]byte, error) {
	if !bi2xFeeCurrentRecipientShapeV1(p) {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > ownerFeeCurrentRecipientMaxV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}

// Verified current recipient approval remains opaque and only one part of
// actual native authority. No mark/custody/settlement is inferred from it.
type BI2XFeeVerifiedCurrentRecipientsV1 struct {
	proof BI2XFeeCurrentRecipientProofV1
	heads map[string]OwnerFeeRecipientHeadV1
}

func (v BI2XFeeVerifiedCurrentRecipientsV1) ExpiryUnix() (int64, bool) {
	return v.proof.ExpiresUnix, v.heads != nil
}
func (v BI2XFeeVerifiedCurrentRecipientsV1) Head(id string) (OwnerFeeRecipientHeadV1, bool) {
	r, ok := v.heads[id]
	return r, ok
}
func VerifyBI2XFeeCurrentRecipientsV1(outer, raw, sig []byte, signer OwnerFeeSignerPinV1, leaseSHA, purpose string, now int64) (BI2XFeeVerifiedCurrentRecipientsV1, error) {
	var z BI2XFeeVerifiedCurrentRecipientsV1
	if len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 || len(raw) == 0 || len(raw) > ownerFeeCurrentRecipientMaxV1 || len(sig) != 64 || len(signer.Key) != 32 || !ownerModeDigestsV3(leaseSHA) {
		return z, ErrOwnerModeInvalidV3
	}
	outer, raw, sig = bytes.Clone(outer), bytes.Clone(raw), bytes.Clone(sig)
	signer.Key = bytes.Clone(signer.Key)
	c, ok := bi2xFeeContextV1(outer, purpose)
	if !ok {
		return z, ErrOwnerModeInvalidV3
	}
	var q BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(raw, &q, ownerFeeCurrentRecipientMaxV1) || !bi2xFeeCurrentRecipientShapeV1(q) || q.Purpose != c.purpose || q.SignerRef != signer.Ref || q.OuterPlanSHA256 != ownerModeDigestV3(outer) || q.InnerPlanSHA256 != c.innerSHA || q.ReleaseRef != c.release || q.ReleaseEpoch != c.epoch || q.Symbol != c.symbol || q.WriterID != c.writer || q.WriterGeneration != c.generation || q.LeaseSHA256 != leaseSHA || q.CheckpointRef != c.checkpoint || q.SourceSequence != c.sourceSeq || q.BookSequence != c.bookSeq || q.SourceSHA256 != c.sourceHash || q.BookSHA256 != c.bookHash || q.ObservedUnix < c.observed || q.ObservedUnix > now || q.ExpiresUnix <= now || q.ExpiresUnix > c.expires || !feeVerifyV1(signer, BI2XFeeCurrentRecipientsDomainV1, raw, sig) {
		return z, ErrOwnerModeInvalidV3
	}
	roster, ok := bi2xFeeOriginalRosterV1(c.terms)
	if !ok || len(roster) != len(q.Recipients) {
		return z, ErrOwnerModeInvalidV3
	}
	heads := map[string]OwnerFeeRecipientHeadV1{}
	for _, r := range q.Recipients {
		want, ok := roster[r.RecipientID]
		actual := OwnerFeeRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256}
		if !ok || !sameFeeRecipientIdentityV1(want.recipient, actual) || len(want.terms) != len(r.TermsSHA256s) {
			return z, ErrOwnerModeInvalidV3
		}
		for _, d := range r.TermsSHA256s {
			if !want.terms[d] {
				return z, ErrOwnerModeInvalidV3
			}
		}
		for rev, d := range want.originalHeads {
			if rev > r.CustodyVersion || rev == r.CustodyVersion && d != r.CustodySHA256 {
				return z, ErrOwnerModeInvalidV3
			}
		}
		heads[r.RecipientID] = OwnerFeeRecipientHeadV1{actual, r.CreditedRaw}
	}
	return BI2XFeeVerifiedCurrentRecipientsV1{q, heads}, nil
}
