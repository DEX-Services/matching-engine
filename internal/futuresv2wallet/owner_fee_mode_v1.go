package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math/big"
	"strings"
)

// Fee-bearing execution has a distinct outer protocol, never an implicit
// widening of the signed stock zero-fee V3 lane. Funding and identity are
// shared at the native custody boundary, not copied. These are exact
// policy/plan bytes and checked atom arithmetic, not permission to settle.
const OwnerFeeVersionV1 = 1
const OwnerFeeLaneV1 = "STOCK_FEE_V1"
const OwnerFeePlanDomainV1 = "BITDX_FUTURES_FEE_ATOMIC_PLAN_V1\n"
const OwnerFeeTermsDomainV1 = "BITDX_FUTURES_FEE_TERMS_V1\n"
const feeRateScaleV1 int64 = 100000000
const feeShareScaleV1 int64 = 10000
const feeNotionalDenV1 int64 = 10000000000
const feeMaxTermsBytesV1 = 8192
const feeMaxPlanBytesV1 = 1 << 20

// Independently admitted exact account, symbol and policy-source facts.
// SourceRef/digest values must be verified by the protected issuer; hashes
// and structural checks alone cannot establish their underlying facts.
type OwnerFeeRecipientV1 struct {
	RecipientID    string `json:"recipientId"`
	CustodyRef     string `json:"custodyRef"`
	CustodyVersion int64  `json:"custodyVersion"`
	CustodySHA256  string `json:"custodySha256"`
	ApprovalRef    string `json:"approvalRef"`
	ApprovalSHA256 string `json:"approvalSha256"`
}
type OwnerFeeTermsV1 struct {
	Version             int                  `json:"version"`
	Lane                string               `json:"lane"`
	ReleaseRef          string               `json:"releaseRef"`
	ReleaseEpoch        int64                `json:"releaseEpoch"`
	Symbol              string               `json:"symbol"`
	OwnerID             string               `json:"ownerId"`
	PolicyRef           string               `json:"policyRef"`
	PolicySHA256        string               `json:"policySha256"`
	ConfigurationRef    string               `json:"configurationRef"`
	ConfigurationSHA256 string               `json:"configurationSha256"`
	GlobalMakerRateRaw8 int64                `json:"globalMakerRateRaw8"`
	GlobalTakerRateRaw8 int64                `json:"globalTakerRateRaw8"`
	SymbolMakerRateRaw8 int64                `json:"symbolMakerRateRaw8"`
	SymbolTakerRateRaw8 int64                `json:"symbolTakerRateRaw8"`
	AccountClass        string               `json:"accountClass"`
	AccountClassRef     string               `json:"accountClassRef"`
	AccountClassSHA256  string               `json:"accountClassSha256"`
	DiscountRaw8        int64                `json:"discountRaw8"`
	DiscountRef         string               `json:"discountRef"`
	DiscountSHA256      string               `json:"discountSha256"`
	ReferralRef         string               `json:"referralRef"`
	ReferralSHA256      string               `json:"referralSha256"`
	ReferralShareRaw4   int64                `json:"referralShareRaw4"`
	Referral            *OwnerFeeRecipientV1 `json:"referral"`
	Treasury            OwnerFeeRecipientV1  `json:"treasury"`
	ObservedUnix        int64                `json:"observedUnix"`
	ExpiresUnix         int64                `json:"expiresUnix"`
}

func feeRecipientValidV1(r OwnerFeeRecipientV1) bool {
	return ownerModeIDsV3(r.RecipientID, r.CustodyRef, r.ApprovalRef) && r.CustodyVersion > 0 && ownerModeDigestsV3(r.CustodySHA256, r.ApprovalSHA256)
}
func validFeeRateV1(r int64) bool { return r >= 0 && r <= feeRateScaleV1 }
func (t OwnerFeeTermsV1) Validate() bool {
	if t.Version != OwnerFeeVersionV1 || t.Lane != OwnerFeeLaneV1 || !ownerModeStockV3(t.Symbol) || t.ReleaseEpoch < 1 ||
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
func EncodeOwnerFeeTermsV1(t OwnerFeeTermsV1) ([]byte, error) {
	if !t.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	b, e := json.Marshal(t)
	if e != nil || len(b) > feeMaxTermsBytesV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return b, nil
}
func DecodeOwnerFeeTermsV1(raw []byte) (OwnerFeeTermsV1, error) {
	var t OwnerFeeTermsV1
	if !ownerModeDecodeV3(raw, &t, feeMaxTermsBytesV1) || !t.Validate() {
		return OwnerFeeTermsV1{}, ErrOwnerModeInvalidV3
	}
	return t, nil
}
func (t OwnerFeeTermsV1) EffectiveRates() (int64, int64, bool) {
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
func feeMulDivV1(x, y, d int64, up bool) (int64, bool) {
	if x < 0 || y < 0 || d <= 0 {
		return 0, false
	}
	n := new(big.Int).Mul(big.NewInt(x), big.NewInt(y))
	r := new(big.Int)
	n.QuoRem(n, big.NewInt(d), r)
	if up && r.Sign() > 0 {
		n.Add(n, big.NewInt(1))
	}
	if !n.IsInt64() {
		return 0, false
	}
	return n.Int64(), true
}

// Existing native atom semantics: reserve rounded upward at declared ceiling,
// actual execution notional rounded downward. OpeningFeeReserve excludes
// risk margin and position bankruptcy-fee reserve.
func (t OwnerFeeTermsV1) OpeningFeeReserve(q, ceiling int64) (int64, bool) {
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

type OwnerFeeAllocationV1 struct {
	NotionalRaw       int64 `json:"notionalRaw"`
	EffectiveRateRaw8 int64 `json:"effectiveRateRaw8"`
	FeeRaw            int64 `json:"feeRaw"`
	ReferralRaw       int64 `json:"referralRaw"`
	TreasuryRaw       int64 `json:"treasuryRaw"`
}

func (t OwnerFeeTermsV1) Allocation(role string, q, price int64) (OwnerFeeAllocationV1, bool) {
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

type OwnerFeeFillV1 struct {
	EffectID         string               `json:"effectId"`
	MakerTerms       []byte               `json:"makerTerms"`
	MakerTermsSHA256 string               `json:"makerTermsSha256"`
	MakerAllocation  OwnerFeeAllocationV1 `json:"makerAllocation"`
	TakerAllocation  OwnerFeeAllocationV1 `json:"takerAllocation"`
}
type OwnerFeePlanV1 struct {
	Version              int              `json:"version"`
	Lane                 string           `json:"lane"`
	InnerPlan            []byte           `json:"innerPlan"`
	InnerPlanSHA256      string           `json:"innerPlanSha256"`
	TakerTerms           []byte           `json:"takerTerms"`
	TakerTermsSHA256     string           `json:"takerTermsSha256"`
	OpeningFeeReserveRaw int64            `json:"openingFeeReserveRaw"`
	Fills                []OwnerFeeFillV1 `json:"fills"`
}

func (t OwnerFeeTermsV1) bindsPlan(p OwnerModePlanV3, owner, policyDigest string) bool {
	return t.ReleaseRef == p.Intent.ReleaseRef && t.ReleaseEpoch == p.Intent.ReleaseEpoch && t.Symbol == p.Intent.Symbol && t.OwnerID == owner && t.PolicySHA256 == policyDigest && t.ObservedUnix <= p.ObservedUnix && t.ExpiresUnix >= p.ExpiresUnix
}
func (p OwnerFeePlanV1) Validate() bool { return p.validateRecipientModeV1(false) }
func (p OwnerFeePlanV1) validateRecipientModeV1(current bool) bool {
	if p.Version != OwnerFeeVersionV1 || p.Lane != OwnerFeeLaneV1 || len(p.InnerPlan) > ownerModeMaxPlanBytesV3 || len(p.TakerTerms) > feeMaxTermsBytesV1 || p.Fills == nil || len(p.Fills) > OwnerModeMaxFillsV3 ||
		!ownerModeDigestsV3(p.InnerPlanSHA256, p.TakerTermsSHA256) || ownerModeDigestV3(p.InnerPlan) != p.InnerPlanSHA256 || ownerModeDigestV3(p.TakerTerms) != p.TakerTermsSHA256 {
		return false
	}
	inner, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || inner.Intent.ReduceOnly || len(p.Fills) != len(inner.Fills) {
		return false
	}
	taker, e := DecodeOwnerFeeTermsV1(p.TakerTerms)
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
	checkTermsRecipients := func(t OwnerFeeTermsV1) bool {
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
		maker, e := DecodeOwnerFeeTermsV1(f.MakerTerms)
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
func EncodeOwnerFeePlanV1(p OwnerFeePlanV1) ([]byte, error) {
	if !p.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	b, e := json.Marshal(p)
	if e != nil || len(b) > feeMaxPlanBytesV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	return b, nil
}
func DecodeOwnerFeePlanV1(raw []byte) (OwnerFeePlanV1, error) {
	return decodeOwnerFeePlanRecipientModeV1(raw, false)
}
func decodeOwnerFeePlanRecipientModeV1(raw []byte, current bool) (OwnerFeePlanV1, error) {
	var p OwnerFeePlanV1
	if !ownerModeDecodeV3(raw, &p, feeMaxPlanBytesV1) || !p.validateRecipientModeV1(current) {
		return OwnerFeePlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}

const OwnerFeeOwnerDomainV1 = "BITDX_FUTURES_FEE_OWNER_V1\n"
const OwnerFeeMakerDomainV1 = "BITDX_FUTURES_FEE_MAKER_V1\n"

type OwnerFeeSignerPinV1 struct {
	Ref string
	Key ed25519.PublicKey
}
type OwnerFeeMakerProofV1 struct {
	EffectID         string `json:"effectId"`
	TermsSignature   []byte `json:"termsSignature"`
	ConsentSignature []byte `json:"consentSignature"`
}
type OwnerFeePlanProofV1 struct {
	PolicySignature     []byte                 `json:"policySignature"`
	OwnerSignature      []byte                 `json:"ownerSignature"`
	TakerTermsSignature []byte                 `json:"takerTermsSignature"`
	Makers              []OwnerFeeMakerProofV1 `json:"makers"`
}

func feeSignerPinGoodV1(p OwnerFeeSignerPinV1) bool {
	return ownerModeIDsV3(p.Ref) && len(p.Key) == ed25519.PublicKeySize && !bytes.Equal(p.Key, make([]byte, ed25519.PublicKeySize))
}
func feeVerifyV1(pin OwnerFeeSignerPinV1, domain string, raw, sig []byte) bool {
	return feeSignerPinGoodV1(pin) && len(sig) == ed25519.SignatureSize && ed25519.Verify(pin.Key, append([]byte(domain), raw...), sig)
}

// Protect the exact canonical bytes under independently configured signer
// pins. The owner pins and policy pin must come from actual trusted custody,
// never the request. This verifies signatures, not source truth, role ACL,
// current Book/custody or execution. Native authorization repeats the joins.
func VerifyOwnerFeePlanProofV1(raw []byte, proof OwnerFeePlanProofV1, policy OwnerFeeSignerPinV1, owners map[string]OwnerFeeSignerPinV1, now int64) bool {
	return verifyOwnerFeePlanProofRecipientModeV1(raw, proof, policy, owners, now, false)
}
func verifyOwnerFeePlanProofRecipientModeV1(raw []byte, proof OwnerFeePlanProofV1, policy OwnerFeeSignerPinV1, owners map[string]OwnerFeeSignerPinV1, now int64, current bool) bool {
	// Capture exact bounded owned inputs before decoding or verification.
	if len(raw) == 0 || len(raw) > feeMaxPlanBytesV1 || len(proof.Makers) > OwnerModeMaxFillsV3 ||
		len(proof.PolicySignature) != 64 || len(proof.OwnerSignature) != 64 || len(proof.TakerTermsSignature) != 64 || !feeSignerPinGoodV1(policy) {
		return false
	}
	raw = bytes.Clone(raw)
	policy.Key = bytes.Clone(policy.Key)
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
	p, e := decodeOwnerFeePlanRecipientModeV1(raw, current)
	if e != nil || now < 1 || len(proof.Makers) != len(p.Fills) {
		return false
	}
	inner, e := DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || now < inner.ObservedUnix || now >= inner.ExpiresUnix {
		return false
	}
	owner := owners[inner.Intent.OwnerID]
	if !feeSignerPinGoodV1(owner) {
		return false
	}
	owner.Key = bytes.Clone(owner.Key)
	if !feeSignerPinGoodV1(owner) || owner.Ref == policy.Ref || bytes.Equal(owner.Key, policy.Key) ||
		!feeVerifyV1(policy, OwnerFeePlanDomainV1, raw, proof.PolicySignature) || !feeVerifyV1(owner, OwnerFeeOwnerDomainV1, raw, proof.OwnerSignature) ||
		!feeVerifyV1(policy, OwnerFeeTermsDomainV1, p.TakerTerms, proof.TakerTermsSignature) {
		return false
	}
	refs := map[string]string{owner.Ref: inner.Intent.OwnerID}
	keys := map[string]string{string(owner.Key): inner.Intent.OwnerID}
	for i, leg := range inner.Fills {
		maker := owners[leg.MakerOwnerID]
		if !feeSignerPinGoodV1(maker) {
			return false
		}
		maker.Key = bytes.Clone(maker.Key)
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
		if !feeVerifyV1(policy, OwnerFeeTermsDomainV1, p.Fills[i].MakerTerms, mp.TermsSignature) || !feeVerifyV1(maker, OwnerFeeMakerDomainV1+mp.EffectID+"\n", raw, mp.ConsentSignature) {
			return false
		}
	}
	return true
}
