package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"math/big"
)

const OwnerFeeExitDomainV1 = "BITDX_FUTURES_FEE_EXIT_V1/"
const OwnerFeeExitRecoveryDomainV5 = "BITDX_FUTURES_FEE_EXIT_RECOVERY_V1\n"

type OwnerFeeExitAllocationV1 struct {
	QtyRaw                 int64                `json:"qtyRaw"`
	EntryNotionalRaw       int64                `json:"entryNotionalRaw"`
	RiskReleasedRaw        int64                `json:"riskReleasedRaw"`
	PositionFeeReleasedRaw int64                `json:"positionFeeReleasedRaw"`
	PnLRaw                 int64                `json:"pnlRaw"`
	Role                   string               `json:"role"`
	Fee                    OwnerFeeAllocationV1 `json:"fee"`
}
type OwnerFeeExitPlanV1 struct {
	Version                   int                       `json:"version"`
	Lane                      string                    `json:"lane"`
	InnerExitPlan             []byte                    `json:"innerExitPlan"`
	InnerExitPlanSHA256       string                    `json:"innerExitPlanSha256"`
	CancelOriginalTermsSHA256 string                    `json:"cancelOriginalTermsSha256"`
	CancelOpeningFeeRaw       int64                     `json:"cancelOpeningFeeRaw"`
	FirstTerms                []byte                    `json:"firstTerms"`
	FirstTermsSHA256          string                    `json:"firstTermsSha256"`
	SecondTerms               []byte                    `json:"secondTerms"`
	SecondTermsSHA256         string                    `json:"secondTermsSha256"`
	FirstAllocation           *OwnerFeeExitAllocationV1 `json:"firstAllocation"`
	SecondAllocation          *OwnerFeeExitAllocationV1 `json:"secondAllocation"`
}

func (t OwnerFeeTermsV1) bindsExit(p AtomicV3ExitPlan, l AtomicV3ExitLeg) bool {
	return t.ReleaseRef == p.ReleaseRef && t.ReleaseEpoch == p.ReleaseEpoch && t.Symbol == p.Symbol && t.OwnerID == l.OwnerID && t.PolicyRef == l.PolicyRef && t.PolicySHA256 == l.PolicySHA256 && t.ObservedUnix <= p.ObservedUnix && t.ExpiresUnix >= p.ExpiresUnix
}
func ComputeOwnerFeeExitAllocationsV1(p AtomicV3ExitPlan, first, second OwnerFeeTermsV1) (OwnerFeeExitAllocationV1, OwnerFeeExitAllocationV1, bool) {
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
func (p OwnerFeeExitPlanV1) Validate() bool {
	if p.Version != 1 || p.Lane != OwnerFeeLaneV1 || len(p.InnerExitPlan) == 0 || len(p.InnerExitPlan) > 16384 || !ownerModeValidDigestV3(p.InnerExitPlanSHA256) || ownerModeDigestV3(p.InnerExitPlan) != p.InnerExitPlanSHA256 {
		return false
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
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
	a, e := DecodeOwnerFeeTermsV1(p.FirstTerms)
	if e != nil {
		return false
	}
	b, e := DecodeOwnerFeeTermsV1(p.SecondTerms)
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
	for _, t := range []OwnerFeeTermsV1{a, b} {
		if !add(t.Treasury) || (t.Referral != nil && !add(*t.Referral)) {
			return false
		}
	}
	fa, sa, ok := ComputeOwnerFeeExitAllocationsV1(i, a, b)
	return ok && fa == *p.FirstAllocation && sa == *p.SecondAllocation
}
func EncodeOwnerFeeExitPlanV1(p OwnerFeeExitPlanV1) ([]byte, error) {
	if !p.Validate() {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 65536 {
		return nil, ErrOwnerModeInvalidV3
	}
	return raw, nil
}
func DecodeOwnerFeeExitPlanV1(raw []byte) (OwnerFeeExitPlanV1, error) {
	var p OwnerFeeExitPlanV1
	if !ownerModeDecodeV3(raw, &p, 65536) || !p.Validate() {
		return OwnerFeeExitPlanV1{}, ErrOwnerModeInvalidV3
	}
	return p, nil
}

// Same approved voluntary isolated close math: trading loss may consume only
// allocated risk principal; ordinary actual-trade fee is paid from cash
// available after that exact owned lot risk/position-fee release and PnL.
// Neither another order/lot hold nor a clearing pool funds the fee.
func OwnerFeeExitPostingV1(beforeTotal, beforeHeld string, a OwnerFeeExitAllocationV1) (totalAfter, heldAfter string, ok bool) {
	t, tok := feeDecimal38V1(beforeTotal)
	h, hok := feeDecimal38V1(beforeHeld)
	if !tok || !hok || t.Cmp(h) < 0 || a.RiskReleasedRaw <= 0 || a.PositionFeeReleasedRaw < 0 || a.Fee.FeeRaw < 0 || a.PnLRaw < -a.RiskReleasedRaw {
		return
	}
	released := feeSumV1(a.RiskReleasedRaw, a.PositionFeeReleasedRaw)
	afterH := new(big.Int).Sub(h, released)
	afterT := new(big.Int).Add(t, big.NewInt(a.PnLRaw))
	afterT.Sub(afterT, big.NewInt(a.Fee.FeeRaw))
	if afterH.Sign() < 0 || afterT.Cmp(afterH) < 0 || len(afterT.String()) > 38 {
		return
	}
	return afterT.String(), afterH.String(), true
}
func OwnerFeeExitCancelPostingV1(beforeTotal, beforeHeld string, leg AtomicV3ExitLeg, opening int64) (totalAfter, heldAfter string, ok bool) {
	t, tok := feeDecimal38V1(beforeTotal)
	h, hok := feeDecimal38V1(beforeHeld)
	if !tok || !hok || t.Cmp(h) < 0 || leg.RiskRaw <= 0 || leg.FeeRaw < 0 || opening < 0 {
		return
	}
	afterH := new(big.Int).Sub(h, feeSumV1(leg.RiskRaw, leg.FeeRaw, opening))
	if afterH.Sign() < 0 {
		return
	}
	return t.String(), afterH.String(), true
}

type OwnerFeeExitProofV1 struct {
	FirstSignature       []byte `json:"firstSignature"`
	SecondSignature      []byte `json:"secondSignature"`
	PolicySignature      []byte `json:"policySignature"`
	ClearingSignature    []byte `json:"clearingSignature"`
	MatchSignature       []byte `json:"matchSignature"`
	FirstTermsSignature  []byte `json:"firstTermsSignature"`
	SecondTermsSignature []byte `json:"secondTermsSignature"`
}
type OwnerFeeExitPinsV1 struct {
	Owners   map[string]OwnerFeeSignerPinV1
	Policy   OwnerFeeSignerPinV1
	Clearing map[string]OwnerFeeSignerPinV1
	Match    OwnerFeeSignerPinV1
}

func VerifyOwnerFeeExitProofV1(raw []byte, proof OwnerFeeExitProofV1, pins OwnerFeeExitPinsV1, now int64) bool {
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
	p, e := DecodeOwnerFeeExitPlanV1(raw)
	if e != nil {
		return false
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || now < i.ObservedUnix || now >= i.ExpiresUnix {
		return false
	}
	policy := pins.Policy
	first := pins.Owners[i.First.OwnerID]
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
	if !add(policy) || !add(first) || !feeVerifyV1(first, OwnerFeeExitDomainV1+"first\n", raw, proof.FirstSignature) || !feeVerifyV1(policy, OwnerFeeExitDomainV1+"policy\n", raw, proof.PolicySignature) {
		return false
	}
	if i.Kind == "CANCEL" {
		return proof.SecondSignature == nil && proof.ClearingSignature == nil && proof.MatchSignature == nil && proof.FirstTermsSignature == nil && proof.SecondTermsSignature == nil
	}
	if i.Second == nil || i.Clearing == nil {
		return false
	}
	second, clear, match := pins.Owners[i.Second.OwnerID], pins.Clearing[i.Clearing.OwnerID], pins.Match
	return add(second) && add(clear) && add(match) && feeVerifyV1(second, OwnerFeeExitDomainV1+"second\n", raw, proof.SecondSignature) && feeVerifyV1(clear, OwnerFeeExitDomainV1+"clearing\n", raw, proof.ClearingSignature) && feeVerifyV1(match, OwnerFeeExitDomainV1+"match\n", raw, proof.MatchSignature) && feeVerifyV1(policy, OwnerFeeTermsDomainV1, p.FirstTerms, proof.FirstTermsSignature) && feeVerifyV1(policy, OwnerFeeTermsDomainV1, p.SecondTerms, proof.SecondTermsSignature)
}

const OwnerFeeExitCurrentRecipientDomainV1 = "BITDX_FUTURES_FEE_EXIT_CURRENT_RECIPIENTS_V1\n"

type VerifiedOwnerFeeExitRecipientsV1 struct {
	raw, proofRaw, signature []byte
	p                        OwnerFeeCurrentRecipientProofV1
	signer                   OwnerFeeSignerPinV1
	heads                    map[string]OwnerFeeRecipientHeadV1
}

func feeExitOriginalRecipientRosterV1(p OwnerFeeExitPlanV1) (map[string]feeOriginalRecipientRosterV1, bool) {
	out := map[string]feeOriginalRecipientRosterV1{}
	for _, x := range []struct {
		raw    []byte
		digest string
	}{{p.FirstTerms, p.FirstTermsSHA256}, {p.SecondTerms, p.SecondTermsSHA256}} {
		t, e := DecodeOwnerFeeTermsV1(x.raw)
		if e != nil || ownerModeDigestV3(x.raw) != x.digest {
			return nil, false
		}
		list := []OwnerFeeRecipientV1{t.Treasury}
		if t.Referral != nil {
			list = append(list, *t.Referral)
		}
		for _, r := range list {
			v, ok := out[r.RecipientID]
			if ok && !sameFeeRecipientIdentityV1(v.recipient, r) {
				return nil, false
			}
			if !ok {
				v = feeOriginalRecipientRosterV1{r, map[string]bool{}, map[int64]string{}}
			}
			if h, ok := v.originalHeads[r.CustodyVersion]; ok && h != r.CustodySHA256 {
				return nil, false
			}
			v.originalHeads[r.CustodyVersion] = r.CustodySHA256
			v.terms[x.digest] = true
			out[r.RecipientID] = v
		}
	}
	return out, true
}
func VerifyOwnerFeeExitCurrentRecipientsV1(raw, proof, sig []byte, signer OwnerFeeSignerPinV1, leaseSHA string, now int64) (VerifiedOwnerFeeExitRecipientsV1, error) {
	var z VerifiedOwnerFeeExitRecipientsV1
	if len(raw) == 0 || len(raw) > 65536 || len(proof) == 0 || len(proof) > ownerFeeCurrentRecipientMaxV1 || len(sig) != 64 || !feeSignerPinGoodV1(signer) {
		return z, ErrOwnerModeInvalidV3
	}
	raw, proof, sig = bytes.Clone(raw), bytes.Clone(proof), bytes.Clone(sig)
	signer.Key = bytes.Clone(signer.Key)
	p, e := DecodeOwnerFeeExitPlanV1(raw)
	if e != nil {
		return z, e
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || i.Kind == "CANCEL" {
		return z, ErrOwnerModeInvalidV3
	}
	var q OwnerFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(proof, &q, ownerFeeCurrentRecipientMaxV1) || !feeCurrentRecipientProofShapeV1(q) || q.SignerRef != signer.Ref || q.OuterPlanSHA256 != ownerModeDigestV3(raw) || q.InnerPlanSHA256 != p.InnerExitPlanSHA256 ||
		q.ReleaseRef != i.ReleaseRef || q.ReleaseEpoch != i.ReleaseEpoch || q.Symbol != i.Symbol || q.WriterID != i.WriterID || q.WriterGeneration != i.WriterGeneration || q.LeaseSHA256 != leaseSHA || q.CheckpointRef != i.CheckpointRef || q.SourceSequence != i.SourceSequence || q.BookSequence != i.BookSequence || q.SourceSHA256 != i.SourceSHA256 || q.BookSHA256 != i.BookSHA256 || q.ObservedUnix < i.ObservedUnix || q.ObservedUnix > now || q.ExpiresUnix <= now || q.ExpiresUnix > i.ExpiresUnix || !feeVerifyV1(signer, OwnerFeeExitCurrentRecipientDomainV1, proof, sig) {
		return z, ErrOwnerModeInvalidV3
	}
	roster, ok := feeExitOriginalRecipientRosterV1(p)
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
	return VerifiedOwnerFeeExitRecipientsV1{raw, proof, sig, q, signer, heads}, nil
}
func (v VerifiedOwnerFeeExitRecipientsV1) ExpiryUnix() int64 { return v.p.ExpiresUnix }

type OwnerFeeExitLegReceiptV1 struct {
	Version                int    `json:"version"`
	Lane                   string `json:"lane"`
	OuterPlanSHA256        string `json:"outerPlanSha256"`
	ActionRef              string `json:"actionRef"`
	EffectID               string `json:"effectId"`
	OwnerID                string `json:"ownerId"`
	OrderID                string `json:"orderId"`
	LotID                  string `json:"lotId"`
	Role                   string `json:"role"`
	TermsSHA256            string `json:"termsSha256"`
	QtyRaw                 int64  `json:"qtyRaw"`
	EntryNotionalRaw       int64  `json:"entryNotionalRaw"`
	PnLRaw                 int64  `json:"pnlRaw"`
	RiskReleasedRaw        int64  `json:"riskReleasedRaw"`
	PositionFeeReleasedRaw int64  `json:"positionFeeReleasedRaw"`
	OpeningFeeReleasedRaw  int64  `json:"openingFeeReleasedRaw"`
	NotionalRaw            int64  `json:"notionalRaw"`
	EffectiveRateRaw8      int64  `json:"effectiveRateRaw8"`
	FeeRaw                 int64  `json:"feeRaw"`
	ReferralRaw            int64  `json:"referralRaw"`
	TreasuryRaw            int64  `json:"treasuryRaw"`
	CustodyRef             string `json:"custodyRef"`
	CustodyVersionBefore   int64  `json:"custodyVersionBefore"`
	CustodyVersionAfter    int64  `json:"custodyVersionAfter"`
	CustodySHA256Before    string `json:"custodySha256Before"`
	CustodySHA256After     string `json:"custodySha256After"`
	TotalBeforeRaw         string `json:"totalBeforeRaw"`
	TotalAfterRaw          string `json:"totalAfterRaw"`
	HeldBeforeRaw          string `json:"heldBeforeRaw"`
	HeldAfterRaw           string `json:"heldAfterRaw"`
}
type OwnerFeeExitReceiptV1 struct {
	Version            int                          `json:"version"`
	Lane               string                       `json:"lane"`
	Kind               string                       `json:"kind"`
	ActionRef          string                       `json:"actionRef"`
	EffectID           string                       `json:"effectId"`
	OuterPlanSHA256    string                       `json:"outerPlanSha256"`
	InnerPlanSHA256    string                       `json:"innerPlanSha256"`
	Status             string                       `json:"status"`
	WriterGeneration   int64                        `json:"writerGeneration"`
	DecisionUnix       int64                        `json:"decisionUnix"`
	QtyRaw             int64                        `json:"qtyRaw"`
	CanceledOrderID    string                       `json:"canceledOrderId"`
	CanceledVersion    int64                        `json:"canceledVersion"`
	CancelHeldReleased int64                        `json:"cancelHeldReleased"`
	LongLotID          string                       `json:"longLotId"`
	ShortLotID         string                       `json:"shortLotId"`
	TradeID            string                       `json:"tradeId"`
	LongPnLRaw         int64                        `json:"longPnlRaw"`
	ShortPnLRaw        int64                        `json:"shortPnlRaw"`
	LongHeldReleased   int64                        `json:"longHeldReleased"`
	ShortHeldReleased  int64                        `json:"shortHeldReleased"`
	PoolPrincipalAfter int64                        `json:"poolPrincipalAfter"`
	PoolSurplusAfter   int64                        `json:"poolSurplusAfter"`
	PoolVersionAfter   int64                        `json:"poolVersionAfter"`
	ExecutionFeeRaw    int64                        `json:"executionFeeRaw"`
	ReferralRaw        int64                        `json:"referralRaw"`
	TreasuryRaw        int64                        `json:"treasuryRaw"`
	Legs               []OwnerFeeOriginalV1         `json:"legs"`
	Postings           []OwnerFeeOriginalV1         `json:"postings"`
	Slice              *AtomicV3PartialSliceReceipt `json:"slice,omitempty"`
}

func feeExitLegOriginalV1(o OwnerFeeOriginalV1, outer string, p AtomicV3ExitPlan, l AtomicV3ExitLeg, allocation OwnerFeeExitAllocationV1, term string, opening int64) bool {
	var r OwnerFeeExitLegReceiptV1
	if !feeOriginalValidV1(o, 8192) || !feeReadOutcomeObjectV1(o.OriginalBytes, &r, []string{"version", "lane", "outerPlanSha256", "actionRef", "effectId", "ownerId", "orderId", "lotId", "role", "termsSha256", "qtyRaw", "entryNotionalRaw", "pnlRaw", "riskReleasedRaw", "positionFeeReleasedRaw", "openingFeeReleasedRaw", "notionalRaw", "effectiveRateRaw8", "feeRaw", "referralRaw", "treasuryRaw", "custodyRef", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "totalBeforeRaw", "totalAfterRaw", "heldBeforeRaw", "heldAfterRaw"}, nil) {
		return false
	}
	if r.Version != 1 || r.Lane != OwnerFeeLaneV1 || r.OuterPlanSHA256 != outer || r.ActionRef != p.ActionRef || r.EffectID != p.EffectID || r.OwnerID != l.OwnerID || r.OrderID != l.OrderID || r.LotID != l.LotID || r.Role != allocation.Role || r.TermsSHA256 != term || r.QtyRaw != allocation.QtyRaw || r.EntryNotionalRaw != allocation.EntryNotionalRaw || r.PnLRaw != allocation.PnLRaw || r.RiskReleasedRaw != allocation.RiskReleasedRaw || r.PositionFeeReleasedRaw != allocation.PositionFeeReleasedRaw || r.OpeningFeeReleasedRaw != opening ||
		(OwnerFeeAllocationV1{r.NotionalRaw, r.EffectiveRateRaw8, r.FeeRaw, r.ReferralRaw, r.TreasuryRaw}) != allocation.Fee || r.CustodyRef != l.CustodyRef || r.CustodyVersionBefore != l.CustodyVersion || !feeNextV1(r.CustodyVersionBefore, r.CustodyVersionAfter) || r.CustodySHA256Before != l.CustodySHA256 || !ownerModeValidDigestV3(r.CustodySHA256After) || r.CustodySHA256Before == r.CustodySHA256After {
		return false
	}
	var total, held string
	var ok bool
	if p.Kind == "CANCEL" {
		total, held, ok = OwnerFeeExitCancelPostingV1(r.TotalBeforeRaw, r.HeldBeforeRaw, l, opening)
	} else {
		total, held, ok = OwnerFeeExitPostingV1(r.TotalBeforeRaw, r.HeldBeforeRaw, allocation)
	}
	return ok && total == r.TotalAfterRaw && held == r.HeldAfterRaw
}

// Exact original native receipt bytes only. Actual signed current recovery
// independently binds same-XID native facts, complete source/Book and heads.
func DecodeOwnerFeeExitReceiptV1(raw, planRaw []byte, current *VerifiedOwnerFeeExitRecipientsV1) (OwnerFeeExitReceiptV1, error) {
	var r OwnerFeeExitReceiptV1
	if len(raw) == 0 || len(raw) > 131072 || len(planRaw) == 0 || len(planRaw) > 65536 {
		return r, ErrOwnerModeInvalidV3
	}
	raw, planRaw = bytes.Clone(raw), bytes.Clone(planRaw)
	p, e := DecodeOwnerFeeExitPlanV1(planRaw)
	if e != nil {
		return r, e
	}
	i, e := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil {
		return r, e
	}
	keys := []string{"version", "lane", "kind", "actionRef", "effectId", "outerPlanSha256", "innerPlanSha256", "status", "writerGeneration", "decisionUnix", "qtyRaw", "canceledOrderId", "canceledVersion", "cancelHeldReleased", "longLotId", "shortLotId", "tradeId", "longPnlRaw", "shortPnlRaw", "longHeldReleased", "shortHeldReleased", "poolPrincipalAfter", "poolSurplusAfter", "poolVersionAfter", "executionFeeRaw", "referralRaw", "treasuryRaw", "legs", "postings"}
	if i.Kind == "PARTIAL_PAIRED_CLOSE" {
		keys = append(keys, "slice")
	}
	if !ownerModeReadObjectV3(raw, &r, keys...) || r.Version != 1 || r.Lane != OwnerFeeLaneV1 || r.Kind != i.Kind || r.ActionRef != i.ActionRef || r.EffectID != i.EffectID || r.OuterPlanSHA256 != ownerModeDigestV3(planRaw) || r.InnerPlanSHA256 != p.InnerExitPlanSHA256 || r.Status != "COMMITTED" || r.WriterGeneration != i.WriterGeneration || r.DecisionUnix < i.ObservedUnix || r.DecisionUnix >= i.ExpiresUnix || r.Legs == nil || r.Postings == nil {
		return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	var nested struct {
		Legs, Postings []json.RawMessage
		Slice          json.RawMessage
	}
	if json.Unmarshal(raw, &nested) != nil || len(nested.Legs) != len(r.Legs) || len(nested.Postings) != len(r.Postings) {
		return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	if i.Kind == "PARTIAL_PAIRED_CLOSE" {
		var s map[string]json.RawMessage
		if !ownerModeReadObjectV3(nested.Slice, &s, "long", "short") {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		for _, k := range []string{"long", "short"} {
			var q AtomicV3PartialLegReceipt
			if !ownerModeReadObjectV3(s[k], &q, "lotVersionBefore", "lotVersionAfter", "quantityBefore", "quantityClosed", "quantityAfter", "basisBefore", "basisReleased", "basisAfter", "riskBefore", "riskReleased", "riskAfter", "feeBefore", "feeReleased", "feeAfter") {
				return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
			}
		}
	}
	used := map[string]bool{}
	for j, l := range nested.Legs {
		if !ownerModeReadObjectV3(l, &r.Legs[j], "originalBytes", "originalSha256") || used[r.Legs[j].OriginalSHA256] {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		used[r.Legs[j].OriginalSHA256] = true
	}
	for j, l := range nested.Postings {
		if !ownerModeReadObjectV3(l, &r.Postings[j], "originalBytes", "originalSha256") || used[r.Postings[j].OriginalSHA256] {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		used[r.Postings[j].OriginalSHA256] = true
	}
	if i.Kind == "CANCEL" {
		release := feeSumV1(i.First.RiskRaw, i.First.FeeRaw, p.CancelOpeningFeeRaw)
		a := OwnerFeeExitAllocationV1{QtyRaw: i.First.QtyRaw, RiskReleasedRaw: i.First.RiskRaw, PositionFeeReleasedRaw: i.First.FeeRaw, Role: "CANCEL"}
		if current != nil || !release.IsInt64() || r.QtyRaw != i.First.QtyRaw || r.CanceledOrderID != i.First.OrderID || r.CanceledVersion != i.First.Version+1 || r.CancelHeldReleased != release.Int64() || r.LongLotID != "" || r.ShortLotID != "" || r.TradeID != "" || r.LongPnLRaw != 0 || r.ShortPnLRaw != 0 || r.LongHeldReleased != 0 || r.ShortHeldReleased != 0 || r.PoolPrincipalAfter != 0 || r.PoolSurplusAfter != 0 || r.PoolVersionAfter != 0 || r.ExecutionFeeRaw != 0 || r.ReferralRaw != 0 || r.TreasuryRaw != 0 || r.Slice != nil || len(r.Legs) != 1 || len(r.Postings) != 0 || !feeExitLegOriginalV1(r.Legs[0], r.OuterPlanSHA256, i, i.First, a, p.CancelOriginalTermsSHA256, p.CancelOpeningFeeRaw) {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		return r, nil
	}
	if current == nil || !bytes.Equal(current.raw, planRaw) || len(current.heads) == 0 || r.DecisionUnix < current.p.ObservedUnix || r.DecisionUnix >= current.p.ExpiresUnix || len(r.Legs) != 2 || i.Second == nil || i.Clearing == nil || p.FirstAllocation == nil || p.SecondAllocation == nil {
		return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	l, s, slice, ok := atomicV3ExitAllocatedLegs(i)
	lp, sp, principal, surplus, mok := atomicV3WholeCloseMath(i)
	fa, sa := *p.FirstAllocation, *p.SecondAllocation
	fee, ref, treasury := feeSumV1(fa.Fee.FeeRaw, sa.Fee.FeeRaw), feeSumV1(fa.Fee.ReferralRaw, sa.Fee.ReferralRaw), feeSumV1(fa.Fee.TreasuryRaw, sa.Fee.TreasuryRaw)
	if !ok || !mok || !fee.IsInt64() || !ref.IsInt64() || !treasury.IsInt64() || r.QtyRaw != l.QtyRaw || r.CanceledOrderID != "" || r.CanceledVersion != 0 || r.CancelHeldReleased != 0 || r.LongLotID != l.LotID || r.ShortLotID != s.LotID || r.TradeID != i.TradeID || r.LongPnLRaw != lp || r.ShortPnLRaw != sp || r.LongHeldReleased != l.RiskRaw+l.FeeRaw || r.ShortHeldReleased != s.RiskRaw+s.FeeRaw || r.PoolPrincipalAfter != principal || r.PoolSurplusAfter != surplus || r.PoolVersionAfter != i.Clearing.Version+1 || r.ExecutionFeeRaw != fee.Int64() || r.ReferralRaw != ref.Int64() || r.TreasuryRaw != treasury.Int64() ||
		(slice == nil) != (r.Slice == nil) || slice != nil && *slice != *r.Slice || !feeExitLegOriginalV1(r.Legs[0], r.OuterPlanSHA256, i, i.First, fa, p.FirstTermsSHA256, 0) || !feeExitLegOriginalV1(r.Legs[1], r.OuterPlanSHA256, i, *i.Second, sa, p.SecondTermsSHA256, 0) {
		return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	t1, e := DecodeOwnerFeeTermsV1(p.FirstTerms)
	if e != nil {
		return OwnerFeeExitReceiptV1{}, e
	}
	t2, e := DecodeOwnerFeeTermsV1(p.SecondTerms)
	if e != nil {
		return OwnerFeeExitReceiptV1{}, e
	}
	expected := feeAppendPostingsV1(nil, i.EffectID, fa.Role, t1, fa.Fee)
	expected = feeAppendPostingsV1(expected, i.EffectID, sa.Role, t2, sa.Fee)
	if len(expected) != len(r.Postings) {
		return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
	}
	heads := map[string]OwnerFeeRecipientHeadV1{}
	for k, v := range current.heads {
		heads[k] = v
	}
	for j, x := range expected {
		o := r.Postings[j]
		var z OwnerFeeRecipientPostingV1
		if !feeOriginalValidV1(o, 8192) || !ownerModeReadObjectV3(o.OriginalBytes, &z, "version", "lane", "outerPlanSha256", "effectId", "role", "kind", "recipientId", "custodyRef", "approvalRef", "approvalSha256", "custodyVersionBefore", "custodyVersionAfter", "custodySha256Before", "custodySha256After", "creditedBeforeRaw", "creditedAfterRaw", "creditRaw") {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		old, ok := heads[x.recipient.RecipientID]
		id := old.Recipient
		if !ok || !sameFeeRecipientIdentityV1(id, x.recipient) || z.Version != 1 || z.Lane != OwnerFeeLaneV1 || z.OuterPlanSHA256 != r.OuterPlanSHA256 || z.EffectID != i.EffectID || z.Role != x.role || z.Kind != x.kind || z.RecipientID != id.RecipientID || z.CustodyRef != id.CustodyRef || z.ApprovalRef != id.ApprovalRef || z.ApprovalSHA256 != id.ApprovalSHA256 || z.CustodyVersionBefore != id.CustodyVersion || z.CustodySHA256Before != id.CustodySHA256 || z.CreditedBeforeRaw != old.CreditedRaw || z.CreditRaw != x.amount || !ownerModeValidDigestV3(z.CustodySHA256After) {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		b, bok := feeDecimal38V1(z.CreditedBeforeRaw)
		a, aok := feeDecimal38V1(z.CreditedAfterRaw)
		if !bok || !aok || new(big.Int).Add(b, big.NewInt(z.CreditRaw)).Cmp(a) != 0 || z.CreditRaw == 0 && (z.CustodyVersionAfter != z.CustodyVersionBefore || z.CustodySHA256After != z.CustodySHA256Before) || z.CreditRaw > 0 && (!feeNextV1(z.CustodyVersionBefore, z.CustodyVersionAfter) || z.CustodySHA256After == z.CustodySHA256Before) {
			return OwnerFeeExitReceiptV1{}, ErrOwnerModeInvalidV3
		}
		id.CustodyVersion = z.CustodyVersionAfter
		id.CustodySHA256 = z.CustodySHA256After
		heads[z.RecipientID] = OwnerFeeRecipientHeadV1{id, z.CreditedAfterRaw}
	}
	return r, nil
}
