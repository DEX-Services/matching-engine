package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"strconv"
)

const ConditionalProtectionArmDomainV1 = "BITDX_FUTURES_CONDITIONAL_ARM_V1/"
const ConditionalProtectionStateDomainV1 = "BITDX_FUTURES_CONDITIONAL_STATE_V1\n"
const ConditionalProtectionMarkDomainV1 = "BITDX_FUTURES_CONDITIONAL_MARK_V1\n"
const ConditionalProtectionReceiptDomainV1 = "BITDX_FUTURES_CONDITIONAL_RECEIPT_V1\n"

// This initial stock-isolated conditional contract does not change the
// existing opening/exit wire or live admission. All external signer pins
// require independently admitted protected provisioning.
type ConditionalProtectionArmGrantV1 struct {
	Version              int    `json:"version"`
	ReleaseRef           string `json:"releaseRef"`
	ReleaseEpoch         int64  `json:"releaseEpoch"`
	Symbol               string `json:"symbol"`
	OwnerID              string `json:"ownerId"`
	ParentOrderID        string `json:"parentOrderId"`
	TradeID              string `json:"tradeId"`
	LotID                string `json:"lotId"`
	PositionSide         string `json:"positionSide"`
	OpeningPlanSHA256    string `json:"openingPlanSha256"`
	OpeningOutcomeSHA256 string `json:"openingOutcomeSha256"`
	OpeningReceiptSHA256 string `json:"openingReceiptSha256"`
	EntryReferenceRaw    int64  `json:"entryReferenceRaw"`
	EntryReferenceSHA256 string `json:"entryReferenceSha256"`
	TakeProfitRaw        int64  `json:"takeProfitRaw"`
	StopLossRaw          int64  `json:"stopLossRaw"`
	StopMarketWorstRaw   int64  `json:"stopMarketWorstRaw"`
	MaxPriceRaw          int64  `json:"maxPriceRaw"`
	TickRaw              int64  `json:"tickRaw"`
	PolicyRef            string `json:"policyRef"`
	PolicySHA256         string `json:"policySha256"`
	ObservedUnix         int64  `json:"observedUnix"`
	ExpiresUnix          int64  `json:"expiresUnix"`
}
type ConditionalProtectionHeadV1 struct {
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	LeaseSHA256      string `json:"leaseSha256"`
	CheckpointRef    string `json:"checkpointRef"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
}

func conditionalHeadV1(v NativePlanVerifiedPrestateV1) ConditionalProtectionHeadV1 {
	p := v.pin
	return ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, p.LeaseSHA256, p.CheckpointRef, p.SourceSequence, p.BookSequence, p.SourceSHA256, p.BookSHA256}
}

type ConditionalProtectionPinsV1 struct {
	Owner, Policy, Group, Mark                                                    OwnerFeeSignerPinV1
	OwnerID, OriginalRecoveryRef, OriginalRecoveryKeySHA256, EntryReferenceSHA256 string
}
type ConditionalProtectionArmProposalV1 struct {
	Version            int                         `json:"version"`
	GrantSHA256        string                      `json:"grantSha256"`
	GroupRef           string                      `json:"groupRef"`
	TakeProfitRef      string                      `json:"takeProfitRef"`
	StopLossRef        string                      `json:"stopLossRef"`
	OwnerID            string                      `json:"ownerId"`
	PositionSide       string                      `json:"positionSide"`
	ReduceSide         string                      `json:"reduceSide"`
	ReduceOnly         bool                        `json:"reduceOnly"`
	TakeProfitKind     string                      `json:"takeProfitKind"`
	TakeProfitLimitRaw int64                       `json:"takeProfitLimitRaw"`
	StopLossKind       string                      `json:"stopLossKind"`
	StopLossTriggerRaw int64                       `json:"stopLossTriggerRaw"`
	StopMarketWorstRaw int64                       `json:"stopMarketWorstRaw"`
	MaxPriceRaw        int64                       `json:"maxPriceRaw"`
	TickRaw            int64                       `json:"tickRaw"`
	OpeningQtyRaw      int64                       `json:"openingQtyRaw"`
	PositionVersion    int64                       `json:"positionVersion"`
	ProtectedQtyRaw    int64                       `json:"protectedQtyRaw"`
	Head               ConditionalProtectionHeadV1 `json:"head"`
}
type VerifiedConditionalArmV1 struct {
	grant    ConditionalProtectionArmGrantV1
	proposal ConditionalProtectionArmProposalV1
	raw      []byte
	pins     ConditionalProtectionPinsV1
	valid    bool
}

func (v VerifiedConditionalArmV1) ArmProposal() ([]byte, bool) {
	if !v.valid {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func conditionalStockCurrentV1(v NativePlanVerifiedPrestateV1, now int64) bool {
	return v.valid && v.pin.Version == 3 && v.pin.Lane == NativeStockPlanLaneV1 && now >= v.checkpoint.ObservedUnix && now < v.checkpoint.ExpiresUnix && now < v.pin.ExpiresUnix
}
func ownConditionalPinsV1(p ConditionalProtectionPinsV1, v NativePlanVerifiedPrestateV1) (ConditionalProtectionPinsV1, bool) {
	if !ownerModeIDsV3(p.OwnerID, p.OriginalRecoveryRef) || !ownerModeDigestsV3(p.OriginalRecoveryKeySHA256, p.EntryReferenceSHA256) || len(v.pin.CheckpointSigner) != 32 {
		return ConditionalProtectionPinsV1{}, false
	}
	refs := map[string]bool{v.pin.CheckpointSignerRef: true, p.OriginalRecoveryRef: true}
	keys := map[string]bool{string(v.pin.CheckpointSigner): true}
	if p.OriginalRecoveryRef == v.pin.CheckpointSignerRef || p.OriginalRecoveryKeySHA256 == ownerModeDigestV3(v.pin.CheckpointSigner) {
		return ConditionalProtectionPinsV1{}, false
	}
	for _, x := range []*OwnerFeeSignerPinV1{&p.Owner, &p.Policy, &p.Group, &p.Mark} {
		if len(x.Key) != 32 {
			return ConditionalProtectionPinsV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		if !feeSignerPinGoodV1(*x) || refs[x.Ref] || keys[string(x.Key)] || ownerModeDigestV3(x.Key) == p.OriginalRecoveryKeySHA256 {
			return ConditionalProtectionPinsV1{}, false
		}
		refs[x.Ref], keys[string(x.Key)] = true, true
	}
	return p, true
}
func conditionalRecoveryProvenanceV1(r ownerModeRecoveryProvenanceV3, p ConditionalProtectionPinsV1, v NativePlanVerifiedPrestateV1) bool {
	return r.recoveryRef == p.OriginalRecoveryRef && r.recoverySHA256 == p.OriginalRecoveryKeySHA256 && r.checkpointRef == v.pin.CheckpointSignerRef && r.checkpointSHA256 == ownerModeDigestV3(v.pin.CheckpointSigner) && r.leaseSHA256 == v.pin.LeaseSHA256
}
func conditionalPriceV1(raw, tick, max int64) bool {
	return raw > 0 && tick > 0 && max >= raw && raw%tick == 0
}
func validateConditionalGrantV1(g ConditionalProtectionArmGrantV1) bool {
	if g.Version != 1 || g.ReleaseEpoch < 1 || !ownerModeStockV3(g.Symbol) || !ownerModeIDsV3(g.ReleaseRef, g.OwnerID, g.ParentOrderID, g.TradeID, g.PolicyRef) || g.LotID != g.TradeID+":"+g.PositionSide || !ownerModeSideV3(g.PositionSide) || !ownerModeDigestsV3(g.OpeningPlanSHA256, g.OpeningOutcomeSHA256, g.OpeningReceiptSHA256, g.EntryReferenceSHA256, g.PolicySHA256) || g.EntryReferenceRaw <= 0 || g.TickRaw <= 0 || g.MaxPriceRaw <= 0 || g.ObservedUnix < 1 || g.ExpiresUnix <= g.ObservedUnix || g.ExpiresUnix > 999999999999 || g.TakeProfitRaw < 0 || g.StopLossRaw < 0 || g.TakeProfitRaw == 0 && g.StopLossRaw == 0 {
		return false
	}
	if g.TakeProfitRaw > 0 && (!conditionalPriceV1(g.TakeProfitRaw, g.TickRaw, g.MaxPriceRaw) || g.PositionSide == "LONG" && g.TakeProfitRaw <= g.EntryReferenceRaw || g.PositionSide == "SHORT" && g.TakeProfitRaw >= g.EntryReferenceRaw) {
		return false
	}
	if g.StopLossRaw > 0 && (!conditionalPriceV1(g.StopLossRaw, g.TickRaw, g.MaxPriceRaw) || !conditionalPriceV1(g.StopMarketWorstRaw, g.TickRaw, g.MaxPriceRaw) || g.PositionSide == "LONG" && (g.StopLossRaw >= g.EntryReferenceRaw || g.StopMarketWorstRaw > g.StopLossRaw) || g.PositionSide == "SHORT" && (g.StopLossRaw <= g.EntryReferenceRaw || g.StopMarketWorstRaw < g.StopLossRaw)) {
		return false
	}
	return g.StopLossRaw != 0 || g.StopMarketWorstRaw == 0
}
func EncodeConditionalProtectionArmGrantV1(g ConditionalProtectionArmGrantV1) ([]byte, error) {
	if !validateConditionalGrantV1(g) {
		return nil, ErrOwnerModeInvalidV3
	}
	return json.Marshal(g)
}

// Arm only the actual independently recovered native opening fill, never
// a requested or merely resting quantity. Maker fills are correlated to
// the actual parent order and original native fill receipt of the taker
// plan. Entry reference for market admission is an independent original
// evidence pin, not a new mark or re-derived quote. A smaller current lot
// is permitted only from the separately verified native prestate.
func VerifyConditionalProtectionArmV1(v NativePlanVerifiedPrestateV1, opening OwnerModeVerifiedRecoveryV3, openingPlan, grantRaw, ownerSig, policySig []byte, pins ConditionalProtectionPinsV1, now int64) (VerifiedConditionalArmV1, error) {
	var z VerifiedConditionalArmV1
	fail := ErrOwnerModeInvalidV3
	if !conditionalStockCurrentV1(v, now) || len(openingPlan) == 0 || len(openingPlan) > ownerModeMaxPlanBytesV3 || len(grantRaw) == 0 || len(grantRaw) > 8192 || len(ownerSig) != 64 || len(policySig) != 64 {
		return z, fail
	}
	openingPlan, grantRaw, ownerSig, policySig = bytes.Clone(openingPlan), bytes.Clone(grantRaw), bytes.Clone(ownerSig), bytes.Clone(policySig)
	pins, ok := ownConditionalPinsV1(pins, v)
	if !ok {
		return z, fail
	}
	var g ConditionalProtectionArmGrantV1
	if !ownerModeDecodeV3(grantRaw, &g, 8192) || !validateConditionalGrantV1(g) || g.OwnerID != pins.OwnerID || g.EntryReferenceSHA256 != pins.EntryReferenceSHA256 || g.ObservedUnix > now || g.ExpiresUnix <= now || !feeVerifyV1(pins.Owner, ConditionalProtectionArmDomainV1+"owner\n", grantRaw, ownerSig) || !feeVerifyV1(pins.Policy, ConditionalProtectionArmDomainV1+"policy\n", grantRaw, policySig) {
		return z, fail
	}
	original, ok := opening.OriginalOutcome()
	m := opening.manifest
	h := conditionalHeadV1(v)
	if !ok || !conditionalRecoveryProvenanceV1(opening.provenance, pins, v) || m.SignerRef != pins.OriginalRecoveryRef || m.ObservedUnix > now || m.ExpiresUnix <= now || m.ReleaseRef != h.ReleaseRef || m.ReleaseEpoch != h.ReleaseEpoch || m.Symbol != h.Symbol || m.WriterID != h.WriterID || m.WriterGeneration != h.WriterGeneration || m.CurrentCheckpointRef != h.CheckpointRef || m.CurrentSourceSequence != h.SourceSequence || m.CurrentBookSequence != h.BookSequence || m.CurrentSourceSHA256 != h.SourceSHA256 || m.CurrentBookSHA256 != h.BookSHA256 || g.ReleaseRef != h.ReleaseRef || g.ReleaseEpoch != h.ReleaseEpoch || g.Symbol != h.Symbol || g.OpeningPlanSHA256 != m.PlanSHA256 || g.OpeningPlanSHA256 != ownerModeDigestV3(openingPlan) || g.OpeningOutcomeSHA256 != m.OutcomeSHA256 || g.OpeningOutcomeSHA256 != ownerModeDigestV3(original) {
		return z, fail
	}
	p, e := DecodeOwnerModePlanV3(openingPlan)
	if e != nil || p.Intent.ReduceOnly {
		return z, fail
	}
	out, e := DecodeOwnerModeOutcomeV3(original, p)
	if e != nil || out.Outcome != "COMMITTED" || len(out.Fills) != len(p.Fills) {
		return z, fail
	}
	var qty int64
	for j, f := range p.Fills {
		if f.TradeID != g.TradeID || out.Fills[j].ReceiptSHA256 != g.OpeningReceiptSHA256 {
			continue
		}
		taker := p.Intent.OwnerID == g.OwnerID && p.Intent.OrderID == g.ParentOrderID && p.Intent.Side == g.PositionSide && p.Intent.PolicyRef == g.PolicyRef && p.Intent.PolicySHA256 == g.PolicySHA256
		maker := f.MakerOwnerID == g.OwnerID && f.MakerOrderID == g.ParentOrderID && f.MakerSide == g.PositionSide && f.MakerPolicySHA256 == g.PolicySHA256
		if taker && p.Intent.OrderType == "LIMIT" && g.EntryReferenceRaw != p.Intent.LimitPriceRaw || maker && g.EntryReferenceRaw != f.PriceRaw {
			return z, fail
		}
		if taker || maker {
			qty = f.QtyRaw
			break
		}
	}
	l, exists := v.lots[g.LotID]
	c, owned := v.custody[g.OwnerID]
	if qty <= 0 || !exists || !owned || l.Account != g.OwnerID || l.OriginOrderID != g.ParentOrderID || l.Side != g.PositionSide || l.Version < 1 || l.QtyRaw <= 0 || l.QtyRaw > qty || c.OwnerID != g.OwnerID {
		return z, fail
	}
	// These are deterministic proposal references, not invented native
	// order IDs. A native group writer must persist the actual mapping.
	refRaw, _ := json.Marshal([]string{g.ReleaseRef, strconv.FormatInt(g.ReleaseEpoch, 10), g.Symbol, g.OwnerID, g.ParentOrderID, g.TradeID})
	id := ownerModeDigestV3(refRaw)
	reduceSide := "SHORT"
	if g.PositionSide == "SHORT" {
		reduceSide = "LONG"
	}
	proposal := ConditionalProtectionArmProposalV1{Version: 1, GrantSHA256: ownerModeDigestV3(grantRaw), GroupRef: "protection-" + id, OwnerID: g.OwnerID, PositionSide: g.PositionSide, ReduceSide: reduceSide, ReduceOnly: true, TakeProfitLimitRaw: g.TakeProfitRaw, StopLossTriggerRaw: g.StopLossRaw, StopMarketWorstRaw: g.StopMarketWorstRaw, MaxPriceRaw: g.MaxPriceRaw, TickRaw: g.TickRaw, OpeningQtyRaw: qty, PositionVersion: l.Version, ProtectedQtyRaw: l.QtyRaw, Head: h}
	if g.TakeProfitRaw > 0 {
		proposal.TakeProfitRef = "tp-" + id
		proposal.TakeProfitKind = "LIMIT_GTC"
	}
	if g.StopLossRaw > 0 {
		proposal.StopLossRef = "sl-" + id
		proposal.StopLossKind = "STOP_MARKET_IOC"
	}
	raw, e := json.Marshal(proposal)
	if e != nil {
		return z, fail
	}
	return VerifiedConditionalArmV1{g, proposal, raw, pins, true}, nil
}

// Exact future native group/current state. A producer must read the actual
// durable original arm and actual leg mapping under the current scoped
// source, not reconstruct an ARMED state from the proposal.
type ConditionalProtectionStateV1 struct {
	Version               int                         `json:"version"`
	SignerRef             string                      `json:"signerRef"`
	ArmSHA256             string                      `json:"armSha256"`
	GroupRef              string                      `json:"groupRef"`
	GroupVersion          int64                       `json:"groupVersion"`
	TakeProfitOrderID     string                      `json:"takeProfitOrderId"`
	StopLossOrderID       string                      `json:"stopLossOrderId"`
	TakeProfitState       string                      `json:"takeProfitState"`
	StopLossState         string                      `json:"stopLossState"`
	WinnerRole            string                      `json:"winnerRole"`
	PendingIntentSHA256   string                      `json:"pendingIntentSha256"`
	OwnerID               string                      `json:"ownerId"`
	LotID                 string                      `json:"lotId"`
	PositionVersion       int64                       `json:"positionVersion"`
	PositionQtyRaw        int64                       `json:"positionQtyRaw"`
	ProtectedRemainingRaw int64                       `json:"protectedRemainingRaw"`
	CustodyRef            string                      `json:"custodyRef"`
	CustodyVersion        int64                       `json:"custodyVersion"`
	CustodySHA256         string                      `json:"custodySha256"`
	Head                  ConditionalProtectionHeadV1 `json:"head"`
	ObservedUnix          int64                       `json:"observedUnix"`
	ExpiresUnix           int64                       `json:"expiresUnix"`
}
type ConditionalProtectionMarkV1 struct {
	Version     int                         `json:"version"`
	SignerRef   string                      `json:"signerRef"`
	Head        ConditionalProtectionHeadV1 `json:"head"`
	FrameSHA256 string                      `json:"frameSha256"`
	PriceRaw    int64                       `json:"priceRaw"`
	SourceMS    int64                       `json:"sourceMS"`
	ObservedMS  int64                       `json:"observedMS"`
	ExpiresMS   int64                       `json:"expiresMS"`
}
type ConditionalProtectionIntentV1 struct {
	Version         int                         `json:"version"`
	ArmSHA256       string                      `json:"armSha256"`
	StateSHA256     string                      `json:"stateSha256"`
	GroupRef        string                      `json:"groupRef"`
	GroupVersion    int64                       `json:"groupVersion"`
	Role            string                      `json:"role"`
	WinningOrderID  string                      `json:"winningOrderId"`
	SiblingOrderID  string                      `json:"siblingOrderId"`
	LotID           string                      `json:"lotId"`
	PositionVersion int64                       `json:"positionVersion"`
	QtyRaw          int64                       `json:"qtyRaw"`
	LimitRaw        int64                       `json:"limitRaw"`
	MarkSHA256      string                      `json:"markSha256"`
	ClosePlanSHA256 string                      `json:"closePlanSha256"`
	ActionRef       string                      `json:"actionRef"`
	EffectID        string                      `json:"effectId"`
	Head            ConditionalProtectionHeadV1 `json:"head"`
	NotBeforeMS     int64                       `json:"notBeforeMS"`
	ExpiresMS       int64                       `json:"expiresMS"`
}
type VerifiedConditionalIntentV1 struct {
	intent                                                      ConditionalProtectionIntentV1
	state                                                       ConditionalProtectionStateV1
	arm                                                         VerifiedConditionalArmV1
	raw                                                         []byte
	originalCheckpointSignerRef, originalCheckpointSignerSHA256 string
}

func (v VerifiedConditionalIntentV1) Proposal(nowMS int64) ([]byte, bool) {
	if len(v.raw) == 0 || nowMS < v.intent.NotBeforeMS || nowMS >= v.intent.ExpiresMS {
		return nil, false
	}
	return bytes.Clone(v.raw), true
}
func conditionalLotMatchesV1(v NativePlanVerifiedPrestateV1, l AtomicV3ExitLeg) bool {
	a, ok := v.lots[l.LotID]
	c, owned := v.custody[l.OwnerID]
	return ok && owned && a.ID == l.LotID && a.Account == l.OwnerID && a.OriginOrderID == l.OrderID && a.Side == l.Side && a.Version == l.Version && a.QtyRaw == l.QtyRaw && a.EntryNotionalRaw.String() == strconv.FormatInt(l.EntryNotionalRaw, 10) && a.RiskRaw == l.RiskRaw && a.FeeRaw == l.FeeRaw && c.OwnerID == l.OwnerID && c.CustodyRef == l.CustodyRef && c.Version == l.CustodyVersion && c.CustodySHA256 == l.CustodySHA256
}

// This returns immutable proposed close intent only. The supplied exact
// paired native close plan still needs separate final approvals and native
// one-use group/intent CAS. A pending group is never re-dispatched here.
func PrepareConditionalProtectionIntentV1(v NativePlanVerifiedPrestateV1, arm VerifiedConditionalArmV1, stateRaw, stateSig, markRaw, markSig, closePlan []byte, role string, nowMS int64) (VerifiedConditionalIntentV1, error) {
	var z VerifiedConditionalIntentV1
	fail := ErrOwnerModeInvalidV3
	now := nowMS / 1000
	if !arm.valid || !conditionalStockCurrentV1(v, now) || len(stateRaw) == 0 || len(stateRaw) > 8192 || len(stateSig) != 64 || len(closePlan) == 0 || len(closePlan) > 16384 || len(markRaw) > 8192 || len(markSig) > 64 || (role != "TP" && role != "SL") {
		return z, fail
	}
	stateRaw, stateSig, markRaw, markSig, closePlan = bytes.Clone(stateRaw), bytes.Clone(stateSig), bytes.Clone(markRaw), bytes.Clone(markSig), bytes.Clone(closePlan)
	var s ConditionalProtectionStateV1
	g, h := arm.grant, conditionalHeadV1(v)
	if _, ok := ownConditionalPinsV1(arm.pins, v); !ok {
		return z, fail
	}
	if h.ReleaseRef != g.ReleaseRef || h.ReleaseEpoch != g.ReleaseEpoch || h.Symbol != g.Symbol || !ownerModeDecodeV3(stateRaw, &s, 8192) || s.Version != 1 || s.SignerRef != arm.pins.Group.Ref || !feeVerifyV1(arm.pins.Group, ConditionalProtectionStateDomainV1, stateRaw, stateSig) || s.ArmSHA256 != ownerModeDigestV3(arm.raw) || s.GroupRef != arm.proposal.GroupRef || s.GroupVersion < 1 || s.GroupVersion == int64(^uint64(0)>>1) || s.PendingIntentSHA256 != "" || s.OwnerID != g.OwnerID || s.LotID != g.LotID || s.Head != h || s.ObservedUnix < v.checkpoint.ObservedUnix || s.ObservedUnix > now || s.ExpiresUnix <= now || s.ExpiresUnix > min(v.checkpoint.ExpiresUnix, v.pin.ExpiresUnix) || s.PositionVersion < arm.proposal.PositionVersion || s.ProtectedRemainingRaw <= 0 || s.ProtectedRemainingRaw > arm.proposal.ProtectedQtyRaw || s.ProtectedRemainingRaw > s.PositionQtyRaw {
		return z, fail
	}
	l, ok := v.lots[s.LotID]
	c, owned := v.custody[s.OwnerID]
	if !ok || !owned || l.Account != s.OwnerID || l.OriginOrderID != g.ParentOrderID || l.Side != g.PositionSide || l.Version != s.PositionVersion || l.QtyRaw != s.PositionQtyRaw || c.CustodyRef != s.CustodyRef || c.Version != s.CustodyVersion || c.CustodySHA256 != s.CustodySHA256 {
		return z, fail
	}
	if s.WinnerRole != "" && s.WinnerRole != "TP" || s.WinnerRole == "TP" && role != "TP" || g.TakeProfitRaw == 0 && (s.TakeProfitState != "NONE" || s.TakeProfitOrderID != "") || g.TakeProfitRaw > 0 && (s.TakeProfitState != "RESTING" || !ownerModeIDsV3(s.TakeProfitOrderID)) || g.StopLossRaw == 0 && (s.StopLossState != "NONE" || s.StopLossOrderID != "") || g.StopLossRaw > 0 && (!ownerModeIDsV3(s.StopLossOrderID) || s.WinnerRole == "" && s.StopLossState != "ARMED" || s.WinnerRole == "TP" && s.StopLossState != "CANCELED") || s.TakeProfitOrderID != "" && s.TakeProfitOrderID == s.StopLossOrderID || s.TakeProfitOrderID == g.ParentOrderID || s.StopLossOrderID == g.ParentOrderID {
		return z, fail
	}
	p, e := DecodeAtomicV3ExitPlan(closePlan)
	if e != nil || p.Kind == "CANCEL" || p.Second == nil || p.Clearing == nil || p.ReleaseRef != h.ReleaseRef || p.ReleaseEpoch != h.ReleaseEpoch || p.Symbol != h.Symbol || p.WriterID != h.WriterID || p.WriterGeneration != h.WriterGeneration || p.CheckpointRef != h.CheckpointRef || p.SourceSequence != h.SourceSequence || p.BookSequence != h.BookSequence || p.SourceSHA256 != h.SourceSHA256 || p.BookSHA256 != h.BookSHA256 || p.ObservedUnix > now || p.ExpiresUnix <= now || p.ObservedUnix < v.checkpoint.ObservedUnix || p.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) || v.effects[p.EffectID] || !conditionalLotMatchesV1(v, p.First) || !conditionalLotMatchesV1(v, *p.Second) {
		return z, fail
	}
	if _, _, _, _, ok := atomicV3WholeCloseMath(p); !ok {
		return z, fail
	}
	clear, ok := v.custody[p.Clearing.OwnerID]
	if !ok || clear.CustodyRef != p.Clearing.CustodyRef || clear.Version != p.Clearing.Version || clear.CustodySHA256 != p.Clearing.CustodySHA256 {
		return z, fail
	}
	leg := p.First
	if g.PositionSide == "SHORT" {
		leg = *p.Second
	}
	if leg.LotID != g.LotID || leg.OwnerID != g.OwnerID || leg.OrderID != g.ParentOrderID || leg.Version != s.PositionVersion || leg.PolicyRef != g.PolicyRef || leg.PolicySHA256 != g.PolicySHA256 {
		return z, fail
	}
	q := leg.QtyRaw
	if p.Kind == "PARTIAL_PAIRED_CLOSE" {
		q = p.CloseQtyRaw
	}
	if q <= 0 || q > s.ProtectedRemainingRaw || !conditionalPriceV1(p.PriceRaw, g.TickRaw, g.MaxPriceRaw) {
		return z, fail
	}
	expires := min(s.ExpiresUnix, p.ExpiresUnix) * 1000
	intent := ConditionalProtectionIntentV1{Version: 1, ArmSHA256: s.ArmSHA256, StateSHA256: ownerModeDigestV3(stateRaw), GroupRef: s.GroupRef, GroupVersion: s.GroupVersion, Role: role, LotID: g.LotID, PositionVersion: l.Version, QtyRaw: q, ClosePlanSHA256: ownerModeDigestV3(closePlan), ActionRef: p.ActionRef, EffectID: p.EffectID, Head: h, NotBeforeMS: max(s.ObservedUnix, p.ObservedUnix) * 1000, ExpiresMS: expires}
	if role == "TP" {
		// Actual resting limit match only. A mark cannot activate TP as a
		// market order, nor supply execution price or counterparty.
		if g.TakeProfitRaw <= 0 || markRaw != nil || markSig != nil || leg.LimitRaw != g.TakeProfitRaw || p.MakerSide != g.PositionSide {
			return z, fail
		}
		intent.WinningOrderID, intent.LimitRaw = s.TakeProfitOrderID, g.TakeProfitRaw
		if s.StopLossState == "ARMED" {
			intent.SiblingOrderID = s.StopLossOrderID
		}
	} else {
		if g.StopLossRaw <= 0 || len(markRaw) == 0 || len(markSig) != 64 || leg.LimitRaw != g.StopMarketWorstRaw || p.MakerSide == g.PositionSide {
			return z, fail
		}
		var m ConditionalProtectionMarkV1
		if !ownerModeDecodeV3(markRaw, &m, 8192) || m.Version != 1 || m.SignerRef != arm.pins.Mark.Ref || m.Head != h || !ownerModeDigestsV3(m.FrameSHA256) || m.PriceRaw <= 0 || m.SourceMS <= 0 || m.SourceMS > m.ObservedMS || m.ObservedMS > nowMS || nowMS-m.SourceMS >= 4000 || m.ExpiresMS <= nowMS || m.ExpiresMS-m.SourceMS > 4000 || !feeVerifyV1(arm.pins.Mark, ConditionalProtectionMarkDomainV1, markRaw, markSig) || g.PositionSide == "LONG" && m.PriceRaw > g.StopLossRaw || g.PositionSide == "SHORT" && m.PriceRaw < g.StopLossRaw {
			return z, fail
		}
		intent.WinningOrderID, intent.SiblingOrderID, intent.LimitRaw = s.StopLossOrderID, s.TakeProfitOrderID, g.StopMarketWorstRaw
		intent.MarkSHA256 = ownerModeDigestV3(markRaw)
		intent.NotBeforeMS = max(intent.NotBeforeMS, m.ObservedMS)
		intent.ExpiresMS = min(expires, m.ExpiresMS)
	}
	if intent.ExpiresMS <= nowMS {
		return z, fail
	}
	raw, e := json.Marshal(intent)
	if e != nil {
		return z, fail
	}
	return VerifiedConditionalIntentV1{intent, s, arm, raw, v.pin.CheckpointSignerRef, ownerModeDigestV3(v.pin.CheckpointSigner)}, nil
}

// This is a distinct same-XID native group receipt contract, not a
// synthetic receipt derived from a close or a matcher-initiated cancel.
// The future native producer must consume the original intent and advance
// group version with the actual ordinary close and sibling cancellation
// (if any) atomically. Unknown/missing proof leaves intent unresolved.
type ConditionalProtectionCommitV1 struct {
	Version                    int                         `json:"version"`
	SignerRef                  string                      `json:"signerRef"`
	ArmSHA256                  string                      `json:"armSha256"`
	StateSHA256                string                      `json:"stateSha256"`
	IntentSHA256               string                      `json:"intentSha256"`
	GroupRef                   string                      `json:"groupRef"`
	GroupVersionBefore         int64                       `json:"groupVersionBefore"`
	GroupVersionAfter          int64                       `json:"groupVersionAfter"`
	WinnerRole                 string                      `json:"winnerRole"`
	WinningOrderID             string                      `json:"winningOrderId"`
	CanceledSiblingID          string                      `json:"canceledSiblingId"`
	SiblingCancelReceiptSHA256 string                      `json:"siblingCancelReceiptSha256"`
	ClosePlanSHA256            string                      `json:"closePlanSha256"`
	CloseReceiptSHA256         string                      `json:"closeReceiptSha256"`
	ActionRef                  string                      `json:"actionRef"`
	EffectID                   string                      `json:"effectId"`
	SameXIDProofSHA256         string                      `json:"sameXidProofSha256"`
	NativeDecisionMS           int64                       `json:"nativeDecisionMS"`
	ClosedQtyRaw               int64                       `json:"closedQtyRaw"`
	PositionQtyAfterRaw        int64                       `json:"positionQtyAfterRaw"`
	ProtectedRemainingRaw      int64                       `json:"protectedRemainingRaw"`
	TakeProfitStateAfter       string                      `json:"takeProfitStateAfter"`
	StopLossStateAfter         string                      `json:"stopLossStateAfter"`
	PostHead                   ConditionalProtectionHeadV1 `json:"postHead"`
	ObservedUnix               int64                       `json:"observedUnix"`
	ExpiresUnix                int64                       `json:"expiresUnix"`
}
type ConditionalProtectionCommitPinV1 struct {
	// Independently authenticated actual native same-XID original group
	// receipt and sibling-cancel lineage, not computed from the reply.
	GroupReceiptSHA256, SameXIDProofSHA256, SiblingCancelReceiptSHA256 string
}

func VerifyConditionalProtectionCommitV1(pending VerifiedConditionalIntentV1, closePlan []byte, original AtomicV3VerifiedExitRecovery, post NativePlanVerifiedPrestateV1, groupRaw, groupSig []byte, pin ConditionalProtectionCommitPinV1, now int64) ([]byte, error) {
	fail := ErrOwnerModeInvalidV3
	if len(pending.raw) == 0 || len(closePlan) == 0 || len(closePlan) > 16384 || len(groupRaw) == 0 || len(groupRaw) > 8192 || len(groupSig) != 64 || !ownerModeDigestsV3(pin.GroupReceiptSHA256, pin.SameXIDProofSHA256) || !conditionalStockCurrentV1(post, now) {
		return nil, fail
	}
	closePlan, groupRaw, groupSig = bytes.Clone(closePlan), bytes.Clone(groupRaw), bytes.Clone(groupSig)
	if _, ok := ownConditionalPinsV1(pending.arm.pins, post); !ok {
		return nil, fail
	}
	i, s := pending.intent, pending.state
	m, _, immediate := original.CurrentBook()
	receipt, ok := original.OriginalReceipt()
	h := conditionalHeadV1(post)
	if !immediate || !ok || !conditionalRecoveryProvenanceV1(original.provenance, pending.arm.pins, post) || m.SignerRef != pending.arm.pins.OriginalRecoveryRef || m.ExpiresUnix <= now || m.ObservedUnix > now || m.ReleaseRef != i.Head.ReleaseRef || m.ReleaseEpoch != i.Head.ReleaseEpoch || m.Symbol != i.Head.Symbol || m.WriterID != i.Head.WriterID || m.WriterGeneration != i.Head.WriterGeneration || m.ActionRef != i.ActionRef || m.EffectID != i.EffectID || m.PlanSHA256 != i.ClosePlanSHA256 || m.PlanSHA256 != ownerModeDigestV3(closePlan) || m.OutcomeSHA256 != ownerModeDigestV3(receipt) || m.PreSourceSequence != i.Head.SourceSequence || m.PreBookSequence != i.Head.BookSequence || m.PreSourceSHA256 != i.Head.SourceSHA256 || m.PreBookSHA256 != i.Head.BookSHA256 || m.CurrentCheckpointRef != h.CheckpointRef || m.CurrentSourceSequence != h.SourceSequence || m.CurrentBookSequence != h.BookSequence || m.CurrentSourceSHA256 != h.SourceSHA256 || m.CurrentBookSHA256 != h.BookSHA256 || h.ReleaseRef != i.Head.ReleaseRef || h.ReleaseEpoch != i.Head.ReleaseEpoch || h.Symbol != i.Head.Symbol || h.WriterID != i.Head.WriterID || h.WriterGeneration != i.Head.WriterGeneration || h.LeaseSHA256 != i.Head.LeaseSHA256 {
		return nil, fail
	}
	native, e := DecodeAtomicV3ExitReceipt(receipt, closePlan)
	if e != nil || native.QtyRaw != i.QtyRaw {
		return nil, fail
	}
	var g ConditionalProtectionCommitV1
	if !ownerModeDecodeV3(groupRaw, &g, 8192) || g.Version != 1 || g.SignerRef != pending.arm.pins.Group.Ref || !feeVerifyV1(pending.arm.pins.Group, ConditionalProtectionReceiptDomainV1, groupRaw, groupSig) || ownerModeDigestV3(groupRaw) != pin.GroupReceiptSHA256 || g.SameXIDProofSHA256 != pin.SameXIDProofSHA256 || g.ArmSHA256 != i.ArmSHA256 || g.StateSHA256 != i.StateSHA256 || g.IntentSHA256 != ownerModeDigestV3(pending.raw) || g.GroupRef != i.GroupRef || g.GroupVersionBefore != i.GroupVersion || g.GroupVersionAfter != i.GroupVersion+1 || g.WinnerRole != i.Role || g.WinningOrderID != i.WinningOrderID || g.ClosePlanSHA256 != i.ClosePlanSHA256 || g.CloseReceiptSHA256 != m.OutcomeSHA256 || g.ActionRef != i.ActionRef || g.EffectID != i.EffectID || g.ClosedQtyRaw != native.QtyRaw || g.NativeDecisionMS < i.NotBeforeMS || g.NativeDecisionMS >= i.ExpiresMS || g.NativeDecisionMS/1000 != native.DecisionUnix || g.PostHead != h || g.ObservedUnix < native.DecisionUnix || g.ObservedUnix > now || g.ExpiresUnix <= now || g.ExpiresUnix > min(post.checkpoint.ExpiresUnix, post.pin.ExpiresUnix, m.ExpiresUnix) {
		return nil, fail
	}
	if i.SiblingOrderID == "" {
		if g.CanceledSiblingID != "" || g.SiblingCancelReceiptSHA256 != "" || pin.SiblingCancelReceiptSHA256 != "" {
			return nil, fail
		}
	} else if g.CanceledSiblingID != i.SiblingOrderID || !ownerModeDigestsV3(pin.SiblingCancelReceiptSHA256) || g.SiblingCancelReceiptSHA256 != pin.SiblingCancelReceiptSHA256 {
		return nil, fail
	}
	remaining := s.PositionQtyRaw - native.QtyRaw
	if remaining < 0 || g.PositionQtyAfterRaw != remaining {
		return nil, fail
	}
	lot, exists := post.lots[s.LotID]
	if remaining == 0 {
		if exists {
			return nil, fail
		}
	} else {
		if !exists || native.Slice == nil || lot.Account != s.OwnerID || lot.OriginOrderID != pending.arm.grant.ParentOrderID || lot.Side != pending.arm.grant.PositionSide || lot.QtyRaw != remaining {
			return nil, fail
		}
		sl := native.Slice.Long
		if lot.Side == "SHORT" {
			sl = native.Slice.Short
		}
		if lot.Version != sl.LotVersionAfter || lot.QtyRaw != sl.QuantityAfter || lot.RiskRaw != sl.RiskAfter || lot.FeeRaw != sl.FeeAfter || lot.EntryNotionalRaw.String() != strconv.FormatInt(sl.BasisAfter, 10) {
			return nil, fail
		}
	}
	tp, sl := s.TakeProfitState, s.StopLossState
	protectionLeft := s.ProtectedRemainingRaw - native.QtyRaw
	if i.Role == "TP" {
		if protectionLeft == 0 {
			tp = "TERMINAL"
		} else {
			tp = "RESTING"
		}
		if sl == "ARMED" {
			sl = "CANCELED"
		}
	} else {
		// Triggered stop-market has no resting remainder. Do not re-arm
		// either leg, even if an actual partial leaves the lot open.
		sl = "TERMINAL"
		protectionLeft = 0
		if tp == "RESTING" {
			tp = "CANCELED"
		}
	}
	if protectionLeft < 0 || protectionLeft > remaining || g.ProtectedRemainingRaw != protectionLeft || g.TakeProfitStateAfter != tp || g.StopLossStateAfter != sl {
		return nil, fail
	}
	return bytes.Clone(groupRaw), nil
}
