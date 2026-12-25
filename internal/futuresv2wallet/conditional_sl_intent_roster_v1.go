package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
)

const ConditionalSLIntentRosterPathV1 = "/internal/v3/futures/conditional/sl/intents"
const ConditionalSLIntentRosterMaxV1 = 16 << 20

var ErrConditionalSLIntentRosterV1 = errors.New("invalid separately approved positive SL intent roster")

type ConditionalSLIntentRosterPinV1 struct {
	Group                 ConditionalSLOriginalReadPinV1 `json:"group"`
	RosterApprovalRef     string                         `json:"rosterApprovalRef"`
	RosterApprovalSHA256  string                         `json:"rosterApprovalSha256"`
	RosterSignerRef       string                         `json:"rosterSignerRef"`
	RosterKeySHA256       string                         `json:"rosterKeySha256"`
	RosterSignatureSHA256 string                         `json:"rosterSignatureSha256"`
	ExpiresUnix           int64                          `json:"expiresUnix"`
}

func OwnConditionalSLIntentRosterPinV1(p ConditionalSLIntentRosterPinV1) (ConditionalSLIntentRosterPinV1, bool) {
	g, ok := OwnConditionalSLOriginalReadPinV1(p.Group)
	if !ok || p.ExpiresUnix <= 0 || p.ExpiresUnix > g.ExpiresUnix || !ownerModeIDsV3(p.RosterApprovalRef, p.RosterSignerRef) || !ownerModeDigestsV3(p.RosterApprovalSHA256, p.RosterKeySHA256, p.RosterSignatureSHA256) || p.RosterSignerRef == g.ReadApprovalSignerRef || p.RosterKeySHA256 == g.ReadApprovalKeySHA256 {
		return ConditionalSLIntentRosterPinV1{}, false
	}
	for _, x := range []OwnerFeeSignerPinV1{g.OwnerSigner, g.PolicySigner, g.GroupSigner, g.MarkSigner, g.OriginalRecoverySigner, g.CheckpointSigner} {
		if p.RosterSignerRef == x.Ref || p.RosterKeySHA256 == ownerModeDigestV3(x.Key) {
			return ConditionalSLIntentRosterPinV1{}, false
		}
	}
	p.Group = g
	return p, true
}

type ConditionalSLIntentRosterRequestV1 struct {
	Symbol   string `json:"symbol"`
	GroupRef string `json:"groupRef"`
}
type ConditionalSLIntentRosterReadbackV1 struct {
	GroupOriginal           []byte `json:"groupOriginal"`
	RosterOriginal          []byte `json:"rosterOriginal"`
	RosterApprovalOriginal  []byte `json:"rosterApprovalOriginal"`
	RosterApprovalSignerRef string `json:"rosterApprovalSignerRef"`
	RosterApprovalKeyDigest []byte `json:"rosterApprovalKeyDigest"`
	RosterApprovalSignature []byte `json:"rosterApprovalSignature"`
}
type slIntentRosterApprovalV1 struct {
	Version                 int    `json:"version"`
	ApprovalRef             string `json:"approvalRef"`
	GroupRef                string `json:"groupRef"`
	ArmSHA256               string `json:"armSha256"`
	CheckpointRef           string `json:"checkpointRef"`
	GroupReadApprovalSHA256 string `json:"groupReadApprovalSha256"`
	WriterID                string `json:"writerId"`
	WriterGeneration        int64  `json:"writerGeneration"`
	LeaseSHA256             string `json:"leaseSha256"`
	ReaderRole              string `json:"readerRole"`
	ApprovedUntilUnix       int64  `json:"approvedUntilUnix"`
}
type SLIntentRosterConsumptionV1 struct {
	NativeTxID       string `json:"nativeTxID"`
	TerminalSHA256   string `json:"terminalSha256"`
	ReceiptSHA256    string `json:"receiptSha256"`
	PostSourceSHA256 string `json:"postSourceSha256"`
	PostBookSHA256   string `json:"postBookSha256"`
	OutboxSHA256     string `json:"outboxSha256"`
}
type SLIntentNativeCandidateV1 struct {
	IntentSHA256            string                       `json:"intentSha256"`
	GroupVersion            int64                        `json:"groupVersion"`
	ActionRef               string                       `json:"actionRef"`
	EffectID                string                       `json:"effectId"`
	ClosePlanSHA256         string                       `json:"closePlanSha256"`
	ProofSHA256             string                       `json:"proofSha256"`
	IntentOriginal          []byte                       `json:"intentOriginal"`
	StateOriginal           []byte                       `json:"stateOriginal"`
	StateKeyDigest          []byte                       `json:"stateKeyDigest"`
	StateSignature          []byte                       `json:"stateSignature"`
	MarkOriginal            []byte                       `json:"markOriginal"`
	MarkKeyDigest           []byte                       `json:"markKeyDigest"`
	MarkSignature           []byte                       `json:"markSignature"`
	ClosePlanOriginal       []byte                       `json:"closePlanOriginal"`
	CloseProofsOriginal     []byte                       `json:"closeProofsOriginal"`
	ApprovalUntilMicros     int64                        `json:"approvalUntilMicros"`
	PlanApprovalUntilMicros int64                        `json:"planApprovalUntilMicros"`
	Status                  string                       `json:"status"`
	Consumption             *SLIntentRosterConsumptionV1 `json:"consumption"`
}

// A positive-only historical admission inventory cannot authorize a new
// state signature or action. Empty, old, or expired entries are not a
// proof of no pending effect, no prior authority, or one-outstanding mode.
type SLIntentNativeRosterV1 struct {
	Version                int                         `json:"version"`
	GroupRef               string                      `json:"groupRef"`
	ArmSHA256              string                      `json:"armSha256"`
	Head                   ConditionalProtectionHeadV1 `json:"head"`
	RosterApprovalSHA256   string                      `json:"rosterApprovalSha256"`
	PositiveOnly           bool                        `json:"positiveOnly"`
	AbsenceProven          bool                        `json:"absenceProven"`
	StateSigningAuthorized bool                        `json:"stateSigningAuthorized"`
	Intents                []SLIntentNativeCandidateV1 `json:"intents"`
}

func checkSLCandidateV1(c SLIntentNativeCandidateV1, g ConditionalSLOriginalReadbackV1, p ConditionalSLOriginalReadPinV1, n conditionalSLNativeArmV1, grant ConditionalProtectionArmGrantV1) bool {
	if !ownerModeDigestsV3(c.IntentSHA256, c.ClosePlanSHA256, c.ProofSHA256) || c.IntentSHA256 != ownerModeDigestV3(c.IntentOriginal) || c.ClosePlanSHA256 != ownerModeDigestV3(c.ClosePlanOriginal) || c.ProofSHA256 != ownerModeDigestV3(c.CloseProofsOriginal) || c.GroupVersion != 1 || c.ApprovalUntilMicros <= 0 || c.PlanApprovalUntilMicros < c.ApprovalUntilMicros || !slReadKeyV1(c.StateKeyDigest, p.GroupSigner) || !slReadKeyV1(c.MarkKeyDigest, p.MarkSigner) || !feeVerifyV1(p.GroupSigner, ConditionalProtectionStateDomainV1, c.StateOriginal, c.StateSignature) || !feeVerifyV1(p.MarkSigner, ConditionalProtectionMarkDomainV1, c.MarkOriginal, c.MarkSignature) {
		return false
	}
	var i ConditionalProtectionIntentV1
	var s ConditionalProtectionStateV1
	var m ConditionalProtectionMarkV1
	if !ownerModeDecodeV3(c.IntentOriginal, &i, 8192) || !ownerModeDecodeV3(c.StateOriginal, &s, 8192) || !ownerModeDecodeV3(c.MarkOriginal, &m, 8192) {
		return false
	}
	if i.Version != 1 || i.ArmSHA256 != p.ArmSHA256 || i.StateSHA256 != ownerModeDigestV3(c.StateOriginal) || i.GroupRef != p.GroupRef || i.GroupVersion != 1 || i.Role != "SL" || i.WinningOrderID != n.StopLossOrderID || i.SiblingOrderID != "" || i.LotID != n.LotID || i.PositionVersion != n.PositionVersion || i.QtyRaw <= 0 || i.QtyRaw > n.ProtectedQtyRaw || i.LimitRaw != grant.StopMarketWorstRaw || i.MarkSHA256 != ownerModeDigestV3(c.MarkOriginal) || i.ClosePlanSHA256 != c.ClosePlanSHA256 || i.ActionRef != c.ActionRef || i.EffectID != c.EffectID || !slReadHeadSameScopeV1(n.Head, i.Head) || !slReadHeadSameScopeV1(i.Head, p.Head) || i.NotBeforeMS <= 0 || i.ExpiresMS <= i.NotBeforeMS {
		return false
	}
	if s.Version != 1 || s.SignerRef != p.GroupSigner.Ref || s.ArmSHA256 != p.ArmSHA256 || s.GroupRef != p.GroupRef || s.GroupVersion != 1 || s.TakeProfitOrderID != "" || s.StopLossOrderID != n.StopLossOrderID || s.TakeProfitState != "NONE" || s.StopLossState != "ARMED" || s.WinnerRole != "" || s.PendingIntentSHA256 != "" || s.OwnerID != p.OwnerID || s.LotID != p.LotID || s.PositionVersion != n.PositionVersion || s.PositionQtyRaw != n.ProtectedQtyRaw || s.ProtectedRemainingRaw != n.ProtectedQtyRaw || s.CustodyRef != n.CustodyRef || s.CustodyVersion < n.CustodyVersion || !ownerModeDigestsV3(s.CustodySHA256) || s.Head != i.Head || s.ObservedUnix <= 0 || s.ExpiresUnix <= s.ObservedUnix || s.ExpiresUnix > math.MaxInt64/1000 || i.NotBeforeMS < s.ObservedUnix*1000 || i.ExpiresMS > s.ExpiresUnix*1000 {
		return false
	}
	if m.Version != 1 || m.SignerRef != p.MarkSigner.Ref || m.Head != i.Head || !ownerModeDigestsV3(m.FrameSHA256) || m.PriceRaw <= 0 || m.SourceMS <= 0 || m.ObservedMS < m.SourceMS || m.ExpiresMS <= m.ObservedMS || m.ExpiresMS-m.SourceMS > 4000 || i.NotBeforeMS < m.ObservedMS || i.ExpiresMS > m.ExpiresMS || (grant.PositionSide == "LONG" && m.PriceRaw > grant.StopLossRaw) || (grant.PositionSide == "SHORT" && m.PriceRaw < grant.StopLossRaw) {
		return false
	}
	plan, e := DecodeAtomicV3ExitPlan(c.ClosePlanOriginal)
	if e != nil || plan.Kind == "CANCEL" || plan.Second == nil || plan.Clearing == nil || !conditionalSLExitProofRowsV1(c.CloseProofsOriginal, plan) || plan.ActionRef != i.ActionRef || plan.EffectID != i.EffectID || plan.MakerSide == grant.PositionSide || plan.ReleaseRef != i.Head.ReleaseRef || plan.ReleaseEpoch != i.Head.ReleaseEpoch || plan.Symbol != i.Head.Symbol || plan.WriterID != i.Head.WriterID || plan.WriterGeneration != i.Head.WriterGeneration || plan.CheckpointRef != i.Head.CheckpointRef || plan.SourceSequence != i.Head.SourceSequence || plan.BookSequence != i.Head.BookSequence || plan.SourceSHA256 != i.Head.SourceSHA256 || plan.BookSHA256 != i.Head.BookSHA256 || plan.ExpiresUnix > math.MaxInt64/1000 || i.NotBeforeMS < plan.ObservedUnix*1000 || i.ExpiresMS > plan.ExpiresUnix*1000 {
		return false
	}
	leg := plan.First
	if grant.PositionSide == "SHORT" {
		leg = *plan.Second
	}
	q := leg.QtyRaw
	if plan.Kind == "PARTIAL_PAIRED_CLOSE" {
		q = plan.CloseQtyRaw
	}
	if q != i.QtyRaw || leg.OwnerID != p.OwnerID || leg.LotID != p.LotID || leg.OrderID != grant.ParentOrderID || leg.Version != s.PositionVersion || leg.Side != grant.PositionSide || leg.LimitRaw != grant.StopMarketWorstRaw || leg.PolicyRef != grant.PolicyRef || leg.PolicySHA256 != grant.PolicySHA256 || leg.CustodyRef != s.CustodyRef || leg.CustodyVersion != s.CustodyVersion || leg.CustodySHA256 != s.CustodySHA256 || !conditionalPriceV1(plan.PriceRaw, grant.TickRaw, grant.MaxPriceRaw) {
		return false
	}
	if c.Consumption == nil {
		return c.Status == "ADMITTED_UNRESOLVED"
	}
	if c.Status != "CONSUMED_NATIVE_ORIGINAL" || g.TerminalNativeOriginal == nil {
		return false
	}
	var t conditionalSLNativeTerminalV1
	if !rnDecodeV1(g.TerminalNativeOriginal, &t, 16384) {
		return false
	}
	x := c.Consumption
	return t.NativeDecisionMS <= math.MaxInt64/1000 && t.NativeDecisionMS*1000 < c.ApprovalUntilMicros && t.NativeDecisionMS*1000 < c.PlanApprovalUntilMicros && t.IntentSHA256 == c.IntentSHA256 && t.ActionRef == c.ActionRef && t.EffectID == c.EffectID && x.NativeTxID == t.NativeTxID && x.TerminalSHA256 == ownerModeDigestV3(g.TerminalNativeOriginal) && x.ReceiptSHA256 == ownerModeDigestV3(g.CloseReceiptOriginal) && x.PostSourceSHA256 == ownerModeDigestV3(g.ClosePostSourceOriginal) && x.PostBookSHA256 == ownerModeDigestV3(g.ClosePostBookOriginal) && x.OutboxSHA256 == ownerModeDigestV3(g.CloseOutboxOriginal) && bytes.Equal(c.IntentOriginal, g.IntentOriginal) && bytes.Equal(c.StateOriginal, g.StateOriginal) && bytes.Equal(c.StateSignature, g.StateSignature) && bytes.Equal(c.MarkOriginal, g.MarkOriginal) && bytes.Equal(c.MarkSignature, g.MarkSignature) && bytes.Equal(c.ClosePlanOriginal, g.ClosePlanOriginal) && bytes.Equal(c.CloseProofsOriginal, g.CloseProofsOriginal)
}
func DecodeConditionalSLIntentRosterReadbackV1(raw []byte, p ConditionalSLIntentRosterPinV1, now int64) (ConditionalSLIntentRosterReadbackV1, SLIntentNativeRosterV1, error) {
	var r ConditionalSLIntentRosterReadbackV1
	var v SLIntentNativeRosterV1
	fail := func() (ConditionalSLIntentRosterReadbackV1, SLIntentNativeRosterV1, error) {
		return ConditionalSLIntentRosterReadbackV1{}, SLIntentNativeRosterV1{}, ErrConditionalSLIntentRosterV1
	}
	p, ok := OwnConditionalSLIntentRosterPinV1(p)
	if !ok || now <= 0 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > ConditionalSLIntentRosterMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &r, ConditionalSLIntentRosterMaxV1) || len(r.RosterOriginal) == 0 || len(r.RosterOriginal) > 4<<20 || len(r.RosterApprovalOriginal) == 0 || len(r.RosterApprovalOriginal) > 8192 || ownerModeDigestV3(r.RosterApprovalOriginal) != p.RosterApprovalSHA256 || r.RosterApprovalSignerRef != p.RosterSignerRef || hex.EncodeToString(r.RosterApprovalKeyDigest) != p.RosterKeySHA256 || len(r.RosterApprovalSignature) != 64 || ownerModeDigestV3(r.RosterApprovalSignature) != p.RosterSignatureSHA256 {
		return fail()
	}
	g, e := DecodeConditionalSLOriginalReadbackV1(r.GroupOriginal, p.Group, now)
	if e != nil {
		return fail()
	}
	h := p.Group.Head
	var a slIntentRosterApprovalV1
	if !rnDecodeV1(r.RosterApprovalOriginal, &a, 8192) || a != (slIntentRosterApprovalV1{1, p.RosterApprovalRef, p.Group.GroupRef, p.Group.ArmSHA256, h.CheckpointRef, p.Group.ReadApprovalSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", a.ApprovedUntilUnix}) || a.ApprovedUntilUnix < p.ExpiresUnix {
		return fail()
	}
	var oldApproval conditionalSLReadApprovalV1
	if !rnDecodeV1(g.GroupReadApprovalOriginal, &oldApproval, 8192) || a.ApprovedUntilUnix > oldApproval.ApprovedUntilUnix {
		return fail()
	}
	if !rnDecodeV1(r.RosterOriginal, &v, 4<<20) || v.Version != 1 || v.GroupRef != p.Group.GroupRef || v.ArmSHA256 != p.Group.ArmSHA256 || v.Head != h || v.RosterApprovalSHA256 != p.RosterApprovalSHA256 || !v.PositiveOnly || v.AbsenceProven || v.StateSigningAuthorized || v.Intents == nil || len(v.Intents) > 128 {
		return fail()
	}
	var n conditionalSLNativeArmV1
	var grant ConditionalProtectionArmGrantV1
	if !rnDecodeV1(g.GroupArmNativeOriginal, &n, 16384) || !ownerModeDecodeV3(g.GrantOriginal, &grant, 8192) {
		return fail()
	}
	prev := ""
	actions, effects, plans := map[string]bool{}, map[string]bool{}, map[string]bool{}
	consumed := 0
	for _, c := range v.Intents {
		if c.IntentSHA256 <= prev || actions[c.ActionRef] || effects[c.EffectID] || plans[c.ClosePlanSHA256] || !checkSLCandidateV1(c, g, p.Group, n, grant) {
			return fail()
		}
		prev = c.IntentSHA256
		actions[c.ActionRef] = true
		effects[c.EffectID] = true
		plans[c.ClosePlanSHA256] = true
		if c.Consumption != nil {
			consumed++
		}
	}
	if (g.TerminalNativeOriginal == nil && consumed != 0) || (g.TerminalNativeOriginal != nil && consumed != 1) {
		return fail()
	}
	return r, v, nil
}
func EncodeConditionalSLIntentRosterReadbackV1(r ConditionalSLIntentRosterReadbackV1, p ConditionalSLIntentRosterPinV1, now int64) ([]byte, error) {
	if len(r.GroupOriginal) == 0 || len(r.GroupOriginal) > ConditionalSLOriginalReadMaxV1 || len(r.RosterOriginal) == 0 || len(r.RosterOriginal) > 4<<20 || len(r.RosterApprovalOriginal) == 0 || len(r.RosterApprovalOriginal) > 8192 || len(r.RosterApprovalSignerRef) > 120 || len(r.RosterApprovalKeyDigest) != 32 || len(r.RosterApprovalSignature) != 64 {
		return nil, ErrConditionalSLIntentRosterV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ConditionalSLIntentRosterMaxV1 {
		return nil, ErrConditionalSLIntentRosterV1
	}
	if _, _, e = DecodeConditionalSLIntentRosterReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
