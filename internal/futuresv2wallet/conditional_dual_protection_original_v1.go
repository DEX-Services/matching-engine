package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

const ConditionalDualProtectionOriginalPathV1 = "/internal/v3/futures/conditional/dual/original"
const ConditionalDualProtectionOriginalMaxV1 = 8 << 20

var ErrConditionalDualProtectionOriginalV1 = errors.New("invalid separately scoped own dual protection original readback")

// Only the exact independently retained original arm/grant of this group
// can be used. The peer group requires its own independently approved read;
// the common header's other leg hash is not authority or a second read.
type ConditionalDualProtectionOriginalPinV1 struct {
	Group              ConditionalTPOriginalPinV1 `json:"group"`
	Role               string                     `json:"role"`
	ArmOriginal        []byte                     `json:"armOriginal"`
	GrantOriginal      []byte                     `json:"grantOriginal"`
	OwnerArmSignature  []byte                     `json:"ownerArmSignature"`
	PolicyArmSignature []byte                     `json:"policyArmSignature"`
}

func OwnConditionalDualProtectionOriginalPinV1(p ConditionalDualProtectionOriginalPinV1) (ConditionalDualProtectionOriginalPinV1, bool) {
	g, ok := OwnConditionalTPOriginalPinV1(p.Group)
	if !ok || g.ActionRef == "" || (p.Role != "SL" && p.Role != "TP") || len(p.ArmOriginal) == 0 || len(p.ArmOriginal) > 8192 || len(p.GrantOriginal) == 0 || len(p.GrantOriginal) > 8192 || len(p.OwnerArmSignature) != 64 || len(p.PolicyArmSignature) != 64 {
		return ConditionalDualProtectionOriginalPinV1{}, false
	}
	p.Group = g
	p.ArmOriginal = bytes.Clone(p.ArmOriginal)
	p.GrantOriginal = bytes.Clone(p.GrantOriginal)
	p.OwnerArmSignature = bytes.Clone(p.OwnerArmSignature)
	p.PolicyArmSignature = bytes.Clone(p.PolicyArmSignature)
	var a ConditionalProtectionArmProposalV1
	var x ConditionalProtectionArmGrantV1
	if ownerModeDigestV3(p.ArmOriginal) != g.ArmSHA256 || !ownerModeDecodeV3(p.ArmOriginal, &a, 8192) || !ownerModeDecodeV3(p.GrantOriginal, &x, 8192) || !validateConditionalGrantV1(x) || x.TakeProfitRaw <= 0 || (p.Role == "SL" && x.StopLossRaw <= 0) || !feeVerifyV1(g.OwnerSigner, ConditionalProtectionArmDomainV1+"owner\n", p.GrantOriginal, p.OwnerArmSignature) || !feeVerifyV1(g.PolicySigner, ConditionalProtectionArmDomainV1+"policy\n", p.GrantOriginal, p.PolicyArmSignature) || a.Version != 1 || a.GroupRef != g.GroupRef || a.OwnerID != g.OwnerID || x.OwnerID != g.OwnerID || x.LotID != g.LotID || x.EntryReferenceSHA256 != g.EntryReferenceSHA256 || a.GrantSHA256 != ownerModeDigestV3(p.GrantOriginal) || x.ReleaseRef != g.Current.Head.ReleaseRef || x.ReleaseEpoch != g.Current.Head.ReleaseEpoch || x.Symbol != g.Current.Head.Symbol || a.PositionSide != x.PositionSide || !a.ReduceOnly || a.TakeProfitKind != "LIMIT_GTC" || a.TakeProfitLimitRaw != x.TakeProfitRaw || a.StopLossTriggerRaw != x.StopLossRaw || a.StopMarketWorstRaw != x.StopMarketWorstRaw || a.MaxPriceRaw != x.MaxPriceRaw || a.TickRaw != x.TickRaw || a.ProtectedQtyRaw <= 0 || a.OpeningQtyRaw < a.ProtectedQtyRaw || a.PositionVersion <= 0 || !slReadHeadSameScopeV1(a.Head, g.Current.Head) {
		return ConditionalDualProtectionOriginalPinV1{}, false
	}
	ids, _ := json.Marshal([]string{x.ReleaseRef, strconv.FormatInt(x.ReleaseEpoch, 10), x.Symbol, x.OwnerID, x.ParentOrderID, x.TradeID})
	derived := ownerModeDigestV3(ids)
	reduce := "SHORT"
	if x.PositionSide == "SHORT" {
		reduce = "LONG"
	}
	if a.GroupRef != "protection-"+derived || a.TakeProfitRef != "tp-"+derived || a.ReduceSide != reduce || x.StopLossRaw > 0 && (a.StopLossRef != "sl-"+derived || a.StopLossKind != "STOP_MARKET_IOC") || x.StopLossRaw == 0 && (a.StopLossRef != "" || a.StopLossKind != "") {
		return ConditionalDualProtectionOriginalPinV1{}, false
	}
	return p, true
}

type ConditionalDualProtectionOriginalRequestV1 struct {
	Symbol    string `json:"symbol"`
	GroupRef  string `json:"groupRef"`
	ActionRef string `json:"actionRef"`
}
type ConditionalDualProtectionOriginalReadbackV1 struct {
	DualHeaderOriginal         []byte `json:"dualHeaderOriginal"`
	LegOriginal                []byte `json:"legOriginal"`
	SiblingCancelOriginal      []byte `json:"siblingCancelOriginal"`
	IntentOriginal             []byte `json:"intentOriginal"`
	StateOriginal              []byte `json:"stateOriginal"`
	StateKeyDigest             []byte `json:"stateKeyDigest"`
	StateSignature             []byte `json:"stateSignature"`
	MarkOriginal               []byte `json:"markOriginal"`
	MarkKeyDigest              []byte `json:"markKeyDigest"`
	MarkSignature              []byte `json:"markSignature"`
	MatchOriginal              []byte `json:"matchOriginal"`
	MatchSignerRef             string `json:"matchSignerRef"`
	MatchKeyDigest             []byte `json:"matchKeyDigest"`
	MatchSignature             []byte `json:"matchSignature"`
	ClosePlanOriginal          []byte `json:"closePlanOriginal"`
	CloseProofsOriginal        []byte `json:"closeProofsOriginal"`
	CloseReceiptOriginal       []byte `json:"closeReceiptOriginal"`
	ClosePostSourceOriginal    []byte `json:"closePostSourceOriginal"`
	ClosePostBookOriginal      []byte `json:"closePostBookOriginal"`
	CloseOutboxOriginal        []byte `json:"closeOutboxOriginal"`
	CombinedPre                []byte `json:"combinedPre"`
	CombinedPost               []byte `json:"combinedPost"`
	OriginalCombinedCheckpoint []byte `json:"originalCombinedCheckpoint"`
	OriginalCombinedSignerRef  string `json:"originalCombinedSignerRef"`
	OriginalCombinedKeyDigest  []byte `json:"originalCombinedKeyDigest"`
	OriginalCombinedSignature  []byte `json:"originalCombinedSignature"`
	CurrentCombinedCheckpoint  []byte `json:"currentCombinedCheckpoint"`
	CurrentCombinedSignerRef   string `json:"currentCombinedSignerRef"`
	CurrentCombinedKeyDigest   []byte `json:"currentCombinedKeyDigest"`
	CurrentCombinedSignature   []byte `json:"currentCombinedSignature"`
	CurrentBaseCheckpoint      []byte `json:"currentBaseCheckpoint"`
	CurrentBaseSignerRef       string `json:"currentBaseSignerRef"`
	CurrentBaseKeyDigest       []byte `json:"currentBaseKeyDigest"`
	CurrentBaseSignature       []byte `json:"currentBaseSignature"`
	CurrentReadApproval        []byte `json:"currentReadApproval"`
	CurrentReadSignerRef       string `json:"currentReadSignerRef"`
	CurrentReadKeyDigest       []byte `json:"currentReadKeyDigest"`
	CurrentReadSignature       []byte `json:"currentReadSignature"`
	CurrentGroupVersion        int64  `json:"currentGroupVersion"`
	CurrentGroupLotVersion     int64  `json:"currentGroupLotVersion"`
	CurrentGroupLotRemaining   int64  `json:"currentGroupLotRemaining"`
	CurrentProtectedRemaining  int64  `json:"currentProtectedRemaining"`
	CurrentTPState             string `json:"currentTpState"`
	CurrentSLState             string `json:"currentSlState"`
	CurrentWinnerRole          string `json:"currentWinnerRole"`
	CurrentLotID               string `json:"currentLotId"`
	CurrentLotPresent          bool   `json:"currentLotPresent"`
	CurrentActualLotVersion    *int64 `json:"currentActualLotVersion"`
	CurrentActualLotQty        int64  `json:"currentActualLotQty"`
	CurrentCustodyRef          string `json:"currentCustodyRef"`
	CurrentCustodyVersion      int64  `json:"currentCustodyVersion"`
	CurrentCustodyDigest       []byte `json:"currentCustodyDigest"`
}
type dualNativeHeaderV1 struct {
	Version                   int    `json:"version"`
	Kind                      string `json:"kind"`
	ActionRef                 string `json:"actionRef"`
	EffectID                  string `json:"effectId"`
	ClosePlanSHA256           string `json:"closePlanSha256"`
	CloseReceiptSHA256        string `json:"closeReceiptSha256"`
	MatchProofSHA256          string `json:"matchProofSha256"`
	ActualQtyRaw              int64  `json:"actualQtyRaw"`
	NativeDecisionMS          int64  `json:"nativeDecisionMS"`
	SLGroupRef                string `json:"slGroupRef"`
	TPGroupRef                string `json:"tpGroupRef"`
	SLOriginalSHA256          string `json:"slOriginalSha256"`
	TPOriginalSHA256          string `json:"tpOriginalSha256"`
	CombinedCheckpointRef     string `json:"combinedCheckpointRef"`
	ConditionalSequenceBefore int64  `json:"conditionalSequenceBefore"`
	ConditionalSequenceAfter  int64  `json:"conditionalSequenceAfter"`
	CombinedPreSHA256         string `json:"combinedPreSha256"`
	CombinedPostSHA256        string `json:"combinedPostSha256"`
	ActualPostSourceSHA256    string `json:"actualPostSourceSha256"`
	ActualPostBookSHA256      string `json:"actualPostBookSha256"`
	OutboxSHA256              string `json:"outboxSha256"`
	NativeTxID                string `json:"nativeTxID"`
}
type dualNativeLegV1 struct {
	Version                    int                         `json:"version"`
	Kind                       string                      `json:"kind"`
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
	NativeDecisionMS           int64                       `json:"nativeDecisionMS"`
	ClosedQtyRaw               int64                       `json:"closedQtyRaw"`
	PositionQtyAfterRaw        int64                       `json:"positionQtyAfterRaw"`
	ProtectedRemainingRaw      int64                       `json:"protectedRemainingRaw"`
	TakeProfitStateAfter       string                      `json:"takeProfitStateAfter"`
	StopLossStateAfter         string                      `json:"stopLossStateAfter"`
	PreHead                    ConditionalProtectionHeadV1 `json:"preHead"`
	ActualPostSourceSequence   int64                       `json:"actualPostSourceSequence"`
	ActualPostBookSequence     int64                       `json:"actualPostBookSequence"`
	ActualPostSourceSHA256     string                      `json:"actualPostSourceSha256"`
	ActualPostBookSHA256       string                      `json:"actualPostBookSha256"`
	OutboxSHA256               string                      `json:"outboxSha256"`
	NativeTxID                 string                      `json:"nativeTxID"`
}
type dualNativeSiblingV1 struct {
	Version            int    `json:"version"`
	Kind               string `json:"kind"`
	GroupRef           string `json:"groupRef"`
	GroupVersionBefore int64  `json:"groupVersionBefore"`
	GroupVersionAfter  int64  `json:"groupVersionAfter"`
	SiblingOrderID     string `json:"siblingOrderId"`
	SiblingRole        string `json:"siblingRole"`
	StateBefore        string `json:"stateBefore"`
	StateAfter         string `json:"stateAfter"`
	CloseReceiptSHA256 string `json:"closeReceiptSha256"`
	NativeTxID         string `json:"nativeTxID"`
}
type dualNativeMatchV1 struct {
	Version               int    `json:"version"`
	Type                  string `json:"type"`
	CombinedCheckpointRef string `json:"combinedCheckpointRef"`
	CombinedBookSHA256    string `json:"combinedBookSha256"`
	SLGroupRef            string `json:"slGroupRef"`
	SLGroupVersion        int64  `json:"slGroupVersion"`
	SLOrderID             string `json:"slOrderId"`
	SLLotID               string `json:"slLotId"`
	SLLotVersion          int64  `json:"slLotVersion"`
	TPGroupRef            string `json:"tpGroupRef"`
	TPGroupVersion        int64  `json:"tpGroupVersion"`
	TPOrderID             string `json:"tpOrderId"`
	TPLotID               string `json:"tpLotId"`
	TPLotVersion          int64  `json:"tpLotVersion"`
	RequestedQtyRaw       int64  `json:"requestedQtyRaw"`
	ActualQtyRaw          int64  `json:"actualQtyRaw"`
	ActualPriceRaw        int64  `json:"actualPriceRaw"`
	ClosePlanSHA256       string `json:"closePlanSha256"`
}

func dualReadbackBoundV1(r ConditionalDualProtectionOriginalReadbackV1) bool {
	for _, x := range [][]byte{r.IntentOriginal, r.StateOriginal, r.MarkOriginal, r.MatchOriginal, r.CloseProofsOriginal, r.CloseReceiptOriginal, r.OriginalCombinedCheckpoint, r.CurrentCombinedCheckpoint, r.CurrentBaseCheckpoint, r.CurrentReadApproval} {
		if len(x) > 8192 {
			return false
		}
	}
	for _, x := range [][]byte{r.DualHeaderOriginal, r.LegOriginal, r.SiblingCancelOriginal, r.CloseOutboxOriginal, r.ClosePlanOriginal} {
		if len(x) > 16384 {
			return false
		}
	}
	for _, x := range [][]byte{r.CombinedPre, r.CombinedPost, r.ClosePostBookOriginal} {
		if len(x) > 512<<10 {
			return false
		}
	}
	if len(r.ClosePostSourceOriginal) > 2<<20 {
		return false
	}
	for _, x := range [][]byte{r.StateKeyDigest, r.StateSignature, r.MarkKeyDigest, r.MarkSignature, r.MatchKeyDigest, r.MatchSignature, r.OriginalCombinedKeyDigest, r.OriginalCombinedSignature, r.CurrentCombinedKeyDigest, r.CurrentCombinedSignature, r.CurrentBaseKeyDigest, r.CurrentBaseSignature, r.CurrentReadKeyDigest, r.CurrentReadSignature, r.CurrentCustodyDigest} {
		if len(x) > 64 {
			return false
		}
	}
	for _, s := range []string{r.MatchSignerRef, r.OriginalCombinedSignerRef, r.CurrentCombinedSignerRef, r.CurrentBaseSignerRef, r.CurrentReadSignerRef, r.CurrentTPState, r.CurrentSLState, r.CurrentWinnerRole, r.CurrentLotID, r.CurrentCustodyRef} {
		if len(s) > 128 {
			return false
		}
	}
	return true
}
func checkDualReadbackV1(r ConditionalDualProtectionOriginalReadbackV1, p ConditionalDualProtectionOriginalPinV1, now int64) bool {
	p, ok := OwnConditionalDualProtectionOriginalPinV1(p)
	g := p.Group
	h := g.Current.Head
	if !ok || now < 1 || now >= g.ExpiresUnix || !dualReadbackBoundV1(r) || ownerModeDigestV3(r.CurrentCombinedCheckpoint) != g.Current.CombinedCheckpointSHA256 || ownerModeDigestV3(r.CurrentCombinedSignature) != g.Current.CombinedSignatureSHA256 || r.CurrentCombinedSignerRef != g.Current.CombinedSignerRef || hex.EncodeToString(r.CurrentCombinedKeyDigest) != g.Current.CombinedSignerKeySHA256 || r.CurrentBaseSignerRef != g.CurrentBaseSigner.Ref || ownerModeDigestV3(r.CurrentBaseCheckpoint) != g.CurrentBaseManifestSHA256 || !slReadKeyV1(r.CurrentBaseKeyDigest, g.CurrentBaseSigner) || !feeVerifyV1(g.CurrentBaseSigner, nativeStockCheckpointDomainV1, r.CurrentBaseCheckpoint, r.CurrentBaseSignature) || ownerModeDigestV3(r.CurrentReadApproval) != g.ReadApprovalSHA256 || r.CurrentReadSignerRef != g.ReadApprovalSignerRef || hex.EncodeToString(r.CurrentReadKeyDigest) != g.ReadApprovalKeySHA256 || len(r.CurrentReadSignature) != 64 || ownerModeDigestV3(r.CurrentReadSignature) != g.ReadApprovalSignatureSHA256 {
		return false
	}
	cur, ok := tpOriginalCPMatchesV1(r.CurrentCombinedCheckpoint, r.CurrentCombinedKeyDigest, r.CurrentCombinedSignature, r.CurrentCombinedSignerRef, h, g.Current.CombinedCheckpointRef, g.Current.CombinedBookSHA256, g.Current.ConditionalSequence)
	if !ok || cur.ApprovedUntilUnix != g.Current.ExpiresUnix {
		return false
	}
	var base NativePlanCheckpointV1
	var ra tpReadApprovalV1
	if !ownerModeDecodeV3(r.CurrentBaseCheckpoint, &base, 8192) || base.Version != 3 || base.Lane != "" || base.CustodyLane != "" || base.CheckpointRef != h.CheckpointRef || base.ReleaseRef != h.ReleaseRef || base.ReleaseEpoch != h.ReleaseEpoch || base.Symbol != h.Symbol || base.WriterID != h.WriterID || base.WriterGeneration != h.WriterGeneration || base.SourceSequence != h.SourceSequence || base.BookSequence != h.BookSequence || base.SourceSHA256 != h.SourceSHA256 || base.BookSHA256 != h.BookSHA256 || base.ObservedUnix <= 0 || base.ObservedUnix > now || base.ExpiresUnix < g.Current.ExpiresUnix || !rnDecodeV1(r.CurrentReadApproval, &ra, 8192) || ra != (tpReadApprovalV1{1, g.GroupRef, g.ArmSHA256, g.Current.CombinedCheckpointRef, g.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", ra.ApprovedUntilUnix}) || ra.ApprovedUntilUnix < g.ExpiresUnix || ra.ApprovedUntilUnix > g.Current.ExpiresUnix {
		return false
	}
	var arm ConditionalProtectionArmProposalV1
	var grant ConditionalProtectionArmGrantV1
	var a dualNativeHeaderV1
	var l dualNativeLegV1
	var m dualNativeMatchV1
	var i ConditionalProtectionIntentV1
	var s ConditionalProtectionStateV1
	if !ownerModeDecodeV3(p.ArmOriginal, &arm, 8192) || !ownerModeDecodeV3(p.GrantOriginal, &grant, 8192) || !rnDecodeV1(r.DualHeaderOriginal, &a, 16384) || !rnDecodeV1(r.LegOriginal, &l, 16384) || !rnDecodeV1(r.MatchOriginal, &m, 8192) || !ownerModeDecodeV3(r.IntentOriginal, &i, 8192) || !ownerModeDecodeV3(r.StateOriginal, &s, 8192) || !slReadKeyV1(r.StateKeyDigest, g.GroupSigner) || !feeVerifyV1(g.GroupSigner, ConditionalProtectionStateDomainV1, r.StateOriginal, r.StateSignature) {
		return false
	}
	if a.Version != 1 || a.Kind != "STOCK_COMBINED_DUAL_PROTECTION_PAIRED" || a.ActionRef != g.ActionRef || a.ClosePlanSHA256 != ownerModeDigestV3(r.ClosePlanOriginal) || a.CloseReceiptSHA256 != ownerModeDigestV3(r.CloseReceiptOriginal) || a.MatchProofSHA256 != ownerModeDigestV3(r.MatchOriginal) || a.ActualQtyRaw < 1 || a.NativeDecisionMS < 1 || a.NativeDecisionMS/1000 > now || !ownerModeIDsV3(a.SLGroupRef, a.TPGroupRef) || a.SLGroupRef == a.TPGroupRef || !ownerModeDigestsV3(a.SLOriginalSHA256, a.TPOriginalSHA256) || a.SLOriginalSHA256 == a.TPOriginalSHA256 || a.ConditionalSequenceBefore < 1 || a.ConditionalSequenceBefore == math.MaxInt64 || a.ConditionalSequenceAfter != a.ConditionalSequenceBefore+1 || a.ConditionalSequenceAfter > g.Current.ConditionalSequence || a.CombinedPreSHA256 != ownerModeDigestV3(r.CombinedPre) || a.CombinedPostSHA256 != ownerModeDigestV3(r.CombinedPost) || a.ActualPostSourceSHA256 != ownerModeDigestV3(r.ClosePostSourceOriginal) || a.ActualPostBookSHA256 != ownerModeDigestV3(r.ClosePostBookOriginal) || a.OutboxSHA256 != ownerModeDigestV3(r.CloseOutboxOriginal) || !slReadNativeTxV1(a.NativeTxID) {
		return false
	}
	requiredGroup, requiredDigest := a.SLGroupRef, a.SLOriginalSHA256
	if p.Role == "TP" {
		requiredGroup, requiredDigest = a.TPGroupRef, a.TPOriginalSHA256
	}
	if requiredGroup != g.GroupRef || requiredDigest != ownerModeDigestV3(r.LegOriginal) || l.Version != 1 || l.Kind != "STOCK_COMBINED_DUAL_PROTECTION_LEG" || l.GroupRef != g.GroupRef || l.ArmSHA256 != g.ArmSHA256 || l.StateSHA256 != ownerModeDigestV3(r.StateOriginal) || l.IntentSHA256 != ownerModeDigestV3(r.IntentOriginal) || l.GroupVersionBefore < 1 || l.GroupVersionBefore == math.MaxInt64 || l.GroupVersionAfter != l.GroupVersionBefore+1 || l.WinnerRole != p.Role || l.ClosePlanSHA256 != a.ClosePlanSHA256 || l.CloseReceiptSHA256 != a.CloseReceiptSHA256 || l.ActionRef != a.ActionRef || l.EffectID != a.EffectID || l.ClosedQtyRaw != a.ActualQtyRaw || l.NativeDecisionMS != a.NativeDecisionMS || l.NativeTxID != a.NativeTxID || l.OutboxSHA256 != a.OutboxSHA256 || l.ActualPostSourceSHA256 != a.ActualPostSourceSHA256 || l.ActualPostBookSHA256 != a.ActualPostBookSHA256 || l.ActualPostSourceSequence != l.PreHead.SourceSequence+1 || l.ActualPostBookSequence < l.PreHead.BookSequence || l.ActualPostBookSequence > l.PreHead.BookSequence+1 || !slReadHeadSameScopeV1(arm.Head, l.PreHead) || !slReadHeadSameScopeV1(l.PreHead, h) || h.SourceSequence < l.ActualPostSourceSequence || h.BookSequence < l.ActualPostBookSequence || l.PositionQtyAfterRaw < 0 || l.ProtectedRemainingRaw < 0 || l.ProtectedRemainingRaw > l.PositionQtyAfterRaw {
		return false
	}
	orig, ok := tpOriginalCPMatchesV1(r.OriginalCombinedCheckpoint, r.OriginalCombinedKeyDigest, r.OriginalCombinedSignature, r.OriginalCombinedSignerRef, l.PreHead, a.CombinedCheckpointRef, a.CombinedPreSHA256, a.ConditionalSequenceBefore)
	if !ok || orig.SignerRef != g.Current.CombinedSignerRef || orig.SignerKeySHA256 != g.Current.CombinedSignerKeySHA256 || orig.ApprovedUntilUnix <= a.NativeDecisionMS/1000 {
		return false
	}
	tpOrder := "native-tp-" + g.ArmSHA256
	slOrder := ""
	if grant.StopLossRaw > 0 {
		slOrder = "native-sl-" + g.ArmSHA256
	}
	if s.Version != 1 || s.SignerRef != g.GroupSigner.Ref || s.ArmSHA256 != g.ArmSHA256 || s.GroupRef != g.GroupRef || s.GroupVersion != l.GroupVersionBefore || s.TakeProfitOrderID != tpOrder || s.StopLossOrderID != slOrder || s.TakeProfitState != "RESTING" || s.PendingIntentSHA256 != "" || s.OwnerID != g.OwnerID || s.LotID != g.LotID || s.PositionVersion < arm.PositionVersion || s.PositionQtyRaw < s.ProtectedRemainingRaw || s.ProtectedRemainingRaw < l.ClosedQtyRaw || s.PositionQtyRaw-l.ClosedQtyRaw != l.PositionQtyAfterRaw || s.Head != l.PreHead || s.ObservedUnix < 1 || s.ObservedUnix > a.NativeDecisionMS/1000 || s.ExpiresUnix <= a.NativeDecisionMS/1000 || !ownerModeIDsV3(s.CustodyRef) || s.CustodyVersion < 1 || !ownerModeDigestsV3(s.CustodySHA256) {
		return false
	}
	if i.Version != 1 || i.ArmSHA256 != g.ArmSHA256 || i.StateSHA256 != l.StateSHA256 || i.GroupRef != g.GroupRef || i.GroupVersion != l.GroupVersionBefore || i.Role != p.Role || i.WinningOrderID != l.WinningOrderID || i.SiblingOrderID != l.CanceledSiblingID || i.LotID != g.LotID || i.PositionVersion != s.PositionVersion || i.QtyRaw != l.ClosedQtyRaw || i.ClosePlanSHA256 != l.ClosePlanSHA256 || i.ActionRef != l.ActionRef || i.EffectID != l.EffectID || i.Head != l.PreHead || i.NotBeforeMS <= 0 || a.NativeDecisionMS < i.NotBeforeMS || a.NativeDecisionMS >= i.ExpiresMS {
		return false
	}
	siblingRole, siblingBefore := "", ""
	if p.Role == "SL" {
		var mark ConditionalProtectionMarkV1
		if slOrder == "" || s.WinnerRole != "" || s.StopLossState != "ARMED" || l.WinningOrderID != slOrder || l.CanceledSiblingID != tpOrder || i.LimitRaw != grant.StopMarketWorstRaw || l.ProtectedRemainingRaw != 0 || l.TakeProfitStateAfter != "CANCELED" || l.StopLossStateAfter != "TERMINAL" || !ownerModeDecodeV3(r.MarkOriginal, &mark, 8192) || !slReadKeyV1(r.MarkKeyDigest, g.MarkSigner) || !feeVerifyV1(g.MarkSigner, ConditionalProtectionMarkDomainV1, r.MarkOriginal, r.MarkSignature) || i.MarkSHA256 != ownerModeDigestV3(r.MarkOriginal) || mark.Version != 1 || mark.SignerRef != g.MarkSigner.Ref || mark.Head != i.Head || !ownerModeDigestsV3(mark.FrameSHA256) || mark.SourceMS <= 0 || mark.ObservedMS < mark.SourceMS || mark.ObservedMS > a.NativeDecisionMS || i.NotBeforeMS < mark.ObservedMS || i.ExpiresMS > mark.ExpiresMS || mark.ExpiresMS <= a.NativeDecisionMS || mark.ExpiresMS-mark.SourceMS > 4000 || mark.PriceRaw <= 0 || (grant.PositionSide == "LONG" && mark.PriceRaw > grant.StopLossRaw) || (grant.PositionSide == "SHORT" && mark.PriceRaw < grant.StopLossRaw) {
			return false
		}
		siblingRole, siblingBefore = "TP", "RESTING"
	} else {
		want := "RESTING"
		if s.ProtectedRemainingRaw-l.ClosedQtyRaw == 0 {
			want = "TERMINAL"
		}
		if (s.WinnerRole != "" && s.WinnerRole != "TP") || l.WinningOrderID != tpOrder || i.LimitRaw != grant.TakeProfitRaw || i.MarkSHA256 != "" || r.MarkOriginal != nil || r.MarkKeyDigest != nil || r.MarkSignature != nil || l.ProtectedRemainingRaw != s.ProtectedRemainingRaw-l.ClosedQtyRaw || l.TakeProfitStateAfter != want {
			return false
		}
		if s.StopLossState == "ARMED" {
			if slOrder == "" || l.CanceledSiblingID != slOrder || l.StopLossStateAfter != "CANCELED" {
				return false
			}
			siblingRole, siblingBefore = "SL", "ARMED"
		} else if (s.StopLossState != "NONE" && s.StopLossState != "CANCELED") || l.CanceledSiblingID != "" || l.StopLossStateAfter != s.StopLossState {
			return false
		}
	}
	if siblingRole != "" {
		var sib dualNativeSiblingV1
		if l.SiblingCancelReceiptSHA256 != ownerModeDigestV3(r.SiblingCancelOriginal) || !rnDecodeV1(r.SiblingCancelOriginal, &sib, 16384) || sib != (dualNativeSiblingV1{1, "ACTUAL_DUAL_PROTECTION_OCO_CANCEL", g.GroupRef, l.GroupVersionBefore, l.GroupVersionAfter, l.CanceledSiblingID, siblingRole, siblingBefore, "CANCELED", a.CloseReceiptSHA256, a.NativeTxID}) {
			return false
		}
	} else if l.SiblingCancelReceiptSHA256 != "" || r.SiblingCancelOriginal != nil {
		return false
	}
	plan, e := DecodeAtomicV3ExitPlan(r.ClosePlanOriginal)
	if e != nil || plan.Kind == "CANCEL" || plan.Second == nil || plan.Clearing == nil || !conditionalSLExitProofRowsV1(r.CloseProofsOriginal, plan) || plan.ActionRef != a.ActionRef || plan.EffectID != a.EffectID || plan.ReleaseRef != l.PreHead.ReleaseRef || plan.ReleaseEpoch != l.PreHead.ReleaseEpoch || plan.Symbol != l.PreHead.Symbol || plan.WriterID != l.PreHead.WriterID || plan.WriterGeneration != l.PreHead.WriterGeneration || plan.CheckpointRef != l.PreHead.CheckpointRef || plan.SourceSequence != l.PreHead.SourceSequence || plan.BookSequence != l.PreHead.BookSequence || plan.SourceSHA256 != l.PreHead.SourceSHA256 || plan.BookSHA256 != l.PreHead.BookSHA256 || plan.First.QtyRaw != plan.Second.QtyRaw || plan.ExpiresUnix > math.MaxInt64/1000 || s.ExpiresUnix > math.MaxInt64/1000 || i.NotBeforeMS < max(plan.ObservedUnix, s.ObservedUnix)*1000 || i.ExpiresMS > min(plan.ExpiresUnix, s.ExpiresUnix)*1000 {
		return false
	}
	own, other := plan.First, *plan.Second
	if grant.PositionSide == "SHORT" {
		own, other = other, own
	}
	if own.OwnerID != g.OwnerID || own.LotID != g.LotID || own.OrderID != grant.ParentOrderID || own.Side != grant.PositionSide || own.Version != s.PositionVersion || own.QtyRaw != s.PositionQtyRaw || own.LimitRaw != i.LimitRaw || own.PolicyRef != grant.PolicyRef || own.PolicySHA256 != grant.PolicySHA256 || own.CustodyRef != s.CustodyRef || own.CustodyVersion != s.CustodyVersion || own.CustodySHA256 != s.CustodySHA256 || !conditionalPriceV1(plan.PriceRaw, grant.TickRaw, grant.MaxPriceRaw) {
		return false
	}
	slLeg, tpLeg := own, other
	if p.Role == "TP" {
		slLeg, tpLeg = other, own
	}
	if plan.MakerSide != tpLeg.Side || plan.PriceRaw != tpLeg.LimitRaw || m.Version != 1 || m.Type != "ACTUAL_DUAL_PROTECTION_PAIRED_MATCH" || m.CombinedCheckpointRef != a.CombinedCheckpointRef || m.CombinedBookSHA256 != a.CombinedPreSHA256 || m.SLGroupRef != a.SLGroupRef || m.TPGroupRef != a.TPGroupRef || m.SLLotID != slLeg.LotID || m.SLLotVersion != slLeg.Version || m.TPLotID != tpLeg.LotID || m.TPLotVersion != tpLeg.Version || m.RequestedQtyRaw <= 0 || m.RequestedQtyRaw > slLeg.QtyRaw || m.ActualQtyRaw != a.ActualQtyRaw || m.ActualPriceRaw != plan.PriceRaw || m.ClosePlanSHA256 != a.ClosePlanSHA256 || m.SLGroupVersion <= 0 || m.TPGroupVersion <= 0 || (p.Role == "SL" && (m.SLGroupVersion != l.GroupVersionBefore || m.SLOrderID != l.WinningOrderID || m.RequestedQtyRaw > s.ProtectedRemainingRaw)) || (p.Role == "TP" && (m.TPGroupVersion != l.GroupVersionBefore || m.TPOrderID != l.WinningOrderID)) {
		return false
	}
	mk := hex.EncodeToString(r.MatchKeyDigest)
	if !ownerModeIDsV3(r.MatchSignerRef) || !ownerModeDigestsV3(mk) || len(r.MatchSignature) != 64 || r.MatchSignerRef == g.Current.CombinedSignerRef || mk == g.Current.CombinedSignerKeySHA256 || r.MatchSignerRef == g.ReadApprovalSignerRef || mk == g.ReadApprovalKeySHA256 {
		return false
	}
	for _, x := range []OwnerFeeSignerPinV1{g.OwnerSigner, g.PolicySigner, g.GroupSigner, g.MarkSigner, g.OriginalRecoverySigner, g.CurrentBaseSigner} {
		if r.MatchSignerRef == x.Ref || mk == ownerModeDigestV3(x.Key) {
			return false
		}
	}
	var proofs []conditionalSLExitProofRowV1
	if !ownerModeDecodeV3(r.CloseProofsOriginal, &proofs, 8192) || proofs[4].SignerRef != r.MatchSignerRef || proofs[4].KeySHA256 != mk {
		return false
	}
	receipt, e := DecodeAtomicV3ExitReceipt(r.CloseReceiptOriginal, r.ClosePlanOriginal)
	if e != nil || receipt.QtyRaw != a.ActualQtyRaw || receipt.DecisionUnix != a.NativeDecisionMS/1000 || receipt.ActionRef != a.ActionRef || receipt.EffectID != a.EffectID {
		return false
	}
	var ev conditionalSLOutboxV1
	if !rnDecodeV1(r.CloseOutboxOriginal, &ev, 16384) || ev.Version != 3 || ev.Kind != "owner-exit-outcome" || ev.ReleaseRef != l.PreHead.ReleaseRef || ev.ReleaseEpoch != l.PreHead.ReleaseEpoch || ev.Symbol != l.PreHead.Symbol || !ownerModeIDsV3(ev.Destination) || ev.PlanSHA256 != a.ClosePlanSHA256 || ev.OutcomeSHA256 != a.CloseReceiptSHA256 || ev.WriterID != l.PreHead.WriterID || ev.WriterGeneration != l.PreHead.WriterGeneration {
		return false
	}
	postHead := l.PreHead
	postHead.SourceSequence, postHead.BookSequence, postHead.SourceSHA256, postHead.BookSHA256 = l.ActualPostSourceSequence, l.ActualPostBookSequence, l.ActualPostSourceSHA256, l.ActualPostBookSHA256
	pre, ok := tpHistoricalCombinedV1(r.CombinedPre, l.PreHead, a.ConditionalSequenceBefore)
	post, pok := tpHistoricalCombinedV1(r.CombinedPost, postHead, a.ConditionalSequenceAfter)
	if !ok || !pok {
		return false
	}
	xr := ownerModeRecoveryReadV3{PlanSHA256: a.ClosePlanSHA256, OutcomeSHA256: a.CloseReceiptSHA256, PostSourceSequence: postHead.SourceSequence, PostBookSequence: postHead.BookSequence, PostSourceSHA256: postHead.SourceSHA256, PostBookSHA256: postHead.BookSHA256}
	im, ok := readOwnerModeNativeImagesInScopeV3(postHead.ReleaseRef, postHead.Symbol, postHead.WriterID, postHead.ReleaseEpoch, postHead.WriterGeneration, xr, r.ClosePostBookOriginal, r.ClosePostSourceOriginal, ownerModeStockScopeV3, true)
	if !ok || !matchAtomicV3ExitImage(plan, receipt, xr, im) {
		return false
	}
	var actualSource ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(r.ClosePostSourceOriginal, &actualSource, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") {
		return false
	}
	exactEvent := false
	for _, b := range actualSource.Outbox {
		var x ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(b, &x, "planSha256", "eventSha256") {
			return false
		}
		if x.PlanSHA256 == a.ClosePlanSHA256 {
			if exactEvent || x.EventSHA256 != a.OutboxSHA256 {
				return false
			}
			exactEvent = true
		}
	}
	if !exactEvent {
		return false
	}
	var tp, sl, best tpCombinedRowV1
	unrelated := map[string]tpCombinedRowV1{}
	otherCross := false
	for _, x := range pre.Orders {
		if x.Kind == "ORDINARY_OPEN" {
			unrelated[x.ID] = x
		} else if x.Kind == "REDUCE_ONLY_PROTECTION" {
			switch x.GroupRef {
			case m.TPGroupRef:
				if tp.ID != "" {
					return false
				}
				tp = x
			case m.SLGroupRef:
				if sl.ID != "" {
					return false
				}
				sl = x
			default:
				unrelated[x.ID] = x
			}
		}
		if x.Side == slLeg.Side && ((slLeg.Side == "LONG" && x.PriceRaw >= slLeg.LimitRaw) || (slLeg.Side == "SHORT" && x.PriceRaw <= slLeg.LimitRaw)) {
			if x.ID != m.TPOrderID {
				otherCross = true
			}
			if best.ID == "" || (slLeg.Side == "LONG" && x.PriceRaw > best.PriceRaw) || (slLeg.Side == "SHORT" && x.PriceRaw < best.PriceRaw) {
				best = x
			}
		}
	}
	if tp.ID != m.TPOrderID || tp.GroupRef != a.TPGroupRef || tp.OwnerID != tpLeg.OwnerID || tp.Side != slLeg.Side || tp.LotID != tpLeg.LotID || tp.LotVersion != m.TPLotVersion || tp.OrderVersion != m.TPGroupVersion || tp.PriceRaw != m.ActualPriceRaw || tp.RemainingRaw <= 0 || m.RequestedQtyRaw > sl.RemainingRaw || m.ActualQtyRaw != min(m.RequestedQtyRaw, tp.RemainingRaw) || best.ID != tp.ID || (m.RequestedQtyRaw > m.ActualQtyRaw && otherCross) || sl.ID == "" || sl.OwnerID != slLeg.OwnerID || sl.LotID != slLeg.LotID || sl.LotVersion != m.SLLotVersion || sl.OrderVersion != m.SLGroupVersion || sl.Side != tpLeg.Side || (p.Role == "SL" && sl.ID != l.CanceledSiblingID) || (p.Role == "TP" && tp.RemainingRaw != s.ProtectedRemainingRaw) || (p.Role == "SL" && (sl.RemainingRaw != s.ProtectedRemainingRaw || sl.PriceRaw != grant.TakeProfitRaw)) {
		return false
	}
	ordinary := 0
	foundTP := false
	for _, x := range post.Orders {
		if x.Kind == "ORDINARY_OPEN" {
			o, ok := im.orders[x.ID]
			if !ok || o.Account != x.OwnerID || o.Side != x.Side || o.PriceRaw != x.PriceRaw || o.RemainingRaw != x.RemainingRaw || o.CreatedNS != x.CreatedNS || o.Version != x.OrderVersion {
				return false
			}
			if old, ok := unrelated[x.ID]; !ok || old != x {
				return false
			}
			delete(unrelated, x.ID)
			ordinary++
			continue
		}
		if x.GroupRef == m.SLGroupRef {
			return false
		}
		if x.GroupRef == m.TPGroupRef {
			if foundTP || tp.RemainingRaw <= a.ActualQtyRaw || x.ID != tp.ID || x.OwnerID != tp.OwnerID || x.LotID != tp.LotID || x.Side != tp.Side || x.PriceRaw != tp.PriceRaw || x.CreatedNS != tp.CreatedNS || x.OrderVersion != tp.OrderVersion+1 || x.LotVersion != tp.LotVersion+1 || x.RemainingRaw != tp.RemainingRaw-a.ActualQtyRaw {
				return false
			}
			foundTP = true
			continue
		}
		if y, ok := unrelated[x.ID]; !ok || y != x {
			return false
		}
		delete(unrelated, x.ID)
	}
	if ordinary != len(im.orders) || len(unrelated) != 0 || foundTP != (tp.RemainingRaw > a.ActualQtyRaw) {
		return false
	}
	if r.CurrentGroupVersion < l.GroupVersionAfter || r.CurrentGroupLotVersion < s.PositionVersion || r.CurrentGroupLotRemaining < 0 || r.CurrentGroupLotRemaining > l.PositionQtyAfterRaw || r.CurrentProtectedRemaining < 0 || r.CurrentProtectedRemaining > l.ProtectedRemainingRaw || r.CurrentProtectedRemaining > r.CurrentGroupLotRemaining || r.CurrentLotID != g.LotID || r.CurrentCustodyRef != s.CustodyRef || r.CurrentCustodyVersion <= s.CustodyVersion || !ownerModeDigestsV3(hex.EncodeToString(r.CurrentCustodyDigest)) || r.CurrentLotPresent != (r.CurrentActualLotVersion != nil) || r.CurrentLotPresent != (r.CurrentActualLotQty > 0) || r.CurrentActualLotQty < 0 || r.CurrentWinnerRole != p.Role || (r.CurrentTPState == "RESTING") != (r.CurrentProtectedRemaining > 0) || r.CurrentTPState == "RESTING" && (!r.CurrentLotPresent || *r.CurrentActualLotVersion != r.CurrentGroupLotVersion || r.CurrentActualLotQty != r.CurrentGroupLotRemaining) {
		return false
	}
	if p.Role == "SL" && (r.CurrentTPState != "CANCELED" || r.CurrentSLState != "TERMINAL" || r.CurrentProtectedRemaining != 0) || p.Role == "TP" && ((r.CurrentTPState != "RESTING" && r.CurrentTPState != "TERMINAL") || (r.CurrentSLState != "NONE" && r.CurrentSLState != "CANCELED")) {
		return false
	}
	expectedLotVersion := s.PositionVersion
	if l.PositionQtyAfterRaw > 0 {
		if expectedLotVersion == math.MaxInt64 {
			return false
		}
		expectedLotVersion++
	}
	if r.CurrentGroupLotVersion < expectedLotVersion || r.CurrentLotPresent && (*r.CurrentActualLotVersion < r.CurrentGroupLotVersion || r.CurrentActualLotQty > r.CurrentGroupLotRemaining) {
		return false
	}
	if p.Role == "SL" || l.TakeProfitStateAfter != "RESTING" {
		if r.CurrentGroupVersion != l.GroupVersionAfter || r.CurrentGroupLotVersion != expectedLotVersion || r.CurrentGroupLotRemaining != l.PositionQtyAfterRaw || r.CurrentProtectedRemaining != l.ProtectedRemainingRaw || r.CurrentTPState != l.TakeProfitStateAfter || r.CurrentSLState != l.StopLossStateAfter {
			return false
		}
	}
	if g.Current.ConditionalSequence == a.ConditionalSequenceAfter {
		want := s.PositionVersion
		if l.PositionQtyAfterRaw > 0 {
			want++
		}
		if r.CurrentGroupVersion != l.GroupVersionAfter || r.CurrentGroupLotVersion != want || r.CurrentGroupLotRemaining != l.PositionQtyAfterRaw || r.CurrentProtectedRemaining != l.ProtectedRemainingRaw || r.CurrentTPState != l.TakeProfitStateAfter || r.CurrentSLState != l.StopLossStateAfter {
			return false
		}
		if h.SourceSequence == postHead.SourceSequence && h.BookSequence == postHead.BookSequence {
			c, ok := im.cust[g.OwnerID]
			if !ok || g.Current.CombinedBookSHA256 != a.CombinedPostSHA256 || h.SourceSHA256 != postHead.SourceSHA256 || h.BookSHA256 != postHead.BookSHA256 || r.CurrentCustodyRef != c.CustodyRef || r.CurrentCustodyVersion != c.Version || hex.EncodeToString(r.CurrentCustodyDigest) != c.CustodySHA256 || r.CurrentActualLotQty != l.PositionQtyAfterRaw || (l.PositionQtyAfterRaw > 0 && (!r.CurrentLotPresent || *r.CurrentActualLotVersion != want)) {
				return false
			}
		}
	}
	return true
}
func DecodeConditionalDualProtectionOriginalReadbackV1(raw []byte, p ConditionalDualProtectionOriginalPinV1, now int64) (ConditionalDualProtectionOriginalReadbackV1, error) {
	var r ConditionalDualProtectionOriginalReadbackV1
	if len(raw) == 0 || len(raw) > ConditionalDualProtectionOriginalMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &r, ConditionalDualProtectionOriginalMaxV1) || !checkDualReadbackV1(r, p, now) {
		return ConditionalDualProtectionOriginalReadbackV1{}, ErrConditionalDualProtectionOriginalV1
	}
	return r, nil
}
func EncodeConditionalDualProtectionOriginalReadbackV1(r ConditionalDualProtectionOriginalReadbackV1, p ConditionalDualProtectionOriginalPinV1, now int64) ([]byte, error) {
	if !dualReadbackBoundV1(r) {
		return nil, ErrConditionalDualProtectionOriginalV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ConditionalDualProtectionOriginalMaxV1 {
		return nil, ErrConditionalDualProtectionOriginalV1
	}
	if _, e = DecodeConditionalDualProtectionOriginalReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
