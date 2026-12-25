package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
)

const ConditionalSLOriginalReadPathV1 = "/internal/v3/futures/conditional/sl/original"
const ConditionalSLOriginalReadMaxV1 = 6 << 20

// Independently supplied exact current checkpoint/lease and one native
// SL-only group. Read approval signature domain is externally controlled;
// only independently pinned exact original approval bytes are accepted.
// No generated group state, commit signature or trading permission.
type ConditionalSLOriginalReadPinV1 struct {
	Head                        ConditionalProtectionHeadV1 `json:"head"`
	GroupRef                    string                      `json:"groupRef"`
	ArmSHA256                   string                      `json:"armSha256"`
	OwnerID                     string                      `json:"ownerId"`
	LotID                       string                      `json:"lotId"`
	EntryReferenceSHA256        string                      `json:"entryReferenceSha256"`
	OwnerSigner                 OwnerFeeSignerPinV1         `json:"ownerSigner"`
	PolicySigner                OwnerFeeSignerPinV1         `json:"policySigner"`
	GroupSigner                 OwnerFeeSignerPinV1         `json:"groupSigner"`
	MarkSigner                  OwnerFeeSignerPinV1         `json:"markSigner"`
	OriginalRecoverySigner      OwnerFeeSignerPinV1         `json:"originalRecoverySigner"`
	CheckpointSigner            OwnerFeeSignerPinV1         `json:"checkpointSigner"`
	CheckpointManifestSHA256    string                      `json:"checkpointManifestSha256"`
	ReadApprovalSHA256          string                      `json:"readApprovalSha256"`
	ReadApprovalSignerRef       string                      `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256       string                      `json:"readApprovalKeySha256"`
	ReadApprovalSignatureSHA256 string                      `json:"readApprovalSignatureSha256"`
	ExpiresUnix                 int64                       `json:"expiresUnix"`
}

func OwnConditionalSLOriginalReadPinV1(p ConditionalSLOriginalReadPinV1) (ConditionalSLOriginalReadPinV1, bool) {
	fail := ConditionalSLOriginalReadPinV1{}
	h := p.Head
	if !ownerModeStockV3(h.Symbol) || h.ReleaseEpoch <= 0 || h.WriterGeneration <= 0 || h.SourceSequence <= 0 || h.BookSequence <= 0 || !ownerModeIDsV3(h.ReleaseRef, h.WriterID, h.CheckpointRef, p.GroupRef, p.OwnerID, p.LotID, p.ReadApprovalSignerRef) || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.ArmSHA256, p.EntryReferenceSHA256, p.CheckpointManifestSHA256, p.ReadApprovalSHA256, p.ReadApprovalKeySHA256, p.ReadApprovalSignatureSHA256) || p.ExpiresUnix <= 0 || p.ExpiresUnix > 999999999999 {
		return fail, false
	}
	refs, keys := map[string]bool{p.ReadApprovalSignerRef: true}, map[string]bool{p.ReadApprovalKeySHA256: true}
	for _, x := range []*OwnerFeeSignerPinV1{&p.OwnerSigner, &p.PolicySigner, &p.GroupSigner, &p.MarkSigner, &p.OriginalRecoverySigner, &p.CheckpointSigner} {
		if len(x.Key) != 32 {
			return fail, false
		}
		x.Key = bytes.Clone(x.Key)
		k := ownerModeDigestV3(x.Key)
		if !feeSignerPinGoodV1(*x) || refs[x.Ref] || keys[k] {
			return fail, false
		}
		refs[x.Ref] = true
		keys[k] = true
	}
	return p, true
}

type ConditionalSLOriginalReadRequestV1 struct {
	Symbol   string `json:"symbol"`
	GroupRef string `json:"groupRef"`
}
type ConditionalSLOriginalReadbackV1 struct {
	ArmOriginal                []byte `json:"armOriginal"`
	GrantOriginal              []byte `json:"grantOriginal"`
	OwnerKeyDigest             []byte `json:"ownerKeyDigest"`
	OwnerSignature             []byte `json:"ownerSignature"`
	PolicyKeyDigest            []byte `json:"policyKeyDigest"`
	PolicySignature            []byte `json:"policySignature"`
	OpeningRecoveryOriginal    []byte `json:"openingRecoveryOriginal"`
	RecoveryKeyDigest          []byte `json:"recoveryKeyDigest"`
	RecoverySignature          []byte `json:"recoverySignature"`
	GroupArmNativeOriginal     []byte `json:"groupArmNativeOriginal"`
	IntentOriginal             []byte `json:"intentOriginal"`
	StateOriginal              []byte `json:"stateOriginal"`
	StateKeyDigest             []byte `json:"stateKeyDigest"`
	StateSignature             []byte `json:"stateSignature"`
	MarkOriginal               []byte `json:"markOriginal"`
	MarkKeyDigest              []byte `json:"markKeyDigest"`
	MarkSignature              []byte `json:"markSignature"`
	TerminalNativeOriginal     []byte `json:"terminalNativeOriginal"`
	ClosePlanOriginal          []byte `json:"closePlanOriginal"`
	CloseProofsOriginal        []byte `json:"closeProofsOriginal"`
	CloseReceiptOriginal       []byte `json:"closeReceiptOriginal"`
	ClosePostSourceOriginal    []byte `json:"closePostSourceOriginal"`
	ClosePostBookOriginal      []byte `json:"closePostBookOriginal"`
	CloseOutboxOriginal        []byte `json:"closeOutboxOriginal"`
	CurrentCheckpointOriginal  []byte `json:"currentCheckpointOriginal"`
	CurrentCheckpointKeyDigest []byte `json:"currentCheckpointKeyDigest"`
	CurrentCheckpointSignature []byte `json:"currentCheckpointSignature"`
	GroupReadApprovalOriginal  []byte `json:"groupReadApprovalOriginal"`
	GroupReadApprovalSignerRef string `json:"groupReadApprovalSignerRef"`
	GroupReadApprovalKeyDigest []byte `json:"groupReadApprovalKeyDigest"`
	GroupReadApprovalSignature []byte `json:"groupReadApprovalSignature"`
	CurrentPositionVersion     *int64 `json:"currentPositionVersion"`
	CurrentPositionQty         int64  `json:"currentPositionQty"`
	CurrentCustodyRef          string `json:"currentCustodyRef"`
	CurrentCustodyVersion      int64  `json:"currentCustodyVersion"`
	CurrentCustodyDigest       []byte `json:"currentCustodyDigest"`
}
type conditionalSLReadApprovalV1 struct {
	Version           int    `json:"version"`
	GroupRef          string `json:"groupRef"`
	ReleaseRef        string `json:"releaseRef"`
	ReleaseEpoch      int64  `json:"releaseEpoch"`
	Symbol            string `json:"symbol"`
	WriterID          string `json:"writerId"`
	WriterGeneration  int64  `json:"writerGeneration"`
	LeaseSHA256       string `json:"leaseSha256"`
	CheckpointRef     string `json:"checkpointRef"`
	ReaderRole        string `json:"readerRole"`
	GroupArmSHA256    string `json:"groupArmSha256"`
	ApprovedUntilUnix int64  `json:"approvedUntilUnix"`
}
type conditionalSLNativeArmV1 struct {
	Version              int                         `json:"version"`
	Kind                 string                      `json:"kind"`
	ArmSHA256            string                      `json:"armSha256"`
	GroupRef             string                      `json:"groupRef"`
	GroupVersion         int64                       `json:"groupVersion"`
	StopLossOrderID      string                      `json:"stopLossOrderId"`
	TakeProfitOrderID    string                      `json:"takeProfitOrderId"`
	TakeProfitState      string                      `json:"takeProfitState"`
	StopLossState        string                      `json:"stopLossState"`
	OwnerID              string                      `json:"ownerId"`
	LotID                string                      `json:"lotId"`
	PositionVersion      int64                       `json:"positionVersion"`
	ProtectedQtyRaw      int64                       `json:"protectedQtyRaw"`
	CustodyRef           string                      `json:"custodyRef"`
	CustodyVersion       int64                       `json:"custodyVersion"`
	CustodySHA256        string                      `json:"custodySha256"`
	OpeningEffectID      string                      `json:"openingEffectId"`
	OpeningReceiptSHA256 string                      `json:"openingReceiptSha256"`
	Head                 ConditionalProtectionHeadV1 `json:"head"`
	NativeTxID           string                      `json:"nativeTxID"`
}
type conditionalSLNativeTerminalV1 struct {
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
type conditionalSLOutboxV1 struct {
	Version          int    `json:"version"`
	Kind             string `json:"kind"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	Destination      string `json:"destination"`
	PlanSHA256       string `json:"planSha256"`
	OutcomeSHA256    string `json:"outcomeSha256"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
}

func slReadBytesV1(b []byte, max int) bool { return len(b) > 0 && len(b) <= max }
func slReadKeyV1(b []byte, p OwnerFeeSignerPinV1) bool {
	return len(b) == 32 && hex.EncodeToString(b) == ownerModeDigestV3(p.Key)
}
func slReadHeadSameScopeV1(a, b ConditionalProtectionHeadV1) bool {
	return a.ReleaseRef == b.ReleaseRef && a.ReleaseEpoch == b.ReleaseEpoch && a.Symbol == b.Symbol && a.WriterGeneration > 0 && a.WriterGeneration <= b.WriterGeneration && (a.WriterGeneration != b.WriterGeneration || a.WriterID == b.WriterID) && a.SourceSequence > 0 && a.BookSequence > 0 && a.SourceSequence <= b.SourceSequence && a.BookSequence <= b.BookSequence
}
func slReadNativeTxV1(s string) bool { n, ok := rnAmount(s); return ok && n.Sign() > 0 }
func checkConditionalSLOriginalReadbackV1(r ConditionalSLOriginalReadbackV1, p ConditionalSLOriginalReadPinV1, now int64) bool {
	h := p.Head
	if now <= 0 || now >= p.ExpiresUnix || !slReadBytesV1(r.ArmOriginal, 8192) || !slReadBytesV1(r.GrantOriginal, 8192) || !slReadBytesV1(r.OpeningRecoveryOriginal, 8192) || !slReadBytesV1(r.GroupArmNativeOriginal, 16384) || !slReadBytesV1(r.CurrentCheckpointOriginal, 8192) || !slReadBytesV1(r.GroupReadApprovalOriginal, 8192) || ownerModeDigestV3(r.ArmOriginal) != p.ArmSHA256 || ownerModeDigestV3(r.CurrentCheckpointOriginal) != p.CheckpointManifestSHA256 || ownerModeDigestV3(r.GroupReadApprovalOriginal) != p.ReadApprovalSHA256 || r.GroupReadApprovalSignerRef != p.ReadApprovalSignerRef || hex.EncodeToString(r.GroupReadApprovalKeyDigest) != p.ReadApprovalKeySHA256 || len(r.GroupReadApprovalSignature) != 64 || ownerModeDigestV3(r.GroupReadApprovalSignature) != p.ReadApprovalSignatureSHA256 {
		return false
	}
	if !slReadKeyV1(r.OwnerKeyDigest, p.OwnerSigner) || !slReadKeyV1(r.PolicyKeyDigest, p.PolicySigner) || !slReadKeyV1(r.RecoveryKeyDigest, p.OriginalRecoverySigner) || !slReadKeyV1(r.CurrentCheckpointKeyDigest, p.CheckpointSigner) ||
		!feeVerifyV1(p.OwnerSigner, ConditionalProtectionArmDomainV1+"owner\n", r.GrantOriginal, r.OwnerSignature) || !feeVerifyV1(p.PolicySigner, ConditionalProtectionArmDomainV1+"policy\n", r.GrantOriginal, r.PolicySignature) || !feeVerifyV1(p.OriginalRecoverySigner, OwnerModeRecoveryDomainV3, r.OpeningRecoveryOriginal, r.RecoverySignature) || !feeVerifyV1(p.CheckpointSigner, nativeStockCheckpointDomainV1, r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature) {
		return false
	}
	var cp NativePlanCheckpointV1
	if !ownerModeDecodeV3(r.CurrentCheckpointOriginal, &cp, 8192) || cp.Version != 3 || cp.Lane != "" || cp.CustodyLane != "" || cp.CheckpointRef != h.CheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol || cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.SourceSequence || cp.BookSequence != h.BookSequence || cp.SourceSHA256 != h.SourceSHA256 || cp.BookSHA256 != h.BookSHA256 || cp.ObservedUnix <= 0 || cp.ObservedUnix > now || cp.ExpiresUnix < p.ExpiresUnix || cp.ExpiresUnix <= now {
		return false
	}
	var ra conditionalSLReadApprovalV1
	if !rnDecodeV1(r.GroupReadApprovalOriginal, &ra, 8192) || ra.Version != 1 || ra.GroupRef != p.GroupRef || ra.ReleaseRef != h.ReleaseRef || ra.ReleaseEpoch != h.ReleaseEpoch || ra.Symbol != h.Symbol || ra.WriterID != h.WriterID || ra.WriterGeneration != h.WriterGeneration || ra.LeaseSHA256 != h.LeaseSHA256 || ra.CheckpointRef != h.CheckpointRef || ra.ReaderRole != "bitdx_futures_v2_atomic_exit_recovery_reader" || ra.GroupArmSHA256 != p.ArmSHA256 || ra.ApprovedUntilUnix < p.ExpiresUnix || ra.ApprovedUntilUnix > cp.ExpiresUnix {
		return false
	}
	var g ConditionalProtectionArmGrantV1
	var arm ConditionalProtectionArmProposalV1
	var native conditionalSLNativeArmV1
	var opening OwnerModeRecoveryManifestV3
	if !ownerModeDecodeV3(r.GrantOriginal, &g, 8192) || !validateConditionalGrantV1(g) || g.TakeProfitRaw != 0 || g.StopLossRaw <= 0 || g.OwnerID != p.OwnerID || g.LotID != p.LotID || g.ReleaseRef != h.ReleaseRef || g.ReleaseEpoch != h.ReleaseEpoch || g.Symbol != h.Symbol || g.EntryReferenceSHA256 != p.EntryReferenceSHA256 ||
		!ownerModeDecodeV3(r.ArmOriginal, &arm, 8192) || !rnDecodeV1(r.GroupArmNativeOriginal, &native, 16384) || !ownerModeDecodeV3(r.OpeningRecoveryOriginal, &opening, 8192) {
		return false
	}
	idRaw, _ := json.Marshal([]string{g.ReleaseRef, strconv.FormatInt(g.ReleaseEpoch, 10), g.Symbol, g.OwnerID, g.ParentOrderID, g.TradeID})
	id := ownerModeDigestV3(idRaw)
	reduceSide := "SHORT"
	if g.PositionSide == "SHORT" {
		reduceSide = "LONG"
	}
	if arm.Version != 1 || arm.GrantSHA256 != ownerModeDigestV3(r.GrantOriginal) || arm.GroupRef != p.GroupRef || arm.GroupRef != "protection-"+id || arm.StopLossRef != "sl-"+id || arm.TakeProfitRef != "" || arm.TakeProfitKind != "" || arm.TakeProfitLimitRaw != 0 || arm.OwnerID != g.OwnerID || arm.PositionSide != g.PositionSide || !arm.ReduceOnly || arm.ReduceSide != reduceSide || arm.StopLossKind != "STOP_MARKET_IOC" || arm.StopLossTriggerRaw != g.StopLossRaw || arm.StopMarketWorstRaw != g.StopMarketWorstRaw || arm.MaxPriceRaw != g.MaxPriceRaw || arm.TickRaw != g.TickRaw || arm.OpeningQtyRaw <= 0 || arm.ProtectedQtyRaw <= 0 || arm.ProtectedQtyRaw > arm.OpeningQtyRaw || arm.PositionVersion <= 0 || !slReadHeadSameScopeV1(arm.Head, h) {
		return false
	}
	if opening.Version != 3 || opening.SignerRef != p.OriginalRecoverySigner.Ref || opening.ReleaseRef != arm.Head.ReleaseRef || opening.ReleaseEpoch != arm.Head.ReleaseEpoch || opening.Symbol != arm.Head.Symbol || opening.WriterID != arm.Head.WriterID || opening.WriterGeneration != arm.Head.WriterGeneration || opening.CurrentCheckpointRef != arm.Head.CheckpointRef || opening.CurrentSourceSequence != arm.Head.SourceSequence || opening.CurrentBookSequence != arm.Head.BookSequence || opening.CurrentSourceSHA256 != arm.Head.SourceSHA256 || opening.CurrentBookSHA256 != arm.Head.BookSHA256 || opening.PlanSHA256 != g.OpeningPlanSHA256 || opening.OutcomeSHA256 != g.OpeningOutcomeSHA256 || opening.ObservedUnix <= 0 || opening.ExpiresUnix <= opening.ObservedUnix {
		return false
	}
	if native.Version != 1 || native.Kind != "STOCK_V3_SL_ARM" || native.ArmSHA256 != p.ArmSHA256 || native.GroupRef != p.GroupRef || native.GroupVersion != 1 || native.StopLossOrderID != "native-sl-"+p.ArmSHA256 || native.TakeProfitOrderID != "" || native.TakeProfitState != "NONE" || native.StopLossState != "ARMED" || native.OwnerID != p.OwnerID || native.LotID != p.LotID || native.PositionVersion != arm.PositionVersion || native.ProtectedQtyRaw != arm.ProtectedQtyRaw || native.CustodyVersion <= 0 || !ownerModeIDsV3(native.CustodyRef, native.OpeningEffectID) || !ownerModeDigestsV3(native.CustodySHA256) || native.OpeningReceiptSHA256 != g.OpeningReceiptSHA256 || native.Head != arm.Head || !slReadNativeTxV1(native.NativeTxID) || r.CurrentCustodyRef != native.CustodyRef || r.CurrentCustodyVersion < native.CustodyVersion || !(len(r.CurrentCustodyDigest) == 32 && !bytes.Equal(r.CurrentCustodyDigest, make([]byte, 32))) || (r.CurrentCustodyVersion == native.CustodyVersion && hex.EncodeToString(r.CurrentCustodyDigest) != native.CustodySHA256) || r.CurrentPositionQty < 0 || (r.CurrentPositionVersion == nil) != (r.CurrentPositionQty == 0) || (r.CurrentPositionVersion != nil && *r.CurrentPositionVersion <= 0) {
		return false
	}
	terminalBytes := [][]byte{r.IntentOriginal, r.StateOriginal, r.StateKeyDigest, r.StateSignature, r.MarkOriginal, r.MarkKeyDigest, r.MarkSignature, r.TerminalNativeOriginal, r.ClosePlanOriginal, r.CloseProofsOriginal, r.CloseReceiptOriginal, r.ClosePostSourceOriginal, r.ClosePostBookOriginal, r.CloseOutboxOriginal}
	if r.TerminalNativeOriginal == nil {
		for _, b := range terminalBytes {
			if b != nil {
				return false
			}
		}
		return r.CurrentPositionVersion != nil && *r.CurrentPositionVersion == native.PositionVersion && r.CurrentPositionQty == native.ProtectedQtyRaw
	}
	for _, b := range terminalBytes {
		if len(b) == 0 {
			return false
		}
	}
	return checkConditionalSLTerminalReadV1(r, p, g, arm, native)
}

// Exact immutable native original close-proof transcript shape. Its
// independently configured original exit signer keys are a separate
// verifier/authority; a correctly shaped raw transcript is not crypto proof.
type conditionalSLExitProofRowV1 struct {
	Role      string `json:"role"`
	OwnerID   string `json:"ownerId"`
	SignerRef string `json:"signerRef"`
	KeySHA256 string `json:"keySha256"`
	Signature []byte `json:"signature"`
}

func conditionalSLExitProofRowsV1(raw []byte, plan AtomicV3ExitPlan) bool {
	if plan.Second == nil || plan.Clearing == nil || plan.Kind == "CANCEL" {
		return false
	}
	var rows []conditionalSLExitProofRowV1
	if !ownerModeDecodeV3(raw, &rows, 8192) || len(rows) != 5 {
		return false
	}
	roles := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}
	owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
	refs, keys := map[string]bool{}, map[string]bool{}
	for k, r := range rows {
		if r.Role != roles[k] || r.OwnerID != owners[k] || !ownerModeIDsV3(r.SignerRef) || !ownerModeDigestsV3(r.KeySHA256) || len(r.Signature) != 64 || refs[r.SignerRef] || keys[r.KeySHA256] {
			return false
		}
		refs[r.SignerRef] = true
		keys[r.KeySHA256] = true
	}
	return true
}
func checkConditionalSLTerminalReadV1(r ConditionalSLOriginalReadbackV1, p ConditionalSLOriginalReadPinV1, g ConditionalProtectionArmGrantV1, a ConditionalProtectionArmProposalV1, arm conditionalSLNativeArmV1) bool {
	if !slReadBytesV1(r.IntentOriginal, 8192) || !slReadBytesV1(r.StateOriginal, 8192) || !slReadBytesV1(r.MarkOriginal, 8192) || !slReadBytesV1(r.TerminalNativeOriginal, 16384) || !slReadBytesV1(r.ClosePlanOriginal, 16384) || !slReadBytesV1(r.CloseProofsOriginal, 8192) || !slReadBytesV1(r.CloseReceiptOriginal, 8192) || !slReadBytesV1(r.ClosePostSourceOriginal, 2097152) || !slReadBytesV1(r.ClosePostBookOriginal, 524288) || !slReadBytesV1(r.CloseOutboxOriginal, 16384) || !slReadKeyV1(r.StateKeyDigest, p.GroupSigner) || !slReadKeyV1(r.MarkKeyDigest, p.MarkSigner) || !feeVerifyV1(p.GroupSigner, ConditionalProtectionStateDomainV1, r.StateOriginal, r.StateSignature) || !feeVerifyV1(p.MarkSigner, ConditionalProtectionMarkDomainV1, r.MarkOriginal, r.MarkSignature) {
		return false
	}
	var t conditionalSLNativeTerminalV1
	var i ConditionalProtectionIntentV1
	var state ConditionalProtectionStateV1
	var m ConditionalProtectionMarkV1
	var ev conditionalSLOutboxV1
	if !rnDecodeV1(r.TerminalNativeOriginal, &t, 16384) || !ownerModeDecodeV3(r.IntentOriginal, &i, 8192) || !ownerModeDecodeV3(r.StateOriginal, &state, 8192) || !ownerModeDecodeV3(r.MarkOriginal, &m, 8192) || !rnDecodeV1(r.CloseOutboxOriginal, &ev, 16384) {
		return false
	}
	if t.Version != 1 || t.Kind != "STOCK_V3_SL_TERMINAL" || t.ArmSHA256 != p.ArmSHA256 || t.StateSHA256 != ownerModeDigestV3(r.StateOriginal) || t.IntentSHA256 != ownerModeDigestV3(r.IntentOriginal) || t.GroupRef != arm.GroupRef || t.GroupVersionBefore != 1 || t.GroupVersionAfter != 2 || t.WinnerRole != "SL" || t.WinningOrderID != arm.StopLossOrderID || t.CanceledSiblingID != "" || t.SiblingCancelReceiptSHA256 != "" || t.ProtectedRemainingRaw != 0 || t.TakeProfitStateAfter != "NONE" || t.StopLossStateAfter != "TERMINAL" || t.ClosePlanSHA256 != ownerModeDigestV3(r.ClosePlanOriginal) || t.CloseReceiptSHA256 != ownerModeDigestV3(r.CloseReceiptOriginal) || t.OutboxSHA256 != ownerModeDigestV3(r.CloseOutboxOriginal) || t.ActualPostSourceSHA256 != ownerModeDigestV3(r.ClosePostSourceOriginal) || t.ActualPostBookSHA256 != ownerModeDigestV3(r.ClosePostBookOriginal) || !slReadNativeTxV1(t.NativeTxID) || t.NativeDecisionMS <= 0 || t.ClosedQtyRaw <= 0 || t.PositionQtyAfterRaw < 0 {
		return false
	}
	if i.Version != 1 || i.ArmSHA256 != p.ArmSHA256 || i.StateSHA256 != t.StateSHA256 || i.GroupRef != arm.GroupRef || i.GroupVersion != 1 || i.Role != "SL" || i.WinningOrderID != arm.StopLossOrderID || i.SiblingOrderID != "" || i.LotID != arm.LotID || i.PositionVersion != arm.PositionVersion || i.QtyRaw != t.ClosedQtyRaw || i.LimitRaw != g.StopMarketWorstRaw || i.MarkSHA256 != ownerModeDigestV3(r.MarkOriginal) || i.ClosePlanSHA256 != t.ClosePlanSHA256 || i.ActionRef != t.ActionRef || i.EffectID != t.EffectID || i.Head != t.PreHead || !slReadHeadSameScopeV1(i.Head, p.Head) || i.NotBeforeMS <= 0 || t.NativeDecisionMS < i.NotBeforeMS || t.NativeDecisionMS >= i.ExpiresMS {
		return false
	}
	if state.Version != 1 || state.SignerRef != p.GroupSigner.Ref || state.ArmSHA256 != p.ArmSHA256 || state.GroupRef != arm.GroupRef || state.GroupVersion != 1 || state.TakeProfitOrderID != "" || state.TakeProfitState != "NONE" || state.StopLossOrderID != arm.StopLossOrderID || state.StopLossState != "ARMED" || state.WinnerRole != "" || state.PendingIntentSHA256 != "" || state.OwnerID != p.OwnerID || state.LotID != p.LotID || state.PositionVersion != arm.PositionVersion || state.PositionQtyRaw != arm.ProtectedQtyRaw || state.ProtectedRemainingRaw != arm.ProtectedQtyRaw || state.CustodyRef != arm.CustodyRef || state.CustodyVersion <= 0 || !ownerModeDigestsV3(state.CustodySHA256) || state.Head != i.Head || state.ObservedUnix <= 0 || state.ObservedUnix > t.NativeDecisionMS/1000 || state.ExpiresUnix <= t.NativeDecisionMS/1000 || state.PositionQtyRaw-t.ClosedQtyRaw != t.PositionQtyAfterRaw {
		return false
	}
	if m.Version != 1 || m.SignerRef != p.MarkSigner.Ref || m.Head != i.Head || !ownerModeDigestsV3(m.FrameSHA256) || m.PriceRaw <= 0 || m.SourceMS <= 0 || m.SourceMS > m.ObservedMS || m.ObservedMS > t.NativeDecisionMS || t.NativeDecisionMS-m.SourceMS >= 4000 || m.ExpiresMS <= t.NativeDecisionMS || m.ExpiresMS-m.SourceMS > 4000 || (g.PositionSide == "LONG" && m.PriceRaw > g.StopLossRaw) || (g.PositionSide == "SHORT" && m.PriceRaw < g.StopLossRaw) {
		return false
	}
	plan, e := DecodeAtomicV3ExitPlan(r.ClosePlanOriginal)
	if e != nil || plan.Kind == "CANCEL" || plan.Second == nil || plan.Clearing == nil || !conditionalSLExitProofRowsV1(r.CloseProofsOriginal, plan) || plan.ActionRef != i.ActionRef || plan.EffectID != i.EffectID || plan.MakerSide == g.PositionSide || plan.ReleaseRef != i.Head.ReleaseRef || plan.ReleaseEpoch != i.Head.ReleaseEpoch || plan.Symbol != i.Head.Symbol || plan.WriterID != i.Head.WriterID || plan.WriterGeneration != i.Head.WriterGeneration || plan.CheckpointRef != i.Head.CheckpointRef || plan.SourceSequence != i.Head.SourceSequence || plan.BookSequence != i.Head.BookSequence || plan.SourceSHA256 != i.Head.SourceSHA256 || plan.BookSHA256 != i.Head.BookSHA256 || plan.ObservedUnix > t.NativeDecisionMS/1000 || plan.ExpiresUnix <= t.NativeDecisionMS/1000 {
		return false
	}
	leg := plan.First
	if g.PositionSide == "SHORT" {
		leg = *plan.Second
	}
	q := leg.QtyRaw
	if plan.Kind == "PARTIAL_PAIRED_CLOSE" {
		q = plan.CloseQtyRaw
	}
	if q != i.QtyRaw || leg.OwnerID != p.OwnerID || leg.LotID != p.LotID || leg.OrderID != g.ParentOrderID || leg.Version != state.PositionVersion || leg.Side != g.PositionSide || leg.LimitRaw != g.StopMarketWorstRaw || leg.PolicyRef != g.PolicyRef || leg.PolicySHA256 != g.PolicySHA256 || leg.CustodyRef != state.CustodyRef || leg.CustodyVersion != state.CustodyVersion || leg.CustodySHA256 != state.CustodySHA256 || !conditionalPriceV1(plan.PriceRaw, g.TickRaw, g.MaxPriceRaw) {
		return false
	}
	receipt, e := DecodeAtomicV3ExitReceipt(r.CloseReceiptOriginal, r.ClosePlanOriginal)
	if e != nil || receipt.QtyRaw != t.ClosedQtyRaw || receipt.DecisionUnix != t.NativeDecisionMS/1000 || receipt.ActionRef != t.ActionRef || receipt.EffectID != t.EffectID || receipt.WriterGeneration != i.Head.WriterGeneration || t.ActualPostSourceSequence != i.Head.SourceSequence+1 || t.ActualPostBookSequence < i.Head.BookSequence || t.ActualPostBookSequence > i.Head.BookSequence+1 {
		return false
	}
	if ev.Version != 3 || ev.Kind != "owner-exit-outcome" || ev.ReleaseRef != i.Head.ReleaseRef || ev.ReleaseEpoch != i.Head.ReleaseEpoch || ev.Symbol != i.Head.Symbol || ev.Destination == "" || ev.PlanSHA256 != t.ClosePlanSHA256 || ev.OutcomeSHA256 != t.CloseReceiptSHA256 || ev.WriterID != i.Head.WriterID || ev.WriterGeneration != i.Head.WriterGeneration {
		return false
	}
	// Later exact current checkpoint remains historical readback, not new
	// group adoption. Only exact immediate head can compare residual directly.
	h := p.Head
	if h.WriterGeneration == i.Head.WriterGeneration && h.WriterID == i.Head.WriterID && h.SourceSequence == t.ActualPostSourceSequence && h.BookSequence == t.ActualPostBookSequence {
		if h.SourceSHA256 != t.ActualPostSourceSHA256 || h.BookSHA256 != t.ActualPostBookSHA256 || r.CurrentPositionQty != t.PositionQtyAfterRaw {
			return false
		}
		if t.PositionQtyAfterRaw > 0 {
			if receipt.Slice == nil || r.CurrentPositionVersion == nil {
				return false
			}
			sl := receipt.Slice.Long
			if g.PositionSide == "SHORT" {
				sl = receipt.Slice.Short
			}
			if *r.CurrentPositionVersion != sl.LotVersionAfter || sl.QuantityAfter != t.PositionQtyAfterRaw {
				return false
			}
		}
	}
	return h.SourceSequence >= t.ActualPostSourceSequence && h.BookSequence >= t.ActualPostBookSequence
}
func DecodeConditionalSLOriginalReadbackV1(raw []byte, p ConditionalSLOriginalReadPinV1, now int64) (ConditionalSLOriginalReadbackV1, error) {
	var z ConditionalSLOriginalReadbackV1
	fail := ErrOwnerModeInvalidV3
	if len(raw) == 0 || len(raw) > ConditionalSLOriginalReadMaxV1 {
		return z, fail
	}
	p, ok := OwnConditionalSLOriginalReadPinV1(p)
	if !ok {
		return z, fail
	}
	raw = bytes.Clone(raw)
	var r ConditionalSLOriginalReadbackV1
	if !ownerModeDecodeV3(raw, &r, ConditionalSLOriginalReadMaxV1) || !checkConditionalSLOriginalReadbackV1(r, p, now) {
		return z, fail
	}
	return r, nil
}
func EncodeConditionalSLOriginalReadbackV1(r ConditionalSLOriginalReadbackV1, p ConditionalSLOriginalReadPinV1, now int64) ([]byte, error) {
	p, ok := OwnConditionalSLOriginalReadPinV1(p)
	if !ok || !checkConditionalSLOriginalReadbackV1(r, p, now) {
		return nil, ErrOwnerModeInvalidV3
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ConditionalSLOriginalReadMaxV1 {
		return nil, ErrOwnerModeInvalidV3
	}
	if _, e = DecodeConditionalSLOriginalReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
