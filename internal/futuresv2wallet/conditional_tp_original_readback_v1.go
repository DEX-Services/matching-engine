package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

const ConditionalTPOriginalPathV1 = "/internal/v3/futures/conditional/tp/original"
const ConditionalTPOriginalMaxV1 = 8 << 20

var ErrConditionalTPOriginalV1 = errors.New("invalid fixed combined TP historical raw readback")

type ConditionalTPOriginalPinV1 struct {
	Current                     ConditionalTPCurrentPinV1 `json:"current"`
	GroupRef                    string                    `json:"groupRef"`
	ActionRef                   string                    `json:"actionRef"`
	OwnerID                     string                    `json:"ownerId"`
	LotID                       string                    `json:"lotId"`
	ArmSHA256                   string                    `json:"armSha256"`
	EntryReferenceSHA256        string                    `json:"entryReferenceSha256"`
	OwnerSigner                 OwnerFeeSignerPinV1       `json:"ownerSigner"`
	PolicySigner                OwnerFeeSignerPinV1       `json:"policySigner"`
	GroupSigner                 OwnerFeeSignerPinV1       `json:"groupSigner"`
	MarkSigner                  OwnerFeeSignerPinV1       `json:"markSigner"`
	OriginalRecoverySigner      OwnerFeeSignerPinV1       `json:"originalRecoverySigner"`
	CurrentBaseSigner           OwnerFeeSignerPinV1       `json:"currentBaseSigner"`
	CurrentBaseManifestSHA256   string                    `json:"currentBaseManifestSha256"`
	ReadApprovalSHA256          string                    `json:"readApprovalSha256"`
	ReadApprovalSignerRef       string                    `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256       string                    `json:"readApprovalKeySha256"`
	ReadApprovalSignatureSHA256 string                    `json:"readApprovalSignatureSha256"`
	ExpiresUnix                 int64                     `json:"expiresUnix"`
}

func OwnConditionalTPOriginalPinV1(p ConditionalTPOriginalPinV1) (ConditionalTPOriginalPinV1, bool) {
	if _, ok := OwnConditionalTPCurrentPinV1(p.Current); !ok || !ownerModeIDsV3(p.GroupRef, p.OwnerID, p.LotID, p.ReadApprovalSignerRef) || !ownerModeDigestsV3(p.ArmSHA256, p.EntryReferenceSHA256, p.CurrentBaseManifestSHA256, p.ReadApprovalSHA256, p.ReadApprovalKeySHA256, p.ReadApprovalSignatureSHA256) || p.ExpiresUnix <= 0 || p.ExpiresUnix > p.Current.ExpiresUnix || (p.ActionRef != "" && !atomicV3ExitID(p.ActionRef)) {
		return ConditionalTPOriginalPinV1{}, false
	}
	if p.ReadApprovalSignerRef == p.Current.CombinedSignerRef || p.ReadApprovalKeySHA256 == p.Current.CombinedSignerKeySHA256 {
		return ConditionalTPOriginalPinV1{}, false
	}
	refs, keys := map[string]bool{p.ReadApprovalSignerRef: true, p.Current.CombinedSignerRef: true}, map[string]bool{p.ReadApprovalKeySHA256: true, p.Current.CombinedSignerKeySHA256: true}
	for _, x := range []*OwnerFeeSignerPinV1{&p.OwnerSigner, &p.PolicySigner, &p.GroupSigner, &p.MarkSigner, &p.OriginalRecoverySigner, &p.CurrentBaseSigner} {
		if len(x.Key) != 32 {
			return ConditionalTPOriginalPinV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		k := ownerModeDigestV3(x.Key)
		if !feeSignerPinGoodV1(*x) || refs[x.Ref] || keys[k] {
			return ConditionalTPOriginalPinV1{}, false
		}
		refs[x.Ref], keys[k] = true, true
	}
	return p, true
}

type ConditionalTPOriginalRequestV1 struct {
	Symbol    string `json:"symbol"`
	GroupRef  string `json:"groupRef"`
	ActionRef string `json:"actionRef"`
}
type ConditionalTPOriginalReadbackV1 struct {
	ArmOriginal                        []byte  `json:"armOriginal"`
	GrantOriginal                      []byte  `json:"grantOriginal"`
	OwnerSignerRef                     string  `json:"ownerSignerRef"`
	OwnerKeyDigest                     []byte  `json:"ownerKeyDigest"`
	OwnerSignature                     []byte  `json:"ownerSignature"`
	PolicySignerRef                    string  `json:"policySignerRef"`
	PolicyKeyDigest                    []byte  `json:"policyKeyDigest"`
	PolicySignature                    []byte  `json:"policySignature"`
	GroupSignerRef                     string  `json:"groupSignerRef"`
	GroupKeyDigest                     []byte  `json:"groupKeyDigest"`
	MarkSignerRef                      string  `json:"markSignerRef"`
	MarkKeyDigest                      []byte  `json:"markKeyDigest"`
	OpeningRecoveryOriginal            []byte  `json:"openingRecoveryOriginal"`
	RecoverySignerRef                  string  `json:"recoverySignerRef"`
	RecoveryKeyDigest                  []byte  `json:"recoveryKeyDigest"`
	RecoverySignature                  []byte  `json:"recoverySignature"`
	EntryReferenceProofDigest          []byte  `json:"entryReferenceProofDigest"`
	GroupArmOriginal                   []byte  `json:"groupArmOriginal"`
	ArmCombinedPre                     []byte  `json:"armCombinedPre"`
	ArmCombinedPost                    []byte  `json:"armCombinedPost"`
	ArmCombinedCheckpointOriginal      []byte  `json:"armCombinedCheckpointOriginal"`
	ArmCombinedCheckpointSignerRef     string  `json:"armCombinedCheckpointSignerRef"`
	ArmCombinedCheckpointKeyDigest     []byte  `json:"armCombinedCheckpointKeyDigest"`
	ArmCombinedCheckpointSignature     []byte  `json:"armCombinedCheckpointSignature"`
	IntentOriginal                     []byte  `json:"intentOriginal"`
	StateOriginal                      []byte  `json:"stateOriginal"`
	StateKeyDigest                     []byte  `json:"stateKeyDigest"`
	StateSignature                     []byte  `json:"stateSignature"`
	MatchOriginal                      []byte  `json:"matchOriginal"`
	MatchSignerRef                     *string `json:"matchSignerRef"`
	MatchKeyDigest                     []byte  `json:"matchKeyDigest"`
	MatchSignature                     []byte  `json:"matchSignature"`
	GroupActionOriginal                []byte  `json:"groupActionOriginal"`
	SiblingCancelOriginal              []byte  `json:"siblingCancelOriginal"`
	ClosePlanOriginal                  []byte  `json:"closePlanOriginal"`
	CloseProofsOriginal                []byte  `json:"closeProofsOriginal"`
	CloseReceiptOriginal               []byte  `json:"closeReceiptOriginal"`
	ClosePostSourceOriginal            []byte  `json:"closePostSourceOriginal"`
	ClosePostBookOriginal              []byte  `json:"closePostBookOriginal"`
	CloseOutboxOriginal                []byte  `json:"closeOutboxOriginal"`
	ActionCombinedPre                  []byte  `json:"actionCombinedPre"`
	ActionCombinedPost                 []byte  `json:"actionCombinedPost"`
	ActionCombinedCheckpointOriginal   []byte  `json:"actionCombinedCheckpointOriginal"`
	ActionCombinedCheckpointSignerRef  *string `json:"actionCombinedCheckpointSignerRef"`
	ActionCombinedCheckpointKeyDigest  []byte  `json:"actionCombinedCheckpointKeyDigest"`
	ActionCombinedCheckpointSignature  []byte  `json:"actionCombinedCheckpointSignature"`
	CurrentCombinedCheckpointOriginal  []byte  `json:"currentCombinedCheckpointOriginal"`
	CurrentCombinedCheckpointSignerRef string  `json:"currentCombinedCheckpointSignerRef"`
	CurrentCombinedCheckpointKeyDigest []byte  `json:"currentCombinedCheckpointKeyDigest"`
	CurrentCombinedCheckpointSignature []byte  `json:"currentCombinedCheckpointSignature"`
	CurrentBaseCheckpointOriginal      []byte  `json:"currentBaseCheckpointOriginal"`
	CurrentBaseCheckpointSignerRef     string  `json:"currentBaseCheckpointSignerRef"`
	CurrentBaseCheckpointKeyDigest     []byte  `json:"currentBaseCheckpointKeyDigest"`
	CurrentBaseCheckpointSignature     []byte  `json:"currentBaseCheckpointSignature"`
	CurrentGroupReadApprovalOriginal   []byte  `json:"currentGroupReadApprovalOriginal"`
	CurrentGroupReadSignerRef          string  `json:"currentGroupReadSignerRef"`
	CurrentGroupReadKeyDigest          []byte  `json:"currentGroupReadKeyDigest"`
	CurrentGroupReadSignature          []byte  `json:"currentGroupReadSignature"`
	CurrentGroupVersion                int64   `json:"currentGroupVersion"`
	CurrentGroupLotVersion             int64   `json:"currentGroupLotVersion"`
	CurrentGroupLotRemaining           int64   `json:"currentGroupLotRemaining"`
	CurrentProtectedRemaining          int64   `json:"currentProtectedRemaining"`
	CurrentTPState                     string  `json:"currentTpState"`
	CurrentSLState                     string  `json:"currentSlState"`
	CurrentWinnerRole                  string  `json:"currentWinnerRole"`
	CurrentLotID                       string  `json:"currentLotId"`
	CurrentLotPresent                  bool    `json:"currentLotPresent"`
	CurrentActualLotVersion            *int64  `json:"currentActualLotVersion"`
	CurrentActualLotQty                int64   `json:"currentActualLotQty"`
	CurrentCustodyRef                  string  `json:"currentCustodyRef"`
	CurrentCustodyVersion              int64   `json:"currentCustodyVersion"`
	CurrentCustodyDigest               []byte  `json:"currentCustodyDigest"`
}
type tpReadApprovalV1 struct {
	Version               int    `json:"version"`
	GroupRef              string `json:"groupRef"`
	ArmSHA256             string `json:"armSha256"`
	CombinedCheckpointRef string `json:"combinedCheckpointRef"`
	CombinedBookSHA256    string `json:"combinedBookSha256"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	LeaseSHA256           string `json:"leaseSha256"`
	ReaderRole            string `json:"readerRole"`
	ApprovedUntilUnix     int64  `json:"approvedUntilUnix"`
}
type tpNativeArmV1 struct {
	Version                  int                         `json:"version"`
	Kind                     string                      `json:"kind"`
	ArmSHA256                string                      `json:"armSha256"`
	GroupRef                 string                      `json:"groupRef"`
	GroupVersion             int64                       `json:"groupVersion"`
	TakeProfitOrderID        string                      `json:"takeProfitOrderId"`
	TakeProfitState          string                      `json:"takeProfitState"`
	StopLossOrderID          string                      `json:"stopLossOrderId"`
	StopLossState            string                      `json:"stopLossState"`
	OwnerID                  string                      `json:"ownerId"`
	LotID                    string                      `json:"lotId"`
	PositionVersion          int64                       `json:"positionVersion"`
	ProtectedQtyRaw          int64                       `json:"protectedQtyRaw"`
	CustodyRef               string                      `json:"custodyRef"`
	CustodyVersion           int64                       `json:"custodyVersion"`
	CustodySHA256            string                      `json:"custodySha256"`
	OpeningEffectID          string                      `json:"openingEffectId"`
	OpeningReceiptSHA256     string                      `json:"openingReceiptSha256"`
	Head                     ConditionalProtectionHeadV1 `json:"head"`
	CombinedCheckpointRef    string                      `json:"combinedCheckpointRef"`
	CombinedPreSHA256        string                      `json:"combinedPreSha256"`
	ConditionalSequenceAfter int64                       `json:"conditionalSequenceAfter"`
	CreatedNS                int64                       `json:"createdNS"`
	NativeTxID               string                      `json:"nativeTxID"`
}
type tpNativeActionV1 struct {
	Version                    int                         `json:"version"`
	Kind                       string                      `json:"kind"`
	ArmSHA256                  string                      `json:"armSha256"`
	StateSHA256                string                      `json:"stateSha256"`
	IntentSHA256               string                      `json:"intentSha256"`
	MatchProofSHA256           string                      `json:"matchProofSha256"`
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
	CombinedCheckpointRef      string                      `json:"combinedCheckpointRef"`
	CombinedPreSHA256          string                      `json:"combinedPreSha256"`
	CombinedPostSHA256         string                      `json:"combinedPostSha256"`
	ConditionalSequenceBefore  int64                       `json:"conditionalSequenceBefore"`
	ConditionalSequenceAfter   int64                       `json:"conditionalSequenceAfter"`
	OutboxSHA256               string                      `json:"outboxSha256"`
	NativeTxID                 string                      `json:"nativeTxID"`
}
type tpNativeSiblingV1 struct {
	Version            int    `json:"version"`
	Kind               string `json:"kind"`
	GroupRef           string `json:"groupRef"`
	GroupVersionBefore int64  `json:"groupVersionBefore"`
	GroupVersionAfter  int64  `json:"groupVersionAfter"`
	StopLossOrderID    string `json:"stopLossOrderId"`
	StateBefore        string `json:"stateBefore"`
	StateAfter         string `json:"stateAfter"`
	CloseReceiptSHA256 string `json:"closeReceiptSha256"`
	NativeTxID         string `json:"nativeTxID"`
}
type tpNativeMatchV1 struct {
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

func tpOriginalCPMatchesV1(raw, key, sig []byte, ref string, head ConditionalProtectionHeadV1, combinedRef, bookHash string, seq int64) (tpCombinedCheckpointV1, bool) {
	var c tpCombinedCheckpointV1
	if !rnDecodeV1(raw, &c, 8192) || !ownerModeIDsV3(ref, combinedRef) || len(key) != 32 || len(sig) != 64 || !ownerModeDigestsV3(bookHash, hex.EncodeToString(key)) || seq < 1 || c.ApprovedUntilUnix <= 0 {
		return c, false
	}
	expect := tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, combinedRef, head.CheckpointRef, head.ReleaseRef, head.ReleaseEpoch, head.Symbol, head.WriterID, head.WriterGeneration, head.LeaseSHA256, head.SourceSequence, head.BookSequence, head.SourceSHA256, head.BookSHA256, seq, bookHash, ref, hex.EncodeToString(key), c.ApprovedUntilUnix}
	return c, c == expect
}
func tpHistoricalCombinedV1(raw []byte, h ConditionalProtectionHeadV1, seq int64) (tpCombinedBookV1, bool) {
	var b tpCombinedBookV1
	if !rnDecodeV1(raw, &b, 512<<10) || b.Version != 1 || b.Type != ConditionalTPCombinedTypeV1 || b.ReleaseRef != h.ReleaseRef || b.ReleaseEpoch != h.ReleaseEpoch || b.Symbol != h.Symbol || b.WriterID != h.WriterID || b.WriterGeneration != h.WriterGeneration || b.BaseSourceSequence != h.SourceSequence || b.BaseBookSequence != h.BookSequence || b.BaseSourceSHA256 != h.SourceSHA256 || b.BaseBookSHA256 != h.BookSHA256 || b.ConditionalSequence != seq || b.Orders == nil || len(b.Orders) > 512 {
		return b, false
	}
	var prev string
	var last int64
	ids := map[string]bool{}
	for _, x := range b.Orders {
		if !ownerModeIDsV3(x.ID, x.OwnerID) || !ownerModeSideV3(x.Side) || x.PriceRaw < 1 || x.RemainingRaw < 1 || x.OrderVersion < 1 || x.CreatedNS < 1 || x.CreatedNS < last || (x.CreatedNS == last && x.ID <= prev) || ids[x.ID] || (x.Kind != "ORDINARY_OPEN" && x.Kind != "REDUCE_ONLY_PROTECTION") || (x.Kind == "ORDINARY_OPEN" && (x.RiskReducing || x.GroupRef != "" || x.LotID != "" || x.LotVersion != 0)) || (x.Kind == "REDUCE_ONLY_PROTECTION" && (!x.RiskReducing || !ownerModeIDsV3(x.GroupRef, x.LotID) || x.LotVersion < 1)) {
			return b, false
		}
		ids[x.ID] = true
		last = x.CreatedNS
		prev = x.ID
	}
	return b, true
}
func tpOriginalBytesBoundV1(r ConditionalTPOriginalReadbackV1) bool {
	for _, x := range [][]byte{r.ArmOriginal, r.GrantOriginal, r.OpeningRecoveryOriginal, r.ArmCombinedCheckpointOriginal, r.IntentOriginal, r.StateOriginal, r.MatchOriginal, r.CloseProofsOriginal, r.ActionCombinedCheckpointOriginal, r.CurrentCombinedCheckpointOriginal, r.CurrentBaseCheckpointOriginal, r.CurrentGroupReadApprovalOriginal} {
		if len(x) > 8192 {
			return false
		}
	}
	for _, x := range [][]byte{r.GroupArmOriginal, r.GroupActionOriginal, r.SiblingCancelOriginal, r.CloseReceiptOriginal, r.CloseOutboxOriginal} {
		if len(x) > 16384 {
			return false
		}
	}
	for _, x := range [][]byte{r.ArmCombinedPre, r.ArmCombinedPost, r.ActionCombinedPre, r.ActionCombinedPost, r.ClosePostBookOriginal} {
		if len(x) > 512<<10 {
			return false
		}
	}
	if len(r.ClosePlanOriginal) > ownerModeMaxPlanBytesV3 || len(r.ClosePostSourceOriginal) > 2<<20 {
		return false
	}
	for _, x := range [][]byte{r.OwnerKeyDigest, r.OwnerSignature, r.PolicyKeyDigest, r.PolicySignature, r.GroupKeyDigest, r.MarkKeyDigest, r.RecoveryKeyDigest, r.RecoverySignature, r.EntryReferenceProofDigest, r.ArmCombinedCheckpointKeyDigest, r.ArmCombinedCheckpointSignature, r.StateKeyDigest, r.StateSignature, r.MatchKeyDigest, r.MatchSignature, r.ActionCombinedCheckpointKeyDigest, r.ActionCombinedCheckpointSignature, r.CurrentCombinedCheckpointKeyDigest, r.CurrentCombinedCheckpointSignature, r.CurrentBaseCheckpointKeyDigest, r.CurrentBaseCheckpointSignature, r.CurrentGroupReadKeyDigest, r.CurrentGroupReadSignature, r.CurrentCustodyDigest} {
		if len(x) > 64 {
			return false
		}
	}
	for _, x := range []string{r.OwnerSignerRef, r.PolicySignerRef, r.GroupSignerRef, r.MarkSignerRef, r.RecoverySignerRef, r.ArmCombinedCheckpointSignerRef, r.CurrentCombinedCheckpointSignerRef, r.CurrentBaseCheckpointSignerRef, r.CurrentGroupReadSignerRef, r.CurrentTPState, r.CurrentSLState, r.CurrentWinnerRole, r.CurrentLotID, r.CurrentCustodyRef} {
		if len(x) > 128 {
			return false
		}
	}
	return (r.MatchSignerRef == nil || len(*r.MatchSignerRef) <= 128) && (r.ActionCombinedCheckpointSignerRef == nil || len(*r.ActionCombinedCheckpointSignerRef) <= 128)
}
func checkConditionalTPOriginalV1(r ConditionalTPOriginalReadbackV1, p ConditionalTPOriginalPinV1, now int64) bool {
	p, ok := OwnConditionalTPOriginalPinV1(p)
	h := p.Current.Head
	if !ok || now < 1 || now >= p.ExpiresUnix || !tpOriginalBytesBoundV1(r) || ownerModeDigestV3(r.ArmOriginal) != p.ArmSHA256 || hex.EncodeToString(r.EntryReferenceProofDigest) != p.EntryReferenceSHA256 || ownerModeDigestV3(r.CurrentCombinedCheckpointOriginal) != p.Current.CombinedCheckpointSHA256 || ownerModeDigestV3(r.CurrentCombinedCheckpointSignature) != p.Current.CombinedSignatureSHA256 || r.CurrentCombinedCheckpointSignerRef != p.Current.CombinedSignerRef || hex.EncodeToString(r.CurrentCombinedCheckpointKeyDigest) != p.Current.CombinedSignerKeySHA256 || ownerModeDigestV3(r.CurrentBaseCheckpointOriginal) != p.CurrentBaseManifestSHA256 || r.CurrentBaseCheckpointSignerRef != p.CurrentBaseSigner.Ref || !slReadKeyV1(r.CurrentBaseCheckpointKeyDigest, p.CurrentBaseSigner) || !feeVerifyV1(p.CurrentBaseSigner, nativeStockCheckpointDomainV1, r.CurrentBaseCheckpointOriginal, r.CurrentBaseCheckpointSignature) || ownerModeDigestV3(r.CurrentGroupReadApprovalOriginal) != p.ReadApprovalSHA256 || r.CurrentGroupReadSignerRef != p.ReadApprovalSignerRef || hex.EncodeToString(r.CurrentGroupReadKeyDigest) != p.ReadApprovalKeySHA256 || len(r.CurrentGroupReadSignature) != 64 || ownerModeDigestV3(r.CurrentGroupReadSignature) != p.ReadApprovalSignatureSHA256 {
		return false
	}
	current, ok := tpOriginalCPMatchesV1(r.CurrentCombinedCheckpointOriginal, r.CurrentCombinedCheckpointKeyDigest, r.CurrentCombinedCheckpointSignature, r.CurrentCombinedCheckpointSignerRef, h, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, p.Current.ConditionalSequence)
	if !ok || current.ApprovedUntilUnix != p.Current.ExpiresUnix {
		return false
	}
	var base NativePlanCheckpointV1
	if !ownerModeDecodeV3(r.CurrentBaseCheckpointOriginal, &base, 8192) || base.Version != 3 || base.Lane != "" || base.CustodyLane != "" || base.CheckpointRef != h.CheckpointRef || base.ReleaseRef != h.ReleaseRef || base.ReleaseEpoch != h.ReleaseEpoch || base.Symbol != h.Symbol || base.WriterID != h.WriterID || base.WriterGeneration != h.WriterGeneration || base.SourceSequence != h.SourceSequence || base.BookSequence != h.BookSequence || base.SourceSHA256 != h.SourceSHA256 || base.BookSHA256 != h.BookSHA256 || base.ObservedUnix < 1 || base.ObservedUnix > now || base.ExpiresUnix < p.Current.ExpiresUnix {
		return false
	}
	var ra tpReadApprovalV1
	if !rnDecodeV1(r.CurrentGroupReadApprovalOriginal, &ra, 8192) || ra.Version != 1 || ra.GroupRef != p.GroupRef || ra.ArmSHA256 != p.ArmSHA256 || ra.CombinedCheckpointRef != p.Current.CombinedCheckpointRef || ra.CombinedBookSHA256 != p.Current.CombinedBookSHA256 || ra.WriterID != h.WriterID || ra.WriterGeneration != h.WriterGeneration || ra.LeaseSHA256 != h.LeaseSHA256 || ra.ReaderRole != "bitdx_futures_v2_atomic_exit_recovery_reader" || ra.ApprovedUntilUnix < p.ExpiresUnix || ra.ApprovedUntilUnix > p.Current.ExpiresUnix {
		return false
	}
	for _, x := range []struct {
		ref    string
		digest []byte
		pin    OwnerFeeSignerPinV1
	}{{r.OwnerSignerRef, r.OwnerKeyDigest, p.OwnerSigner}, {r.PolicySignerRef, r.PolicyKeyDigest, p.PolicySigner}, {r.GroupSignerRef, r.GroupKeyDigest, p.GroupSigner}, {r.MarkSignerRef, r.MarkKeyDigest, p.MarkSigner}, {r.RecoverySignerRef, r.RecoveryKeyDigest, p.OriginalRecoverySigner}} {
		if x.ref != x.pin.Ref || !slReadKeyV1(x.digest, x.pin) {
			return false
		}
	}
	if !feeVerifyV1(p.OwnerSigner, ConditionalProtectionArmDomainV1+"owner\n", r.GrantOriginal, r.OwnerSignature) || !feeVerifyV1(p.PolicySigner, ConditionalProtectionArmDomainV1+"policy\n", r.GrantOriginal, r.PolicySignature) || !feeVerifyV1(p.OriginalRecoverySigner, OwnerModeRecoveryDomainV3, r.OpeningRecoveryOriginal, r.RecoverySignature) {
		return false
	}
	var g ConditionalProtectionArmGrantV1
	var arm ConditionalProtectionArmProposalV1
	var n tpNativeArmV1
	var opening OwnerModeRecoveryManifestV3
	if !ownerModeDecodeV3(r.GrantOriginal, &g, 8192) || !validateConditionalGrantV1(g) || g.TakeProfitRaw <= 0 || g.OwnerID != p.OwnerID || g.LotID != p.LotID || g.ReleaseRef != h.ReleaseRef || g.ReleaseEpoch != h.ReleaseEpoch || g.Symbol != h.Symbol || g.EntryReferenceSHA256 != p.EntryReferenceSHA256 || !ownerModeDecodeV3(r.ArmOriginal, &arm, 8192) || !rnDecodeV1(r.GroupArmOriginal, &n, 16384) || !ownerModeDecodeV3(r.OpeningRecoveryOriginal, &opening, 8192) {
		return false
	}
	idraw, _ := json.Marshal([]string{g.ReleaseRef, strconv.FormatInt(g.ReleaseEpoch, 10), g.Symbol, g.OwnerID, g.ParentOrderID, g.TradeID})
	id := ownerModeDigestV3(idraw)
	reduce := "SHORT"
	if g.PositionSide == "SHORT" {
		reduce = "LONG"
	}
	if arm.Version != 1 || arm.GrantSHA256 != ownerModeDigestV3(r.GrantOriginal) || arm.GroupRef != p.GroupRef || arm.GroupRef != "protection-"+id || arm.TakeProfitRef != "tp-"+id || arm.TakeProfitKind != "LIMIT_GTC" || arm.TakeProfitLimitRaw != g.TakeProfitRaw || arm.OwnerID != g.OwnerID || arm.PositionSide != g.PositionSide || !arm.ReduceOnly || arm.ReduceSide != reduce || arm.StopLossTriggerRaw != g.StopLossRaw || arm.StopMarketWorstRaw != g.StopMarketWorstRaw || arm.TickRaw != g.TickRaw || arm.MaxPriceRaw != g.MaxPriceRaw || arm.ProtectedQtyRaw <= 0 || arm.OpeningQtyRaw < arm.ProtectedQtyRaw || arm.PositionVersion <= 0 || !slReadHeadSameScopeV1(arm.Head, h) {
		return false
	}
	slID, slState := "", "NONE"
	if g.StopLossRaw > 0 {
		slID, slState = "native-sl-"+p.ArmSHA256, "ARMED"
		if arm.StopLossRef != "sl-"+id || arm.StopLossKind != "STOP_MARKET_IOC" {
			return false
		}
	} else if arm.StopLossRef != "" || arm.StopLossKind != "" {
		return false
	}
	if opening.Version != 3 || opening.SignerRef != p.OriginalRecoverySigner.Ref || opening.ReleaseRef != arm.Head.ReleaseRef || opening.ReleaseEpoch != arm.Head.ReleaseEpoch || opening.Symbol != arm.Head.Symbol || opening.WriterID != arm.Head.WriterID || opening.WriterGeneration != arm.Head.WriterGeneration || opening.CurrentCheckpointRef != arm.Head.CheckpointRef || opening.CurrentSourceSequence != arm.Head.SourceSequence || opening.CurrentBookSequence != arm.Head.BookSequence || opening.CurrentSourceSHA256 != arm.Head.SourceSHA256 || opening.CurrentBookSHA256 != arm.Head.BookSHA256 || opening.PlanSHA256 != g.OpeningPlanSHA256 || opening.OutcomeSHA256 != g.OpeningOutcomeSHA256 || opening.ObservedUnix <= 0 || opening.ExpiresUnix <= opening.ObservedUnix {
		return false
	}
	if n.Version != 1 || n.Kind != "STOCK_COMBINED_TP_ARM" || n.ArmSHA256 != p.ArmSHA256 || n.GroupRef != p.GroupRef || n.GroupVersion != 1 || n.TakeProfitOrderID != "native-tp-"+p.ArmSHA256 || n.TakeProfitState != "RESTING" || n.StopLossOrderID != slID || n.StopLossState != slState || n.OwnerID != p.OwnerID || n.LotID != p.LotID || n.PositionVersion != arm.PositionVersion || n.ProtectedQtyRaw != arm.ProtectedQtyRaw || !ownerModeIDsV3(n.CustodyRef, n.OpeningEffectID) || n.CustodyVersion < 1 || !ownerModeDigestsV3(n.CustodySHA256) || n.OpeningReceiptSHA256 != g.OpeningReceiptSHA256 || n.Head != arm.Head || n.CombinedPreSHA256 != ownerModeDigestV3(r.ArmCombinedPre) || n.ConditionalSequenceAfter < 2 || n.ConditionalSequenceAfter > p.Current.ConditionalSequence || n.CreatedNS < 1 || !slReadNativeTxV1(n.NativeTxID) {
		return false
	}
	ac, ok := tpOriginalCPMatchesV1(r.ArmCombinedCheckpointOriginal, r.ArmCombinedCheckpointKeyDigest, r.ArmCombinedCheckpointSignature, r.ArmCombinedCheckpointSignerRef, arm.Head, n.CombinedCheckpointRef, n.CombinedPreSHA256, n.ConditionalSequenceAfter-1)
	if !ok || ac.SignerRef != p.Current.CombinedSignerRef || ac.SignerKeySHA256 != p.Current.CombinedSignerKeySHA256 || ac.ApprovedUntilUnix <= n.CreatedNS/1e9 || g.ObservedUnix > n.CreatedNS/1e9 || g.ExpiresUnix <= n.CreatedNS/1e9 || opening.ObservedUnix > n.CreatedNS/1e9 || opening.ExpiresUnix <= n.CreatedNS/1e9 {
		return false
	}
	pre, ok := tpHistoricalCombinedV1(r.ArmCombinedPre, arm.Head, n.ConditionalSequenceAfter-1)
	post, pok := tpHistoricalCombinedV1(r.ArmCombinedPost, arm.Head, n.ConditionalSequenceAfter)
	if !ok || !pok || len(post.Orders) != len(pre.Orders)+1 {
		return false
	}
	expected := tpCombinedRowV1{"REDUCE_ONLY_PROTECTION", n.TakeProfitOrderID, p.OwnerID, reduce, g.TakeProfitRaw, n.ProtectedQtyRaw, n.CreatedNS, 1, p.GroupRef, p.LotID, n.PositionVersion, true}
	j := 0
	added := false
	for _, x := range post.Orders {
		if x.ID == n.TakeProfitOrderID {
			if added || x != expected {
				return false
			}
			added = true
			continue
		}
		if j >= len(pre.Orders) || x != pre.Orders[j] {
			return false
		}
		j++
	}
	if !added || j != len(pre.Orders) || r.CurrentGroupVersion < 1 || r.CurrentGroupLotVersion < n.PositionVersion || r.CurrentGroupLotRemaining < 0 || r.CurrentProtectedRemaining < 0 || r.CurrentProtectedRemaining > r.CurrentGroupLotRemaining || r.CurrentLotID != p.LotID || r.CurrentCustodyRef != n.CustodyRef || r.CurrentCustodyVersion < n.CustodyVersion || len(r.CurrentCustodyDigest) != 32 || !ownerModeDigestsV3(hex.EncodeToString(r.CurrentCustodyDigest)) || (r.CurrentCustodyVersion == n.CustodyVersion && hex.EncodeToString(r.CurrentCustodyDigest) != n.CustodySHA256) || r.CurrentLotPresent != (r.CurrentActualLotVersion != nil) || r.CurrentActualLotQty < 0 || r.CurrentLotPresent != (r.CurrentActualLotQty > 0) {
		return false
	}
	if r.CurrentLotPresent && *r.CurrentActualLotVersion < r.CurrentGroupLotVersion || r.CurrentTPState == "RESTING" && (!r.CurrentLotPresent || *r.CurrentActualLotVersion != r.CurrentGroupLotVersion || r.CurrentActualLotQty != r.CurrentGroupLotRemaining) {
		return false
	}
	if (r.CurrentTPState == "RESTING") != (r.CurrentProtectedRemaining > 0) {
		return false
	}
	switch r.CurrentWinnerRole {
	case "":
		if r.CurrentGroupVersion != 1 || r.CurrentTPState != "RESTING" || r.CurrentSLState != n.StopLossState || r.CurrentGroupLotVersion != n.PositionVersion || r.CurrentGroupLotRemaining != n.ProtectedQtyRaw || r.CurrentProtectedRemaining != n.ProtectedQtyRaw {
			return false
		}
	case "TP":
		if r.CurrentGroupVersion <= 1 || (r.CurrentTPState != "RESTING" && r.CurrentTPState != "TERMINAL") || (r.CurrentSLState != "NONE" && r.CurrentSLState != "CANCELED") {
			return false
		}
	case "SL":
		if r.CurrentGroupVersion <= 1 || r.CurrentTPState != "CANCELED" || r.CurrentSLState != "TERMINAL" || r.CurrentProtectedRemaining != 0 {
			return false
		}
	default:
		return false
	}
	// Native current group state is raw observation; an empty action is NOT
	// proof of no pending admission or no later group action.
	if p.Current.ConditionalSequence == n.ConditionalSequenceAfter && h.SourceSequence == n.Head.SourceSequence && h.BookSequence == n.Head.BookSequence && (p.Current.CombinedBookSHA256 != ownerModeDigestV3(r.ArmCombinedPost) || r.CurrentGroupVersion != n.GroupVersion) {
		return false
	}
	if p.ActionRef == "" {
		if r.MatchSignerRef != nil || r.ActionCombinedCheckpointSignerRef != nil {
			return false
		}
		for _, x := range [][]byte{r.IntentOriginal, r.StateOriginal, r.StateKeyDigest, r.StateSignature, r.MatchOriginal, r.MatchKeyDigest, r.MatchSignature, r.GroupActionOriginal, r.SiblingCancelOriginal, r.ClosePlanOriginal, r.CloseProofsOriginal, r.CloseReceiptOriginal, r.ClosePostSourceOriginal, r.ClosePostBookOriginal, r.CloseOutboxOriginal, r.ActionCombinedPre, r.ActionCombinedPost, r.ActionCombinedCheckpointOriginal, r.ActionCombinedCheckpointKeyDigest, r.ActionCombinedCheckpointSignature} {
			if x != nil {
				return false
			}
		}
		return true
	}
	return checkTPActionOriginalV1(r, p, g, n, now)
}
func checkTPActionOriginalV1(r ConditionalTPOriginalReadbackV1, p ConditionalTPOriginalPinV1, g ConditionalProtectionArmGrantV1, n tpNativeArmV1, now int64) bool {
	var a tpNativeActionV1
	var i ConditionalProtectionIntentV1
	var s ConditionalProtectionStateV1
	var m tpNativeMatchV1
	var ev conditionalSLOutboxV1
	if !rnDecodeV1(r.GroupActionOriginal, &a, 16384) || !ownerModeDecodeV3(r.IntentOriginal, &i, 8192) || !ownerModeDecodeV3(r.StateOriginal, &s, 8192) || !rnDecodeV1(r.MatchOriginal, &m, 8192) || !rnDecodeV1(r.CloseOutboxOriginal, &ev, 16384) || !slReadKeyV1(r.StateKeyDigest, p.GroupSigner) || !feeVerifyV1(p.GroupSigner, ConditionalProtectionStateDomainV1, r.StateOriginal, r.StateSignature) || r.MatchSignerRef == nil || !ownerModeIDsV3(*r.MatchSignerRef) || len(r.MatchKeyDigest) != 32 || len(r.MatchSignature) != 64 || r.ActionCombinedCheckpointSignerRef == nil {
		return false
	}
	matchRef, matchKey := *r.MatchSignerRef, hex.EncodeToString(r.MatchKeyDigest)
	if !ownerModeDigestsV3(matchKey) || matchRef == p.Current.CombinedSignerRef || matchKey == p.Current.CombinedSignerKeySHA256 || matchRef == p.ReadApprovalSignerRef || matchKey == p.ReadApprovalKeySHA256 {
		return false
	}
	for _, x := range []OwnerFeeSignerPinV1{p.OwnerSigner, p.PolicySigner, p.GroupSigner, p.MarkSigner, p.OriginalRecoverySigner, p.CurrentBaseSigner} {
		if matchRef == x.Ref || matchKey == ownerModeDigestV3(x.Key) {
			return false
		}
	}
	if a.Version != 1 || a.Kind != "STOCK_COMBINED_TP_PAIRED" || a.ArmSHA256 != p.ArmSHA256 || a.StateSHA256 != ownerModeDigestV3(r.StateOriginal) || a.IntentSHA256 != ownerModeDigestV3(r.IntentOriginal) || a.MatchProofSHA256 != ownerModeDigestV3(r.MatchOriginal) || a.GroupRef != p.GroupRef || a.GroupVersionBefore < 1 || a.GroupVersionBefore == math.MaxInt64 || a.GroupVersionAfter != a.GroupVersionBefore+1 || a.WinnerRole != "TP" || a.WinningOrderID != n.TakeProfitOrderID || a.ActionRef != p.ActionRef || a.ClosePlanSHA256 != ownerModeDigestV3(r.ClosePlanOriginal) || a.CloseReceiptSHA256 != ownerModeDigestV3(r.CloseReceiptOriginal) || a.OutboxSHA256 != ownerModeDigestV3(r.CloseOutboxOriginal) || a.ActualPostSourceSHA256 != ownerModeDigestV3(r.ClosePostSourceOriginal) || a.ActualPostBookSHA256 != ownerModeDigestV3(r.ClosePostBookOriginal) || a.CombinedPreSHA256 != ownerModeDigestV3(r.ActionCombinedPre) || a.CombinedPostSHA256 != ownerModeDigestV3(r.ActionCombinedPost) || a.ConditionalSequenceBefore < n.ConditionalSequenceAfter || a.ConditionalSequenceBefore == math.MaxInt64 || a.ConditionalSequenceAfter != a.ConditionalSequenceBefore+1 || a.ConditionalSequenceAfter > p.Current.ConditionalSequence || a.ClosedQtyRaw < 1 || a.PositionQtyAfterRaw < 0 || a.ProtectedRemainingRaw < 0 || a.ProtectedRemainingRaw > a.PositionQtyAfterRaw || a.NativeDecisionMS < 1 || a.NativeDecisionMS/1000 > now || !slReadNativeTxV1(a.NativeTxID) || !slReadHeadSameScopeV1(n.Head, a.PreHead) || !slReadHeadSameScopeV1(a.PreHead, p.Current.Head) || a.ActualPostSourceSequence != a.PreHead.SourceSequence+1 || a.ActualPostBookSequence < a.PreHead.BookSequence || a.ActualPostBookSequence > a.PreHead.BookSequence+1 || p.Current.Head.SourceSequence < a.ActualPostSourceSequence || p.Current.Head.BookSequence < a.ActualPostBookSequence || r.CurrentGroupVersion < a.GroupVersionAfter || r.CurrentWinnerRole != "TP" {
		return false
	}
	cc, ok := tpOriginalCPMatchesV1(r.ActionCombinedCheckpointOriginal, r.ActionCombinedCheckpointKeyDigest, r.ActionCombinedCheckpointSignature, *r.ActionCombinedCheckpointSignerRef, a.PreHead, a.CombinedCheckpointRef, a.CombinedPreSHA256, a.ConditionalSequenceBefore)
	if !ok || cc.SignerRef != p.Current.CombinedSignerRef || cc.SignerKeySHA256 != p.Current.CombinedSignerKeySHA256 || cc.ApprovedUntilUnix <= a.NativeDecisionMS/1000 {
		return false
	}
	if i.Version != 1 || i.ArmSHA256 != p.ArmSHA256 || i.StateSHA256 != a.StateSHA256 || i.GroupRef != p.GroupRef || i.GroupVersion != a.GroupVersionBefore || i.Role != "TP" || i.WinningOrderID != n.TakeProfitOrderID || i.SiblingOrderID != a.CanceledSiblingID || i.LotID != p.LotID || i.PositionVersion != s.PositionVersion || i.QtyRaw != a.ClosedQtyRaw || i.LimitRaw != g.TakeProfitRaw || i.MarkSHA256 != "" || i.ClosePlanSHA256 != a.ClosePlanSHA256 || i.ActionRef != a.ActionRef || i.EffectID != a.EffectID || i.Head != a.PreHead || i.NotBeforeMS <= 0 || a.NativeDecisionMS < i.NotBeforeMS || a.NativeDecisionMS >= i.ExpiresMS {
		return false
	}
	if s.Version != 1 || s.SignerRef != p.GroupSigner.Ref || s.ArmSHA256 != p.ArmSHA256 || s.GroupRef != p.GroupRef || s.GroupVersion != a.GroupVersionBefore || s.TakeProfitOrderID != n.TakeProfitOrderID || s.StopLossOrderID != n.StopLossOrderID || s.TakeProfitState != "RESTING" || s.PendingIntentSHA256 != "" || s.OwnerID != p.OwnerID || s.LotID != p.LotID || s.PositionQtyRaw < s.ProtectedRemainingRaw || s.ProtectedRemainingRaw < a.ClosedQtyRaw || s.PositionQtyRaw-a.ClosedQtyRaw != a.PositionQtyAfterRaw || s.ProtectedRemainingRaw-a.ClosedQtyRaw != a.ProtectedRemainingRaw || s.CustodyRef != n.CustodyRef || s.CustodyVersion < n.CustodyVersion || !ownerModeDigestsV3(s.CustodySHA256) || s.Head != a.PreHead || s.ObservedUnix < 1 || s.ObservedUnix > a.NativeDecisionMS/1000 || s.ExpiresUnix <= a.NativeDecisionMS/1000 || (s.WinnerRole != "" && s.WinnerRole != "TP") {
		return false
	}
	wantTP := "RESTING"
	if a.ProtectedRemainingRaw == 0 {
		wantTP = "TERMINAL"
	}
	if a.TakeProfitStateAfter != wantTP {
		return false
	}
	if s.StopLossState == "ARMED" {
		var sib tpNativeSiblingV1
		if n.StopLossOrderID == "" || a.CanceledSiblingID != n.StopLossOrderID || a.StopLossStateAfter != "CANCELED" || r.SiblingCancelOriginal == nil || a.SiblingCancelReceiptSHA256 != ownerModeDigestV3(r.SiblingCancelOriginal) || !rnDecodeV1(r.SiblingCancelOriginal, &sib, 16384) || sib != (tpNativeSiblingV1{1, "ACTUAL_DORMANT_SL_OCO_CANCEL", p.GroupRef, a.GroupVersionBefore, a.GroupVersionAfter, n.StopLossOrderID, "ARMED", "CANCELED", a.CloseReceiptSHA256, a.NativeTxID}) {
			return false
		}
	} else if (s.StopLossState != "NONE" && s.StopLossState != "CANCELED") || a.StopLossStateAfter != s.StopLossState || a.CanceledSiblingID != "" || a.SiblingCancelReceiptSHA256 != "" || r.SiblingCancelOriginal != nil {
		return false
	}
	plan, e := DecodeAtomicV3ExitPlan(r.ClosePlanOriginal)
	if e != nil || plan.Kind == "CANCEL" || plan.Second == nil || plan.Clearing == nil || !conditionalSLExitProofRowsV1(r.CloseProofsOriginal, plan) || plan.ActionRef != a.ActionRef || plan.EffectID != a.EffectID || plan.MakerSide != g.PositionSide || plan.PriceRaw != g.TakeProfitRaw || plan.ReleaseRef != a.PreHead.ReleaseRef || plan.ReleaseEpoch != a.PreHead.ReleaseEpoch || plan.Symbol != a.PreHead.Symbol || plan.WriterID != a.PreHead.WriterID || plan.WriterGeneration != a.PreHead.WriterGeneration || plan.CheckpointRef != a.PreHead.CheckpointRef || plan.SourceSequence != a.PreHead.SourceSequence || plan.BookSequence != a.PreHead.BookSequence || plan.SourceSHA256 != a.PreHead.SourceSHA256 || plan.BookSHA256 != a.PreHead.BookSHA256 {
		return false
	}
	leg, other := plan.First, *plan.Second
	if g.PositionSide == "SHORT" {
		leg, other = other, leg
	}
	if leg.OwnerID != p.OwnerID || leg.LotID != p.LotID || leg.OrderID != g.ParentOrderID || leg.Version != s.PositionVersion || leg.QtyRaw != s.PositionQtyRaw || leg.Side != g.PositionSide || leg.LimitRaw != g.TakeProfitRaw || leg.PolicyRef != g.PolicyRef || leg.PolicySHA256 != g.PolicySHA256 || leg.CustodyRef != s.CustodyRef || leg.CustodyVersion != s.CustodyVersion || leg.CustodySHA256 != s.CustodySHA256 {
		return false
	}
	if m.Version != 1 || m.Type != "ACTUAL_PAIRED_TP_MATCH" || m.CombinedCheckpointRef != a.CombinedCheckpointRef || m.CombinedBookSHA256 != a.CombinedPreSHA256 || m.GroupRef != p.GroupRef || m.MakerOrderID != a.WinningOrderID || m.MakerVersion != a.GroupVersionBefore || m.TakerLotID != other.LotID || m.TakerLotVersion != other.Version || m.TakerLimitRaw != other.LimitRaw || m.RequestedQtyRaw <= 0 || m.RequestedQtyRaw > other.QtyRaw || m.ActualQtyRaw != min(m.RequestedQtyRaw, s.ProtectedRemainingRaw) || m.ActualQtyRaw != a.ClosedQtyRaw || m.ActualPriceRaw != g.TakeProfitRaw || m.ClosePlanSHA256 != a.ClosePlanSHA256 {
		return false
	}
	var rows []conditionalSLExitProofRowV1
	if !ownerModeDecodeV3(r.CloseProofsOriginal, &rows, 8192) || rows[4].SignerRef != *r.MatchSignerRef || rows[4].KeySHA256 != hex.EncodeToString(r.MatchKeyDigest) {
		return false
	}
	receipt, e := DecodeAtomicV3ExitReceipt(r.CloseReceiptOriginal, r.ClosePlanOriginal)
	if e != nil || receipt.QtyRaw != a.ClosedQtyRaw || receipt.DecisionUnix != a.NativeDecisionMS/1000 || receipt.ActionRef != a.ActionRef || receipt.EffectID != a.EffectID || receipt.WriterGeneration != a.PreHead.WriterGeneration {
		return false
	}
	if ev.Version != 3 || ev.Kind != "owner-exit-outcome" || ev.ReleaseRef != a.PreHead.ReleaseRef || ev.ReleaseEpoch != a.PreHead.ReleaseEpoch || ev.Symbol != a.PreHead.Symbol || !ownerModeIDsV3(ev.Destination) || ev.PlanSHA256 != a.ClosePlanSHA256 || ev.OutcomeSHA256 != a.CloseReceiptSHA256 || ev.WriterID != a.PreHead.WriterID || ev.WriterGeneration != a.PreHead.WriterGeneration {
		return false
	}
	pre, ok := tpHistoricalCombinedV1(r.ActionCombinedPre, a.PreHead, a.ConditionalSequenceBefore)
	postHead := a.PreHead
	postHead.SourceSequence, postHead.BookSequence, postHead.SourceSHA256, postHead.BookSHA256 = a.ActualPostSourceSequence, a.ActualPostBookSequence, a.ActualPostSourceSHA256, a.ActualPostBookSHA256
	post, pok := tpHistoricalCombinedV1(r.ActionCombinedPost, postHead, a.ConditionalSequenceAfter)
	if !ok || !pok {
		return false
	}
	old, found := tpCombinedRowV1{}, false
	for _, x := range pre.Orders {
		if x.ID == a.WinningOrderID {
			old = x
			found = true
			break
		}
	}
	if !found || old.Kind != "REDUCE_ONLY_PROTECTION" || old.GroupRef != p.GroupRef || old.LotID != p.LotID || old.OrderVersion != a.GroupVersionBefore || old.LotVersion != s.PositionVersion || old.PriceRaw != g.TakeProfitRaw || old.RemainingRaw != s.ProtectedRemainingRaw || old.OwnerID != p.OwnerID || old.Side == g.PositionSide || old.CreatedNS != n.CreatedNS {
		return false
	}
	var best tpCombinedRowV1
	for _, x := range pre.Orders {
		if x.Side == g.PositionSide {
			continue
		}
		if (g.PositionSide == "LONG" && x.PriceRaw > other.LimitRaw) || (g.PositionSide == "SHORT" && x.PriceRaw < other.LimitRaw) {
			continue
		}
		if best.ID == "" || (g.PositionSide == "LONG" && x.PriceRaw < best.PriceRaw) || (g.PositionSide == "SHORT" && x.PriceRaw > best.PriceRaw) {
			best = x
		}
	}
	if best.ID != old.ID {
		return false
	}
	im, ok := readOwnerModeNativeImagesInScopeV3(postHead.ReleaseRef, postHead.Symbol, postHead.WriterID, postHead.ReleaseEpoch, postHead.WriterGeneration, ownerModeRecoveryReadV3{PlanSHA256: a.ClosePlanSHA256, OutcomeSHA256: a.CloseReceiptSHA256, PostSourceSequence: a.ActualPostSourceSequence, PostBookSequence: a.ActualPostBookSequence, PostSourceSHA256: a.ActualPostSourceSHA256, PostBookSHA256: a.ActualPostBookSHA256}, r.ClosePostBookOriginal, r.ClosePostSourceOriginal, ownerModeStockScopeV3, true)
	if !ok || !matchAtomicV3ExitImage(plan, receipt, ownerModeRecoveryReadV3{PlanSHA256: a.ClosePlanSHA256, OutcomeSHA256: a.CloseReceiptSHA256}, im) {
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
	unrelated := map[string]tpCombinedRowV1{}
	for _, x := range pre.Orders {
		if x.Kind == "REDUCE_ONLY_PROTECTION" && x.ID != old.ID {
			unrelated[x.ID] = x
		}
	}
	ordinary := 0
	for _, x := range post.Orders {
		if x.Kind == "ORDINARY_OPEN" {
			o, ok := im.orders[x.ID]
			if !ok || o.Account != x.OwnerID || o.Side != x.Side || o.PriceRaw != x.PriceRaw || o.RemainingRaw != x.RemainingRaw || o.CreatedNS != x.CreatedNS || o.Version != x.OrderVersion {
				return false
			}
			ordinary++
		} else if x.ID != old.ID {
			if prev, ok := unrelated[x.ID]; !ok || x != prev {
				return false
			}
			delete(unrelated, x.ID)
		}
	}
	if ordinary != len(im.orders) || len(unrelated) != 0 {
		return false
	}
	found = false
	for _, x := range post.Orders {
		if x.ID == old.ID {
			if a.ProtectedRemainingRaw == 0 || x.OrderVersion != a.GroupVersionAfter || x.RemainingRaw != a.ProtectedRemainingRaw || x.LotVersion != s.PositionVersion+1 || x.OwnerID != old.OwnerID || x.GroupRef != old.GroupRef || x.LotID != old.LotID || x.Side != old.Side || x.PriceRaw != old.PriceRaw || x.CreatedNS != old.CreatedNS {
				return false
			}
			found = true
		}
	}
	if found != (a.ProtectedRemainingRaw > 0) {
		return false
	}
	if p.Current.ConditionalSequence == a.ConditionalSequenceAfter {
		if r.CurrentGroupVersion != a.GroupVersionAfter || r.CurrentTPState != a.TakeProfitStateAfter || r.CurrentSLState != a.StopLossStateAfter || r.CurrentProtectedRemaining != a.ProtectedRemainingRaw || r.CurrentGroupLotRemaining != a.PositionQtyAfterRaw {
			return false
		}
		expectedLotVersion := s.PositionVersion
		if a.PositionQtyAfterRaw > 0 {
			expectedLotVersion++
		}
		if r.CurrentGroupLotVersion != expectedLotVersion {
			return false
		}
		if p.Current.Head.SourceSequence == a.ActualPostSourceSequence && p.Current.Head.BookSequence == a.ActualPostBookSequence {
			if p.Current.CombinedBookSHA256 != a.CombinedPostSHA256 {
				return false
			}
			c, ok := im.cust[p.OwnerID]
			if !ok || r.CurrentCustodyRef != c.CustodyRef || r.CurrentCustodyVersion != c.Version || hex.EncodeToString(r.CurrentCustodyDigest) != c.CustodySHA256 || r.CurrentActualLotQty != a.PositionQtyAfterRaw || (a.PositionQtyAfterRaw > 0 && (!r.CurrentLotPresent || *r.CurrentActualLotVersion != expectedLotVersion)) {
				return false
			}
		}
	}
	if p.Current.Head.SourceSequence == a.ActualPostSourceSequence && p.Current.Head.BookSequence == a.ActualPostBookSequence && (p.Current.Head.SourceSHA256 != a.ActualPostSourceSHA256 || p.Current.Head.BookSHA256 != a.ActualPostBookSHA256) {
		return false
	}
	return true
}
func DecodeConditionalTPOriginalReadbackV1(raw []byte, p ConditionalTPOriginalPinV1, now int64) (ConditionalTPOriginalReadbackV1, error) {
	var r ConditionalTPOriginalReadbackV1
	if len(raw) == 0 || len(raw) > ConditionalTPOriginalMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &r, ConditionalTPOriginalMaxV1) || !checkConditionalTPOriginalV1(r, p, now) {
		return ConditionalTPOriginalReadbackV1{}, ErrConditionalTPOriginalV1
	}
	return r, nil
}
func EncodeConditionalTPOriginalReadbackV1(r ConditionalTPOriginalReadbackV1, p ConditionalTPOriginalPinV1, now int64) ([]byte, error) {
	if !tpOriginalBytesBoundV1(r) {
		return nil, ErrConditionalTPOriginalV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > ConditionalTPOriginalMaxV1 {
		return nil, ErrConditionalTPOriginalV1
	}
	if _, e = DecodeConditionalTPOriginalReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
