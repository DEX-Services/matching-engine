package futuresv2wallet

import (
	"bytes"
	"strconv"
)

const (
	StockFeeBotOriginalReviewDomainV5 = "BITDX_FUTURES_STOCK_FEE_V5_BOT_ORIGINAL_REVIEW_V1\n"
	StockFeeBotOriginalReviewKindV5   = "STOCK_FEE_V5_BOT_ORIGINAL_REVIEW"
	StockFeeBotOriginalReadKindV5     = "STOCK_FEE_V5_BOT_ORIGINAL_READ"
	stockFeeBotOriginalMaxV5          = 64 << 20
)

// Exact current independent proof; it is separate from the original
// execution checkpoint, writer and lease. It never authorizes submission.
type StockFeeBotOriginalCurrentV5 struct {
	Head                      ConditionalProtectionHeadV1 `json:"head"`
	DispatchNo                int64                       `json:"dispatchNo"`
	CheckpointSignerRef       string                      `json:"checkpointSignerRef"`
	CheckpointSignerSHA256    string                      `json:"checkpointSignerSha256"`
	CheckpointSHA256          string                      `json:"checkpointSha256"`
	CheckpointSignatureSHA256 string                      `json:"checkpointSignatureSha256"`
}

// The full exact original is content-bound, not reconstructed from
// current account or fee state. Nine-head originals are actual native
// archived rows, not signatures or fabricated nine old checkpoints.
type StockFeeBotOriginalDigestsV5 struct {
	RootSHA256                    string `json:"rootSha256"`
	LaneEnrollmentSHA256          string `json:"laneEnrollmentSha256"`
	LaneEnrollmentSignatureSHA256 string `json:"laneEnrollmentSignatureSha256"`
	DispatchSHA256                string `json:"dispatchSha256"`
	CheckpointSHA256              string `json:"checkpointSha256"`
	CheckpointSignatureSHA256     string `json:"checkpointSignatureSha256"`
	GrantEvidenceSHA256           string `json:"grantEvidenceSha256"`
	BindingEvidenceSHA256         string `json:"bindingEvidenceSha256"`
	RegistryReadProofSHA256       string `json:"registryReadProofSha256"`
	RegistrySnapshotSHA256        string `json:"registrySnapshotSha256"`
	DurableChildClaimSHA256       string `json:"durableChildClaimSha256"`
	PublicationApprovalSHA256     string `json:"publicationApprovalSha256"`
	PublicationSignatureSHA256    string `json:"publicationSignatureSha256"`
	TerminalSHA256                string `json:"terminalSha256"`
	OutcomeSHA256                 string `json:"outcomeSha256"`
	EventSHA256                   string `json:"eventSha256"`
	ConservationSHA256            string `json:"conservationSha256"`
	PreSourceSHA256               string `json:"preSourceSha256"`
	PreBookSHA256                 string `json:"preBookSha256"`
	PostSourceSHA256              string `json:"postSourceSha256"`
	PostBookSHA256                string `json:"postBookSha256"`
	PreStockHeadsSHA256           string `json:"preStockHeadsSha256"`
	PostStockHeadsSHA256          string `json:"postStockHeadsSha256"`
	EconomicReaderSHA256          string `json:"economicReaderSha256"`
	NativeTxID                    string `json:"nativeTxId"`
	DecisionUnix                  int64  `json:"decisionUnix"`
	PreDispatch                   int64  `json:"preDispatch"`
	DispatchNo                    int64  `json:"dispatchNo"`
}

// This is the exact ordered original review document signed by the
// independently appointed archive reviewer, not the execution issuer.
// The transport requests only its already-pinned approval and signatures.
type StockFeeBotOriginalApprovalV5 struct {
	Version           int                          `json:"version"`
	Kind              string                       `json:"kind"`
	Lane              string                       `json:"lane"`
	CustodyLane       string                       `json:"custodyLane"`
	ActorKind         string                       `json:"actorKind"`
	ReaderRole        string                       `json:"readerRole"`
	ApprovalRef       string                       `json:"approvalRef"`
	Nonce             string                       `json:"nonce"`
	ReviewerRef       string                       `json:"reviewerRef"`
	ReviewerKeySHA256 string                       `json:"reviewerKeySha256"`
	PlanRef           string                       `json:"planRef"`
	Original          StockFeeBotOriginalDigestsV5 `json:"original"`
	Current           StockFeeBotOriginalCurrentV5 `json:"current"`
	ObservedUnix      int64                        `json:"observedUnix"`
	ExpiresUnix       int64                        `json:"expiresUnix"`
}

// Native read-only JSON result. Each raw []byte is base64 of the exact
// retained original or the separately verified actual current bytes. A
// raw result is untrusted, non-authorizing, and never itself a terminal.
type StockFeeBotOriginalReadV5 struct {
	Version                     int                    `json:"version"`
	Kind                        string                 `json:"kind"`
	Lane                        string                 `json:"lane"`
	CustodyLane                 string                 `json:"custodyLane"`
	ActorKind                   string                 `json:"actorKind"`
	ReaderRole                  string                 `json:"readerRole"`
	PlanRef                     string                 `json:"planRef"`
	Scope                       StockFeeBotOpenScopeV5 `json:"scope"`
	ApprovalOriginal            []byte                 `json:"approvalOriginal"`
	ApprovalSignature           []byte                 `json:"approvalSignature"`
	LaneEnrollmentOriginal      []byte                 `json:"laneEnrollmentOriginal"`
	LaneEnrollmentSignature     []byte                 `json:"laneEnrollmentSignature"`
	DispatchOriginal            []byte                 `json:"dispatchOriginal"`
	CheckpointOriginal          []byte                 `json:"checkpointOriginal"`
	CheckpointSignature         []byte                 `json:"checkpointSignature"`
	GrantOriginal               []byte                 `json:"grantOriginal"`
	GrantSignature              []byte                 `json:"grantSignature"`
	BindingOriginal             []byte                 `json:"bindingOriginal"`
	BindingSignature            []byte                 `json:"bindingSignature"`
	RegistryReadOriginal        []byte                 `json:"registryReadOriginal"`
	RegistryReadSignature       []byte                 `json:"registryReadSignature"`
	RegistrySnapshotOriginal    []byte                 `json:"registrySnapshotOriginal"`
	PublicationApprovalOriginal []byte                 `json:"publicationApprovalOriginal"`
	PublicationSignature        []byte                 `json:"publicationSignature"`
	PreSourceOriginal           []byte                 `json:"preSourceOriginal"`
	PreBookOriginal             []byte                 `json:"preBookOriginal"`
	PostSourceOriginal          []byte                 `json:"postSourceOriginal"`
	PostBookOriginal            []byte                 `json:"postBookOriginal"`
	PreStockHeadsOriginal       []byte                 `json:"preStockHeadsOriginal"`
	PostStockHeadsOriginal      []byte                 `json:"postStockHeadsOriginal"`
	OutcomeOriginal             []byte                 `json:"outcomeOriginal"`
	EventOriginal               []byte                 `json:"eventOriginal"`
	ConservationOriginal        []byte                 `json:"conservationOriginal"`
	TerminalOriginal            []byte                 `json:"terminalOriginal"`
	EconomicReaderOriginal      []byte                 `json:"economicReaderOriginal"`
	CurrentCheckpointOriginal   []byte                 `json:"currentCheckpointOriginal"`
	CurrentCheckpointSignature  []byte                 `json:"currentCheckpointSignature"`
	CurrentSourceOriginal       []byte                 `json:"currentSourceOriginal"`
	CurrentBookOriginal         []byte                 `json:"currentBookOriginal"`
}

type StockFeeBotOriginalApprovalPinsV5 struct {
	ApprovalRef, ApprovalSHA256 string
	Reviewer                    OwnerFeeSignerPinV1
	CurrentCheckpoint           OwnerFeeSignerPinV1
	Current                     StockFeeBotOriginalCurrentV5
	PlanRef, RootSHA256         string
	ApprovedUntilUnix           int64
}

// VerifyStockFeeBotOriginalReviewApprovalV5 authenticates the reader
// challenge only. It never proves that anything executed or grants the
// caller the old actor's capabilities.
func VerifyStockFeeBotOriginalReviewApprovalV5(p StockFeeBotOriginalApprovalPinsV5, raw, sig []byte, now int64) (StockFeeBotOriginalApprovalV5, error) {
	fail := func() (StockFeeBotOriginalApprovalV5, error) {
		return StockFeeBotOriginalApprovalV5{}, ErrOwnerModeInvalidV3
	}
	h := p.Current.Head
	for _, role := range []string{StockFeeBotNativeExecutorRoleV5, StockFeeBotOriginalReaderRoleV5, StockFeeBotPublicationRoleV5,
		"bitdx_futures_v2_wallet_authority", "bitdx_futures_v3_fee_atomic_executor", "bitdx_futures_v3_fee_exit_executor"} {
		if role == p.Reviewer.Ref || role == p.CurrentCheckpoint.Ref || role == h.WriterID {
			return fail()
		}
	}
	if !feeSignerPinGoodV1(p.Reviewer) || !feeSignerPinGoodV1(p.CurrentCheckpoint) ||
		p.Reviewer.Ref == p.CurrentCheckpoint.Ref || bytes.Equal(p.Reviewer.Key, p.CurrentCheckpoint.Key) ||
		h.WriterID == p.Reviewer.Ref || h.WriterID == p.CurrentCheckpoint.Ref ||
		!ownerModeIDsV3(p.ApprovalRef, p.PlanRef, h.ReleaseRef, h.WriterID, h.CheckpointRef) ||
		!ownerModeStockV3(h.Symbol) || h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || p.Current.DispatchNo < 1 ||
		!ownerModeDigestsV3(p.ApprovalSHA256, p.RootSHA256, h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.Current.CheckpointSHA256, p.Current.CheckpointSignatureSHA256) ||
		p.Current.CheckpointSignerRef != p.CurrentCheckpoint.Ref || p.Current.CheckpointSignerSHA256 != ownerModeDigestV3(p.CurrentCheckpoint.Key) ||
		len(raw) == 0 || len(raw) > stockFeeBotAdmissionMaxV5 || len(sig) != 64 || now < 1 || p.ApprovedUntilUnix <= now || p.ApprovedUntilUnix > 999999999999 {
		return fail()
	}
	raw, sig = bytes.Clone(raw), bytes.Clone(sig)
	var a StockFeeBotOriginalApprovalV5
	if ownerModeDigestV3(raw) != p.ApprovalSHA256 || !ownerModeDecodeV3(raw, &a, stockFeeBotAdmissionMaxV5) ||
		a.Version != 5 || a.Kind != StockFeeBotOriginalReviewKindV5 || a.Lane != OwnerFeeLaneV1 || a.CustodyLane != "STOCK_NINE" ||
		a.ActorKind != "STOCK_FEE_V5_BOT" || a.ReaderRole != StockFeeBotOriginalReaderRoleV5 || a.ApprovalRef != p.ApprovalRef ||
		a.ReviewerRef != p.Reviewer.Ref || a.ReviewerKeySHA256 != ownerModeDigestV3(p.Reviewer.Key) || a.PlanRef != p.PlanRef ||
		a.Current != p.Current || a.Original.RootSHA256 != p.RootSHA256 || !ownerModeIDsV3(a.Nonce) ||
		a.ObservedUnix < 1 || a.ObservedUnix > now || a.ExpiresUnix <= now || a.ExpiresUnix > p.ApprovedUntilUnix ||
		!feeVerifyV1(p.Reviewer, StockFeeBotOriginalReviewDomainV5, raw, sig) {
		return fail()
	}
	d := a.Original
	id, err := strconv.ParseUint(d.NativeTxID, 10, 64)
	if err != nil || id < 3 || strconv.FormatUint(id, 10) != d.NativeTxID ||
		d.DecisionUnix < 1 || d.DecisionUnix > a.ObservedUnix || d.PreDispatch < 0 || d.DispatchNo < 1 || d.PreDispatch != d.DispatchNo-1 || a.Current.DispatchNo < d.DispatchNo ||
		!ownerModeDigestsV3(d.RootSHA256, d.LaneEnrollmentSHA256, d.LaneEnrollmentSignatureSHA256, d.DispatchSHA256, d.CheckpointSHA256, d.CheckpointSignatureSHA256,
			d.GrantEvidenceSHA256, d.BindingEvidenceSHA256, d.RegistryReadProofSHA256, d.RegistrySnapshotSHA256, d.DurableChildClaimSHA256,
			d.PublicationApprovalSHA256, d.PublicationSignatureSHA256, d.TerminalSHA256, d.OutcomeSHA256, d.EventSHA256, d.ConservationSHA256,
			d.PreSourceSHA256, d.PreBookSHA256, d.PostSourceSHA256, d.PostBookSHA256, d.PreStockHeadsSHA256, d.PostStockHeadsSHA256, d.EconomicReaderSHA256) {
		return fail()
	}
	return a, nil
}
