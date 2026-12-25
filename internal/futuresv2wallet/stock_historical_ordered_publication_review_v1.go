package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

const HistoricalStockOrderedReviewRoleV1 = "bitdx_futures_v2_historical_release_publication_reader"
const HistoricalStockOrderedReviewKindV1 = "HISTORICAL_STOCK_ORDERED_ORIGINAL_REVIEW"
const HistoricalStockOrderedReviewMaxV1 = 10 << 20

var ErrHistoricalStockOrderedReviewV1 = errors.New("invalid historical stock ordered original review")

type HistoricalStockOrderedHeadV1 struct {
	SourceWriterID         string `json:"sourceWriterId"`
	SourceWriterGeneration int64  `json:"sourceWriterGeneration"`
	SourceSequence         int64  `json:"sourceSequence"`
	BookSequence           int64  `json:"bookSequence"`
	SourceSHA256           string `json:"sourceSha256"`
	BookSHA256             string `json:"bookSha256"`
	OutboxSequence         int64  `json:"outboxSequence"`
}

// All fields must come from independent current authority/approved native
// cursor evidence; none may be derived from the response just read. The
// admission's signature bytes are pinned by the independently approved
// source, not verified using an invented signing domain. CurrentProof uses
// the already existing independently signed historical checkpoint domain.
// This is review correspondence, not publication/ACK or original commit-time
// certification. Native same-XID facts require the separately trusted reader.
type HistoricalStockOrderedReviewPinV1 struct {
	Original                                                                                   HistoricalReleasePinV1
	Head                                                                                       HistoricalStockOrderedHeadV1
	GrantSHA256, Destination                                                                   string
	PreviousDispatch, NextDispatch                                                             int64
	PreviousEventSHA256, PrefixSHA256                                                          string
	OrdinaryGrantEpoch                                                                         int64 // zero denotes no ordinary prefix
	OrdinaryGrantSHA256                                                                        string
	ApprovalRef, ApprovalSHA256, ApprovalSignerRef, ApprovalKeySHA256, ApprovalSignatureSHA256 string
	CurrentCheckpointRef                                                                       string
	OriginalIndependentAdmissionRef                                                            string
	OriginalApprovedUntilUnix, ExpiresUnix, CurrentCheckpointExpiresUnix                       int64
}
type HistoricalStockOrderedCurrentProofV1 struct {
	Original, ReleaseSignature, CheckpointSignature []byte
}
type historicalStockOrderedApprovalV1 struct {
	Version             int                          `json:"version"`
	Kind                string                       `json:"kind"`
	ApprovalRef         string                       `json:"approvalRef"`
	Lane                string                       `json:"lane"`
	ReleaseRef          string                       `json:"releaseRef"`
	ReleaseEpoch        int64                        `json:"releaseEpoch"`
	Symbol              string                       `json:"symbol"`
	AuthorityRef        string                       `json:"authorityRef"`
	AuthoritySHA256     string                       `json:"authoritySha256"`
	WriterID            string                       `json:"writerId"`
	WriterGeneration    int64                        `json:"writerGeneration"`
	LeaseSHA256         string                       `json:"leaseSha256"`
	GrantSHA256         string                       `json:"grantSha256"`
	Destination         string                       `json:"destination"`
	PreviousDispatch    int64                        `json:"previousDispatch"`
	PreviousEventSHA256 string                       `json:"previousEventSha256"`
	PrefixSHA256        string                       `json:"prefixSha256"`
	NextDispatch        int64                        `json:"nextDispatch"`
	OrdinaryGrantEpoch  *int64                       `json:"ordinaryGrantEpoch"`
	OrdinaryGrantSHA256 string                       `json:"ordinaryGrantSha256"`
	Head                HistoricalStockOrderedHeadV1 `json:"head"`
	ReaderRole          string                       `json:"readerRole"`
	ApprovedUntilUnix   int64                        `json:"approvedUntilUnix"`
}
type HistoricalStockOrderedReviewV1 struct {
	Version                         int                          `json:"version"`
	Kind                            string                       `json:"kind"`
	Lane                            string                       `json:"lane"`
	ReleaseRef                      string                       `json:"releaseRef"`
	ReleaseEpoch                    int64                        `json:"releaseEpoch"`
	Symbol                          string                       `json:"symbol"`
	AuthorityRef                    string                       `json:"authorityRef"`
	AuthoritySHA256                 string                       `json:"authoritySha256"`
	WriterID                        string                       `json:"writerId"`
	WriterGeneration                int64                        `json:"writerGeneration"`
	LeaseSHA256                     string                       `json:"leaseSha256"`
	GrantSHA256                     string                       `json:"grantSha256"`
	Destination                     string                       `json:"destination"`
	CurrentHead                     HistoricalStockOrderedHeadV1 `json:"currentHead"`
	PreviousDispatch                int64                        `json:"previousDispatch"`
	PreviousEventOriginal           []byte                       `json:"previousEventOriginal"`
	PrefixOriginal                  []byte                       `json:"prefixOriginal"`
	DispatchNo                      int64                        `json:"dispatchNo"`
	ActionRef                       string                       `json:"actionRef"`
	EffectID                        string                       `json:"effectId"`
	NativeTxID                      string                       `json:"nativeTxID"`
	ApprovalOriginal                []byte                       `json:"approvalOriginal"`
	ApprovalSignerRef               string                       `json:"approvalSignerRef"`
	ApprovalKeySHA256               string                       `json:"approvalKeySha256"`
	ApprovalSignature               []byte                       `json:"approvalSignature"`
	PlanOriginal                    []byte                       `json:"planOriginal"`
	ReceiptOriginal                 []byte                       `json:"receiptOriginal"`
	EventOriginal                   []byte                       `json:"eventOriginal"`
	OwnerSignerRef                  string                       `json:"ownerSignerRef"`
	OwnerKeySHA256                  string                       `json:"ownerKeySha256"`
	OwnerSignature                  []byte                       `json:"ownerSignature"`
	ReleaseSignerRef                string                       `json:"releaseSignerRef"`
	ReleaseKeySHA256                string                       `json:"releaseKeySha256"`
	ReleaseSignature                []byte                       `json:"releaseSignature"`
	CheckpointSignerRef             string                       `json:"checkpointSignerRef"`
	CheckpointKeySHA256             string                       `json:"checkpointKeySha256"`
	CheckpointSignature             []byte                       `json:"checkpointSignature"`
	OriginalIndependentAdmissionRef string                       `json:"originalIndependentAdmissionRef"`
	OriginalApprovedUntilUnix       int64                        `json:"originalApprovedUntilUnix"`
	PreSourceSequence               int64                        `json:"preSourceSequence"`
	PreBookSequence                 int64                        `json:"preBookSequence"`
	PreSourceSHA256                 string                       `json:"preSourceSha256"`
	PreBookSHA256                   string                       `json:"preBookSha256"`
	PostSourceSequence              int64                        `json:"postSourceSequence"`
	PostBookSequence                int64                        `json:"postBookSequence"`
	PostSourceOriginal              []byte                       `json:"postSourceOriginal"`
	PostBookOriginal                []byte                       `json:"postBookOriginal"`
	CurrentSourceOriginal           []byte                       `json:"currentSourceOriginal"`
	CurrentBookOriginal             []byte                       `json:"currentBookOriginal"`
}
type historicalStockPrefixV1 struct {
	DispatchNo   int64  `json:"dispatchNo"`
	Actor        string `json:"actor"`
	Destination  string `json:"destination"`
	AuthorityRef string `json:"authorityRef"`
	GrantEpoch   *int64 `json:"grantEpoch"`
	GrantSHA256  string `json:"grantSha256"`
	PlanSHA256   string `json:"planSha256"`
	EventSHA256  string `json:"eventSha256"`
	NativeTxID   string `json:"nativeTxID"`
}
type historicalStockEventV1 struct {
	Version       int    `json:"version"`
	Kind          string `json:"kind"`
	Lane          string `json:"lane"`
	ReleaseRef    string `json:"releaseRef"`
	ReleaseEpoch  int64  `json:"releaseEpoch"`
	Symbol        string `json:"symbol"`
	ActionRef     string `json:"actionRef"`
	EffectID      string `json:"effectId"`
	PlanSHA256    string `json:"planSha256"`
	ReceiptSHA256 string `json:"receiptSha256"`
	DispatchNo    int64  `json:"dispatchNo"`
	Destination   string `json:"destination"`
}

func historicReviewTxV1(s string) bool {
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n > 0 && strconv.FormatUint(n, 10) == s
}
func historicReviewPinV1(p HistoricalStockOrderedReviewPinV1) (HistoricalStockOrderedReviewPinV1, bool) {
	o, h := p.Original, p.Head
	if o.Lane != "STOCK_ZERO_V3" || !ownerModeStockV3(o.Symbol) || o.ReleaseEpoch < 1 || o.WriterGeneration < 1 || h.SourceWriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 ||
		h.OutboxSequence < p.NextDispatch || h.OutboxSequence > 2048 || p.PreviousDispatch < 0 || p.PreviousDispatch >= 2048 || p.NextDispatch != p.PreviousDispatch+1 ||
		p.ExpiresUnix < 1 || p.ExpiresUnix > 999999999999 || p.CurrentCheckpointExpiresUnix < p.ExpiresUnix || p.CurrentCheckpointExpiresUnix > 999999999999 || p.OriginalApprovedUntilUnix < 1 || p.OriginalApprovedUntilUnix > 999999999999 || p.CurrentCheckpointRef == o.CheckpointRef || o.LatestExpiryUnix < 1 || o.LatestExpiryUnix > p.OriginalApprovedUntilUnix ||
		!ownerModeIDsV3(o.OwnerID, o.OwnerSignerRef, o.ReleaseSignerRef, o.CheckpointSignerRef, o.ReleaseRef, o.Symbol, o.AuthorityRef, o.WriterID, o.CheckpointRef, h.SourceWriterID, p.Destination, p.ApprovalRef, p.ApprovalSignerRef, p.CurrentCheckpointRef, p.OriginalIndependentAdmissionRef) ||
		!ownerModeDigestsV3(o.AuthoritySHA256, o.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.GrantSHA256, p.PrefixSHA256, p.ApprovalSHA256, p.ApprovalKeySHA256, p.ApprovalSignatureSHA256) ||
		(p.PreviousDispatch == 0 && p.PreviousEventSHA256 != "") || (p.PreviousDispatch > 0 && !ownerModeDigestsV3(p.PreviousEventSHA256)) ||
		p.OrdinaryGrantEpoch < 0 || (p.OrdinaryGrantEpoch == 0 && p.OrdinaryGrantSHA256 != "") || (p.OrdinaryGrantEpoch > 0 && !ownerModeDigestsV3(p.OrdinaryGrantSHA256)) ||
		len(o.Owner) != 32 || len(o.Release) != 32 || len(o.Checkpoint) != 32 {
		return HistoricalStockOrderedReviewPinV1{}, false
	}
	o.Owner, o.Release, o.Checkpoint = bytes.Clone(o.Owner), bytes.Clone(o.Release), bytes.Clone(o.Checkpoint)
	refs := []string{o.OwnerSignerRef, o.ReleaseSignerRef, o.CheckpointSignerRef}
	keys := [][]byte{o.Owner, o.Release, o.Checkpoint}
	for j, k := range keys {
		if bytes.Equal(k, make([]byte, 32)) || refs[j] == p.ApprovalSignerRef || ownerModeDigestV3(k) == p.ApprovalKeySHA256 {
			return HistoricalStockOrderedReviewPinV1{}, false
		}
		for l := 0; l < j; l++ {
			if refs[l] == refs[j] || bytes.Equal(keys[l], k) {
				return HistoricalStockOrderedReviewPinV1{}, false
			}
		}
	}
	p.Original = o
	return p, true
}
func historicReviewApprovalV1(r HistoricalStockOrderedReviewV1, p HistoricalStockOrderedReviewPinV1) bool {
	var a historicalStockOrderedApprovalV1
	o := p.Original
	if !rnDecodeV1(r.ApprovalOriginal, &a, 8192) || r.ApprovalSignerRef != p.ApprovalSignerRef || r.ApprovalKeySHA256 != p.ApprovalKeySHA256 || len(r.ApprovalSignature) != 64 ||
		ownerModeDigestV3(r.ApprovalOriginal) != p.ApprovalSHA256 || ownerModeDigestV3(r.ApprovalSignature) != p.ApprovalSignatureSHA256 {
		return false
	}
	if p.OrdinaryGrantEpoch == 0 {
		if a.OrdinaryGrantEpoch != nil {
			return false
		}
	} else if a.OrdinaryGrantEpoch == nil || *a.OrdinaryGrantEpoch != p.OrdinaryGrantEpoch {
		return false
	}
	// Pointer identity is not semantic equality; check its exact value above.
	a.OrdinaryGrantEpoch = nil
	return a == (historicalStockOrderedApprovalV1{1, HistoricalStockOrderedReviewKindV1, p.ApprovalRef, o.Lane, o.ReleaseRef, o.ReleaseEpoch, o.Symbol, o.AuthorityRef, o.AuthoritySHA256, o.WriterID, o.WriterGeneration, o.LeaseSHA256, p.GrantSHA256, p.Destination, p.PreviousDispatch, p.PreviousEventSHA256, p.PrefixSHA256, p.NextDispatch, nil, p.OrdinaryGrantSHA256, p.Head, HistoricalStockOrderedReviewRoleV1, p.ExpiresUnix})
}
func historicReviewPreviousV1(r HistoricalStockOrderedReviewV1, row historicalStockPrefixV1, p HistoricalStockOrderedReviewPinV1) bool {
	o := p.Original
	h := p.Head
	if len(r.PreviousEventOriginal) == 0 || len(r.PreviousEventOriginal) > 16384 || ownerModeDigestV3(r.PreviousEventOriginal) != row.EventSHA256 {
		return false
	}
	switch row.Actor {
	case "HISTORICAL_RELEASE_ONLY":
		var e historicalStockEventV1
		return rnDecodeV1(r.PreviousEventOriginal, &e, 16384) && e.Version == 1 && e.Kind == "HISTORICAL_RELEASE_ONLY_CANCEL" && e.Lane == o.Lane && e.ReleaseRef == o.ReleaseRef && e.ReleaseEpoch == o.ReleaseEpoch && e.Symbol == o.Symbol && e.Destination == row.Destination && e.PlanSHA256 == row.PlanSHA256 && e.DispatchNo == row.DispatchNo && ownerModeIDsV3(e.ActionRef, e.EffectID) && ownerModeDigestsV3(e.ReceiptSHA256)
	case "EXIT_UNEQUAL_PAIRED":
		var e stockUnequalNativeEventV1
		return rnDecodeV1(r.PreviousEventOriginal, &e, 16384) && e.Version == 1 && e.Type == StockUnequalPairedTypeV1 && e.Kind == "unequal-paired-outcome" && e.ReleaseRef == o.ReleaseRef && e.ReleaseEpoch == o.ReleaseEpoch && e.Symbol == o.Symbol && e.Destination == row.Destination && e.PlanSHA256 == row.PlanSHA256 && e.NativeTxID == row.NativeTxID && ownerModeIDsV3(e.WriterID) && e.WriterGeneration > 0 && e.WriterGeneration <= h.SourceWriterGeneration && (e.WriterGeneration < h.SourceWriterGeneration || e.WriterID == h.SourceWriterID) && ownerModeDigestsV3(e.OutcomeSHA256)
	default:
		var e stockUnionOldEventV1
		kind := "owner-exit-outcome"
		if row.Actor == "OPEN_OWNER" || row.Actor == "OPEN_BOT" {
			kind = "owner-mode-outcome"
		}
		return rnDecodeV1(r.PreviousEventOriginal, &e, 16384) && e.Version == 3 && e.Kind == kind && e.ReleaseRef == o.ReleaseRef && e.ReleaseEpoch == o.ReleaseEpoch && e.Symbol == o.Symbol && e.Destination == row.Destination && e.PlanSHA256 == row.PlanSHA256 && ownerModeIDsV3(e.WriterID) && e.WriterGeneration > 0 && e.WriterGeneration <= h.SourceWriterGeneration && (e.WriterGeneration < h.SourceWriterGeneration || e.WriterID == h.SourceWriterID) && ownerModeDigestsV3(e.OutcomeSHA256)
	}
}
func historicReviewPrefixV1(r HistoricalStockOrderedReviewV1, p HistoricalStockOrderedReviewPinV1, post, current ownerModeRecoverySourceImageV3) bool {
	if len(r.PrefixOriginal) == 0 || len(r.PrefixOriginal) > 2<<20 || ownerModeDigestV3(r.PrefixOriginal) != p.PrefixSHA256 {
		return false
	}
	var prefix []historicalStockPrefixV1
	if !rnDecodeV1(r.PrefixOriginal, &prefix, 2<<20) || prefix == nil || int64(len(prefix)) != p.PreviousDispatch {
		return false
	}
	hasOrdinary, seenHistorical := false, false
	ordinaryDestination := ""
	for j, v := range prefix {
		if v.DispatchNo != int64(j)+1 || !historicReviewTxV1(v.NativeTxID) || !ownerModeIDsV3(v.Destination) || !ownerModeDigestsV3(v.GrantSHA256, v.PlanSHA256, v.EventSHA256) {
			return false
		}
		switch v.Actor {
		case "HISTORICAL_RELEASE_ONLY":
			if v.AuthorityRef != p.Original.AuthorityRef || v.GrantEpoch != nil || v.GrantSHA256 != p.GrantSHA256 || v.Destination != p.Destination {
				return false
			}
			seenHistorical = true
		case "OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL", "EXIT_UNEQUAL_PAIRED":
			if seenHistorical || v.AuthorityRef != "" || v.GrantEpoch == nil || *v.GrantEpoch != p.OrdinaryGrantEpoch || p.OrdinaryGrantEpoch < 1 || v.GrantSHA256 != p.OrdinaryGrantSHA256 {
				return false
			}
			if hasOrdinary && v.Destination != ordinaryDestination {
				return false
			}
			hasOrdinary = true
			ordinaryDestination = v.Destination
		default:
			return false
		}
		var a, b ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(post.Outbox[j], &a, "planSha256", "eventSha256") || !ownerModeReadObjectV3(current.Outbox[j], &b, "planSha256", "eventSha256") || a != b || a.PlanSHA256 != v.PlanSHA256 || a.EventSHA256 != v.EventSHA256 {
			return false
		}
	}
	if hasOrdinary != (p.OrdinaryGrantEpoch > 0) {
		return false
	}
	if p.PreviousDispatch == 0 {
		return len(r.PreviousEventOriginal) == 0
	}
	last := prefix[len(prefix)-1]
	return last.EventSHA256 == p.PreviousEventSHA256 && historicReviewPreviousV1(r, last, p)
}
func historicReviewImagesV1(r HistoricalStockOrderedReviewV1, p HistoricalStockOrderedReviewPinV1, pl HistoricalReleasePlanV1, rc HistoricalReleaseReceiptV1) bool {
	h := p.Head
	bsh, psh := ownerModeDigestV3(r.PostBookOriginal), ownerModeDigestV3(r.PostSourceOriginal)
	if psh == r.PreSourceSHA256 || bsh == r.PreBookSHA256 || ownerModeDigestV3(r.CurrentSourceOriginal) != h.SourceSHA256 || ownerModeDigestV3(r.CurrentBookOriginal) != h.BookSHA256 ||
		r.PostSourceSequence > h.SourceSequence || r.PostBookSequence > h.BookSequence || h.BookSequence-r.PostBookSequence > h.SourceSequence-r.PostSourceSequence ||
		(r.PostSourceSequence == h.SourceSequence && psh != h.SourceSHA256) || (r.PostBookSequence == h.BookSequence && bsh != h.BookSHA256) ||
		pl.OriginalWriterGeneration > h.SourceWriterGeneration || (pl.OriginalWriterGeneration == h.SourceWriterGeneration && pl.OriginalWriterID != h.SourceWriterID) {
		return false
	}
	ph, rh, eh := ownerModeDigestV3(r.PlanOriginal), ownerModeDigestV3(r.ReceiptOriginal), ownerModeDigestV3(r.EventOriginal)
	post, ok := readOwnerModeNativeImagesInScopeV3(pl.ReleaseRef, pl.Symbol, pl.OriginalWriterID, pl.ReleaseEpoch, pl.OriginalWriterGeneration, ownerModeRecoveryReadV3{PlanSHA256: ph, OutcomeSHA256: rh, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: bsh}, r.PostBookOriginal, r.PostSourceOriginal, ownerModeStockScopeV3, true)
	if !ok || post.actualCount != 1 || !post.events[ph] || post.orders[pl.OrderID].ID != "" || post.effects[pl.EffectID] != (ownerModeRecoveryEffectV3{pl.EffectID, ph, rh}) || post.cust[pl.OwnerID] != (ownerModeRecoveryCustodyV3{pl.OwnerID, pl.CustodyRef, rc.CustodyVersionAfter, rc.CustodySHA256After}) {
		return false
	}
	current, ok := readOwnerModeNativeImagesInScopeV3(pl.ReleaseRef, pl.Symbol, h.SourceWriterID, pl.ReleaseEpoch, h.SourceWriterGeneration, ownerModeRecoveryReadV3{PlanSHA256: ph, OutcomeSHA256: rh, PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostBookSHA256: h.BookSHA256}, r.CurrentBookOriginal, r.CurrentSourceOriginal, ownerModeStockScopeV3, true)
	if !ok || current.actualCount != 1 || !current.events[ph] || current.orders[pl.OrderID].ID != "" || current.effects[pl.EffectID] != (ownerModeRecoveryEffectV3{pl.EffectID, ph, rh}) {
		return false
	}
	var pd, cd ownerModeRecoverySourceImageV3
	if json.Unmarshal(r.PostSourceOriginal, &pd) != nil || json.Unmarshal(r.CurrentSourceOriginal, &cd) != nil || int64(len(pd.Outbox)) != r.DispatchNo || int64(len(cd.Outbox)) != h.OutboxSequence {
		return false
	}
	for j, raw := range pd.Outbox {
		var x, y ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(raw, &x, "planSha256", "eventSha256") || !ownerModeReadObjectV3(cd.Outbox[j], &y, "planSha256", "eventSha256") || x != y {
			return false
		}
		if int64(j)+1 == r.DispatchNo && (x.PlanSHA256 != ph || x.EventSHA256 != eh) {
			return false
		}
	}
	for id, v := range post.effects {
		if current.effects[id] != v {
			return false
		}
	}
	outcomes := map[string]ownerModeRecoveryOutcomeV3{}
	for _, raw := range cd.Outcomes {
		var v ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &v, "planSha256", "outcomeSha256") {
			return false
		}
		outcomes[v.PlanSHA256] = v
	}
	for _, raw := range pd.Outcomes {
		var v ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &v, "planSha256", "outcomeSha256") || outcomes[v.PlanSHA256] != v {
			return false
		}
	}
	return historicReviewPrefixV1(r, p, pd, cd)
}

// Decodes retained original/native review correspondence only. The original
// plan signatures are checked at its signed observation (no DecisionUnix is
// stored). Current checkpoint input must be independently supplied, not
// extracted from this raw reader. No method publishes, acknowledges, adopts
// a Book or creates a grant, and true commit/transport identity stays external.
func DecodeHistoricalStockOrderedReviewV1(raw []byte, p HistoricalStockOrderedReviewPinV1, cp HistoricalStockOrderedCurrentProofV1, now int64) (HistoricalStockOrderedReviewV1, error) {
	fail := func() (HistoricalStockOrderedReviewV1, error) {
		return HistoricalStockOrderedReviewV1{}, ErrHistoricalStockOrderedReviewV1
	}
	p, ok := historicReviewPinV1(p)
	if !ok || now < 1 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > HistoricalStockOrderedReviewMaxV1 {
		return fail()
	}
	raw = bytes.Clone(raw)
	o := p.Original
	h := p.Head
	cc, e := VerifyHistoricalReleaseCurrentCheckpointV1(cp.Original, cp.ReleaseSignature, cp.CheckpointSignature, HistoricalReleaseCurrentCheckpointPinV1{Lane: o.Lane, ReleaseRef: o.ReleaseRef, Symbol: o.Symbol, AuthorityRef: o.AuthorityRef, CancelWriterID: o.WriterID, CancelLeaseSHA256: o.LeaseSHA256, ReleaseEpoch: o.ReleaseEpoch, CancelWriterGeneration: o.WriterGeneration, LatestExpiryUnix: p.CurrentCheckpointExpiresUnix, Release: HistoricalReleaseSignerPinV1{Ref: o.ReleaseSignerRef, Key: o.Release}, Checkpoint: HistoricalReleaseSignerPinV1{Ref: o.CheckpointSignerRef, Key: o.Checkpoint}}, now)
	if e != nil || cc.CurrentCheckpointRef != p.CurrentCheckpointRef || cc.CurrentSourceSequence != h.SourceSequence || cc.CurrentBookSequence != h.BookSequence || cc.CurrentSourceSHA256 != h.SourceSHA256 || cc.CurrentBookSHA256 != h.BookSHA256 || cc.ExpiresUnix != p.CurrentCheckpointExpiresUnix {
		return fail()
	}
	var r HistoricalStockOrderedReviewV1
	if !rnDecodeV1(raw, &r, HistoricalStockOrderedReviewMaxV1) || r.Version != 1 || r.Kind != HistoricalStockOrderedReviewKindV1 || r.Lane != o.Lane || r.ReleaseRef != o.ReleaseRef || r.ReleaseEpoch != o.ReleaseEpoch || r.Symbol != o.Symbol || r.AuthorityRef != o.AuthorityRef || r.AuthoritySHA256 != o.AuthoritySHA256 || r.WriterID != o.WriterID || r.WriterGeneration != o.WriterGeneration || r.LeaseSHA256 != o.LeaseSHA256 || r.GrantSHA256 != p.GrantSHA256 || r.Destination != p.Destination || r.CurrentHead != h || r.PreviousDispatch != p.PreviousDispatch || r.DispatchNo != p.NextDispatch || !historicReviewTxV1(r.NativeTxID) || !ownerModeIDsV3(r.ActionRef, r.EffectID) || r.OriginalIndependentAdmissionRef != p.OriginalIndependentAdmissionRef || r.OriginalApprovedUntilUnix != p.OriginalApprovedUntilUnix {
		return fail()
	}
	for _, v := range []struct {
		raw []byte
		max int
	}{{r.PlanOriginal, 16384}, {r.ReceiptOriginal, 8192}, {r.EventOriginal, 16384}, {r.PostSourceOriginal, 2 << 20}, {r.PostBookOriginal, 512 << 10}, {r.CurrentSourceOriginal, 2 << 20}, {r.CurrentBookOriginal, 512 << 10}} {
		if len(v.raw) == 0 || len(v.raw) > v.max {
			return fail()
		}
	}
	if !historicReviewApprovalV1(r, p) || r.OwnerSignerRef != o.OwnerSignerRef || r.ReleaseSignerRef != o.ReleaseSignerRef || r.CheckpointSignerRef != o.CheckpointSignerRef || r.OwnerKeySHA256 != ownerModeDigestV3(o.Owner) || r.ReleaseKeySHA256 != ownerModeDigestV3(o.Release) || r.CheckpointKeySHA256 != ownerModeDigestV3(o.Checkpoint) {
		return fail()
	}
	pl, e := DecodeHistoricalReleasePlanV1(r.PlanOriginal)
	if e != nil || pl.ObservedUnix > now || cc.ObservedUnix < pl.ObservedUnix || pl.ActionRef != r.ActionRef || pl.EffectID != r.EffectID || pl.SourceSequence != r.PreSourceSequence || pl.BookSequence != r.PreBookSequence || pl.SourceSHA256 != r.PreSourceSHA256 || pl.BookSHA256 != r.PreBookSHA256 || r.PreSourceSequence == math.MaxInt64 || r.PreBookSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 || r.PostBookSequence != r.PreBookSequence+1 {
		return fail()
	}
	if _, e = VerifyHistoricalReleasePlanV1(r.PlanOriginal, HistoricalReleaseProofV1{r.OwnerSignature, r.ReleaseSignature, r.CheckpointSignature}, o, pl.ObservedUnix); e != nil {
		return fail()
	}
	rc, e := VerifyHistoricalReleaseReceiptV1(r.PlanOriginal, r.ReceiptOriginal)
	if e != nil {
		return fail()
	}
	var ev historicalStockEventV1
	if !rnDecodeV1(r.EventOriginal, &ev, 16384) || ev != (historicalStockEventV1{1, "HISTORICAL_RELEASE_ONLY_CANCEL", o.Lane, o.ReleaseRef, o.ReleaseEpoch, o.Symbol, pl.ActionRef, pl.EffectID, ownerModeDigestV3(r.PlanOriginal), ownerModeDigestV3(r.ReceiptOriginal), r.DispatchNo, p.Destination}) || !historicReviewImagesV1(r, p, pl, rc) {
		return fail()
	}
	return r, nil
}
