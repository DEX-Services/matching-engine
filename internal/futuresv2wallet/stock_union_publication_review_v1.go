package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
)

const StockUnionPublicationReviewPathV1 = "/internal/v3/futures/atomic/publication/review"

type StockUnionPublicationReviewRequestV1 struct {
	Symbol string `json:"symbol"`
}

const StockUnionPublicationReviewRoleV1 = "bitdx_futures_v2_atomic_union_publication_review_reader"
const StockUnionPublicationReviewMaxV1 = 8 << 20

var ErrStockUnionPublicationReviewV1 = errors.New("invalid contiguous independently scoped publication review")

// Read only: externally configured approval digest is not a new signing domain,
// publisher authority, wallet authority, or a cursor acknowledgment.
type StockUnionPublicationReviewPinV1 struct {
	Head                            ConditionalProtectionHeadV1 `json:"head"`
	GrantEpoch                      int64                       `json:"grantEpoch"`
	GrantSHA256                     string                      `json:"grantSha256"`
	Destination                     string                      `json:"destination"`
	PreviousDispatch                int64                       `json:"previousDispatch"`
	PreviousEventSHA256             string                      `json:"previousEventSha256"`
	NextDispatch                    int64                       `json:"nextDispatch"`
	CurrentCheckpointSigner         OwnerFeeSignerPinV1         `json:"currentCheckpointSigner"`
	CurrentCheckpointManifestSHA256 string                      `json:"currentCheckpointManifestSha256"`
	ReadApprovalRef                 string                      `json:"readApprovalRef"`
	ReadApprovalSHA256              string                      `json:"readApprovalSha256"`
	ReadApprovalSignerRef           string                      `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256           string                      `json:"readApprovalKeySha256"`
	ReadApprovalSignatureSHA256     string                      `json:"readApprovalSignatureSha256"`
	ExpiresUnix                     int64                       `json:"expiresUnix"`
}

func OwnStockUnionPublicationReviewPinV1(p StockUnionPublicationReviewPinV1) (StockUnionPublicationReviewPinV1, bool) {
	h := p.Head
	if !ownerModeStockV3(h.Symbol) || h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || p.GrantEpoch < 1 || p.PreviousDispatch < 0 || p.PreviousDispatch >= 2048 || p.NextDispatch != p.PreviousDispatch+1 || p.ExpiresUnix < 1 || p.ExpiresUnix > 999999999999 ||
		!ownerModeIDsV3(h.ReleaseRef, h.WriterID, h.CheckpointRef, p.Destination, p.ReadApprovalRef, p.ReadApprovalSignerRef) || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.GrantSHA256, p.CurrentCheckpointManifestSHA256, p.ReadApprovalSHA256, p.ReadApprovalKeySHA256, p.ReadApprovalSignatureSHA256) ||
		(p.PreviousDispatch == 0 && p.PreviousEventSHA256 != "") || (p.PreviousDispatch > 0 && !ownerModeDigestsV3(p.PreviousEventSHA256)) || len(p.CurrentCheckpointSigner.Key) != 32 {
		return StockUnionPublicationReviewPinV1{}, false
	}
	p.CurrentCheckpointSigner.Key = bytes.Clone(p.CurrentCheckpointSigner.Key)
	if !feeSignerPinGoodV1(p.CurrentCheckpointSigner) || p.CurrentCheckpointSigner.Ref == p.ReadApprovalSignerRef || ownerModeDigestV3(p.CurrentCheckpointSigner.Key) == p.ReadApprovalKeySHA256 {
		return StockUnionPublicationReviewPinV1{}, false
	}
	return p, true
}

type stockUnionApprovalV1 struct {
	Version             int                         `json:"version"`
	ApprovalRef         string                      `json:"approvalRef"`
	Head                ConditionalProtectionHeadV1 `json:"head"`
	GrantEpoch          int64                       `json:"grantEpoch"`
	GrantSHA256         string                      `json:"grantSha256"`
	Destination         string                      `json:"destination"`
	PreviousDispatch    int64                       `json:"previousDispatch"`
	PreviousEventSHA256 string                      `json:"previousEventSha256"`
	NextDispatch        int64                       `json:"nextDispatch"`
	ReaderRole          string                      `json:"readerRole"`
	ApprovedUntilUnix   int64                       `json:"approvedUntilUnix"`
}
type StockUnionPublicationEffectV1 struct {
	EffectID        string `json:"effectId"`
	ReceiptOriginal []byte `json:"receiptOriginal"`
}
type StockUnionPublicationReviewV1 struct {
	Version                    int                             `json:"version"`
	ReviewOnly                 bool                            `json:"reviewOnly"`
	PublicationAuthorized      bool                            `json:"publicationAuthorized"`
	Head                       ConditionalProtectionHeadV1     `json:"head"`
	GrantEpoch                 int64                           `json:"grantEpoch"`
	GrantSHA256                string                          `json:"grantSha256"`
	Destination                string                          `json:"destination"`
	PreviousDispatch           int64                           `json:"previousDispatch"`
	PreviousEventSHA256        string                          `json:"previousEventSha256"`
	PreviousEventOriginal      []byte                          `json:"previousEventOriginal"`
	PreviousActor              string                          `json:"previousActor"`
	PreviousNativeTxID         string                          `json:"previousNativeTxID"`
	DispatchNo                 int64                           `json:"dispatchNo"`
	CurrentDispatch            int64                           `json:"currentDispatch"`
	Actor                      string                          `json:"actor"`
	ItemRef                    string                          `json:"itemRef"`
	NativeTxID                 string                          `json:"nativeTxID"`
	PlanSHA256                 string                          `json:"planSha256"`
	OutcomeSHA256              string                          `json:"outcomeSha256"`
	EventSHA256                string                          `json:"eventSha256"`
	PlanOriginal               []byte                          `json:"planOriginal"`
	OutcomeOriginal            []byte                          `json:"outcomeOriginal"`
	EventOriginal              []byte                          `json:"eventOriginal"`
	Effects                    []StockUnionPublicationEffectV1 `json:"effects"`
	LongLegOriginal            []byte                          `json:"longLegOriginal"`
	ShortLegOriginal           []byte                          `json:"shortLegOriginal"`
	PreSourceSequence          int64                           `json:"preSourceSequence"`
	PreBookSequence            int64                           `json:"preBookSequence"`
	PreSourceSHA256            string                          `json:"preSourceSha256"`
	PreBookSHA256              string                          `json:"preBookSha256"`
	PostSourceSequence         int64                           `json:"postSourceSequence"`
	PostBookSequence           int64                           `json:"postBookSequence"`
	PostSourceSHA256           string                          `json:"postSourceSha256"`
	PostBookSHA256             string                          `json:"postBookSha256"`
	PostSourceOriginal         []byte                          `json:"postSourceOriginal"`
	PostBookOriginal           []byte                          `json:"postBookOriginal"`
	CurrentSourceOriginal      []byte                          `json:"currentSourceOriginal"`
	CurrentBookOriginal        []byte                          `json:"currentBookOriginal"`
	CurrentCheckpointOriginal  []byte                          `json:"currentCheckpointOriginal"`
	CurrentCheckpointSignerRef string                          `json:"currentCheckpointSignerRef"`
	CurrentCheckpointKeySHA256 string                          `json:"currentCheckpointKeySha256"`
	CurrentCheckpointSignature []byte                          `json:"currentCheckpointSignature"`
	ReadApprovalOriginal       []byte                          `json:"readApprovalOriginal"`
	ReadApprovalSignerRef      string                          `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256      string                          `json:"readApprovalKeySha256"`
	ReadApprovalSignature      []byte                          `json:"readApprovalSignature"`
}
type stockUnionOldEventV1 struct {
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

func unionPreviousPlanV1(r StockUnionPublicationReviewV1, h ConditionalProtectionHeadV1) string {
	if r.PreviousDispatch == 0 {
		return ""
	}
	if len(r.PreviousEventOriginal) == 0 || len(r.PreviousEventOriginal) > 16384 || ownerModeDigestV3(r.PreviousEventOriginal) != r.PreviousEventSHA256 {
		return ""
	}
	n, e := strconv.ParseUint(r.PreviousNativeTxID, 10, 64)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != r.PreviousNativeTxID {
		return ""
	}
	if r.PreviousActor == "EXIT_UNEQUAL_PAIRED" {
		var ev stockUnequalNativeEventV1
		if !rnDecodeV1(r.PreviousEventOriginal, &ev, 16384) || ev.Version != 1 || ev.Type != StockUnequalPairedTypeV1 || ev.Kind != "unequal-paired-outcome" || ev.NativeTxID != r.PreviousNativeTxID || ev.ReleaseRef != h.ReleaseRef || ev.ReleaseEpoch != h.ReleaseEpoch || ev.Symbol != h.Symbol || ev.Destination != r.Destination || !ownerModeIDsV3(ev.WriterID) || ev.WriterGeneration < 1 || ev.WriterGeneration > h.WriterGeneration || (ev.WriterGeneration == h.WriterGeneration && ev.WriterID != h.WriterID) || !ownerModeDigestsV3(ev.PlanSHA256, ev.OutcomeSHA256) {
			return ""
		}
		return ev.PlanSHA256
	}
	var kind string
	switch r.PreviousActor {
	case "OPEN_OWNER", "OPEN_BOT":
		kind = "owner-mode-outcome"
	case "EXIT_OWNER", "EXIT_BOT_CANCEL":
		kind = "owner-exit-outcome"
	default:
		return ""
	}
	var ev stockUnionOldEventV1
	if !rnDecodeV1(r.PreviousEventOriginal, &ev, 16384) || ev.Version != 3 || ev.Kind != kind || ev.ReleaseRef != h.ReleaseRef || ev.ReleaseEpoch != h.ReleaseEpoch || ev.Symbol != h.Symbol || ev.Destination != r.Destination || !ownerModeIDsV3(ev.WriterID) || ev.WriterGeneration < 1 || ev.WriterGeneration > h.WriterGeneration || (ev.WriterGeneration == h.WriterGeneration && ev.WriterID != h.WriterID) || !ownerModeDigestsV3(ev.PlanSHA256, ev.OutcomeSHA256) {
		return ""
	}
	return ev.PlanSHA256
}
func checkUnionImagesV1(r StockUnionPublicationReviewV1, h ConditionalProtectionHeadV1, raw, book []byte, dispatch int64) (*ownerModeRecoveryImagesV3, bool) {
	x := ownerModeRecoveryReadV3{PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: h.SourceSHA256, PostBookSHA256: h.BookSHA256}
	if ownerModeDigestV3(raw) != h.SourceSHA256 || ownerModeDigestV3(book) != h.BookSHA256 {
		return nil, false
	}
	im, ok := readOwnerModeNativeImagesInScopeV3(h.ReleaseRef, h.Symbol, h.WriterID, h.ReleaseEpoch, h.WriterGeneration, x, book, raw, ownerModeStockScopeV3, true)
	if !ok || im.actualCount != len(r.Effects) || !im.events[r.PlanSHA256] {
		return nil, false
	}
	for _, e := range r.Effects {
		got, has := im.effects[e.EffectID]
		if !has || got.PlanSHA256 != r.PlanSHA256 || got.ReceiptSHA256 != ownerModeDigestV3(e.ReceiptOriginal) {
			return nil, false
		}
	}
	var ns ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(raw, &ns, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") || int64(len(ns.Outbox)) != dispatch || r.DispatchNo > dispatch {
		return nil, false
	}
	var ev ownerModeRecoveryEventV3
	if !ownerModeReadObjectV3(ns.Outbox[r.DispatchNo-1], &ev, "planSha256", "eventSha256") || ev.PlanSHA256 != r.PlanSHA256 || ev.EventSHA256 != r.EventSHA256 {
		return nil, false
	}
	if r.PreviousDispatch > 0 {
		var prev ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(ns.Outbox[r.PreviousDispatch-1], &prev, "planSha256", "eventSha256") || prev.EventSHA256 != r.PreviousEventSHA256 || prev.PlanSHA256 != unionPreviousPlanV1(r, h) {
			return nil, false
		}
	}
	return im, true
}

// The caller may use the raw original bytes for independently authorized
// review only. It may not infer publication/dispatch permission or settlement
// authority, even when all raw native correlations pass.
func DecodeStockUnionPublicationReviewV1(raw []byte, p StockUnionPublicationReviewPinV1, now int64) (StockUnionPublicationReviewV1, error) {
	fail := func() (StockUnionPublicationReviewV1, error) {
		return StockUnionPublicationReviewV1{}, ErrStockUnionPublicationReviewV1
	}
	p, ok := OwnStockUnionPublicationReviewPinV1(p)
	h := p.Head
	if !ok || now < 1 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > StockUnionPublicationReviewMaxV1 {
		return fail()
	}
	raw = bytes.Clone(raw)
	var r StockUnionPublicationReviewV1
	if !rnDecodeV1(raw, &r, StockUnionPublicationReviewMaxV1) || r.Version != 1 || !r.ReviewOnly || r.PublicationAuthorized || r.Head != h || r.GrantEpoch != p.GrantEpoch || r.GrantSHA256 != p.GrantSHA256 || r.Destination != p.Destination || r.PreviousDispatch != p.PreviousDispatch || r.PreviousEventSHA256 != p.PreviousEventSHA256 || r.DispatchNo != p.NextDispatch || r.CurrentDispatch < r.DispatchNo || r.CurrentDispatch > 2048 || !atomicV3ExitID(r.ItemRef) || !ownerModeDigestsV3(r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256, r.PreSourceSHA256, r.PreBookSHA256, r.PostSourceSHA256, r.PostBookSHA256) {
		return fail()
	}
	if (r.PreviousDispatch == 0 && (r.PreviousEventOriginal != nil || r.PreviousActor != "" || r.PreviousNativeTxID != "")) || (r.PreviousDispatch > 0 && unionPreviousPlanV1(r, h) == "") {
		return fail()
	}
	tx, e := strconv.ParseUint(r.NativeTxID, 10, 64)
	if e != nil || tx == 0 || strconv.FormatUint(tx, 10) != r.NativeTxID {
		return fail()
	}
	for _, v := range []struct {
		raw []byte
		max int
	}{{r.PlanOriginal, 131072}, {r.OutcomeOriginal, 524288}, {r.EventOriginal, 16384}, {r.PostSourceOriginal, 2 << 20}, {r.CurrentSourceOriginal, 2 << 20}, {r.PostBookOriginal, 512 << 10}, {r.CurrentBookOriginal, 512 << 10}, {r.CurrentCheckpointOriginal, 8192}, {r.ReadApprovalOriginal, 8192}} {
		if len(v.raw) == 0 || len(v.raw) > v.max {
			return fail()
		}
	}
	if ownerModeDigestV3(r.PlanOriginal) != r.PlanSHA256 || ownerModeDigestV3(r.OutcomeOriginal) != r.OutcomeSHA256 || ownerModeDigestV3(r.EventOriginal) != r.EventSHA256 || r.CurrentCheckpointSignerRef != p.CurrentCheckpointSigner.Ref || r.CurrentCheckpointKeySHA256 != ownerModeDigestV3(p.CurrentCheckpointSigner.Key) || len(r.CurrentCheckpointSignature) != 64 || ownerModeDigestV3(r.CurrentCheckpointOriginal) != p.CurrentCheckpointManifestSHA256 || !feeVerifyV1(p.CurrentCheckpointSigner, nativeStockCheckpointDomainV1, r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature) || r.ReadApprovalSignerRef != p.ReadApprovalSignerRef || r.ReadApprovalKeySHA256 != p.ReadApprovalKeySHA256 || len(r.ReadApprovalSignature) != 64 || ownerModeDigestV3(r.ReadApprovalSignature) != p.ReadApprovalSignatureSHA256 || ownerModeDigestV3(r.ReadApprovalOriginal) != p.ReadApprovalSHA256 {
		return fail()
	}
	var cp NativePlanCheckpointV1
	if !ownerModeDecodeV3(r.CurrentCheckpointOriginal, &cp, 8192) || cp.Version != 3 || cp.Lane != "" || cp.CustodyLane != "" || cp.CheckpointRef != h.CheckpointRef || cp.ReleaseRef != h.ReleaseRef || cp.ReleaseEpoch != h.ReleaseEpoch || cp.Symbol != h.Symbol || cp.WriterID != h.WriterID || cp.WriterGeneration != h.WriterGeneration || cp.SourceSequence != h.SourceSequence || cp.BookSequence != h.BookSequence || cp.SourceSHA256 != h.SourceSHA256 || cp.BookSHA256 != h.BookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > now || cp.ExpiresUnix < p.ExpiresUnix {
		return fail()
	}
	var a stockUnionApprovalV1
	if !rnDecodeV1(r.ReadApprovalOriginal, &a, 8192) || a != (stockUnionApprovalV1{1, p.ReadApprovalRef, h, p.GrantEpoch, p.GrantSHA256, p.Destination, p.PreviousDispatch, p.PreviousEventSHA256, p.NextDispatch, StockUnionPublicationReviewRoleV1, p.ExpiresUnix}) {
		return fail()
	}
	if r.PreSourceSequence < 1 || r.PreSourceSequence == math.MaxInt64 || r.PreBookSequence < 1 || r.PreBookSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 || r.PostBookSequence < r.PreBookSequence || r.PostBookSequence > r.PreBookSequence+1 || r.PostSourceSHA256 == r.PreSourceSHA256 || (r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) || r.PostSourceSequence > h.SourceSequence || r.PostBookSequence > h.BookSequence || len(r.Effects) < 1 || len(r.Effects) > 66 {
		return fail()
	}
	effects := map[string][]byte{}
	prior := ""
	for _, e := range r.Effects {
		if !atomicV3ExitID(e.EffectID) || e.EffectID <= prior || len(e.ReceiptOriginal) == 0 || len(e.ReceiptOriginal) > 8192 {
			return fail()
		}
		effects[e.EffectID] = e.ReceiptOriginal
		prior = e.EffectID
	}
	var rel, symbol, writer, ref, kind string
	var epoch, generation, preS, preB int64
	var preSH, preBH string
	switch r.Actor {
	case "OPEN_OWNER", "OPEN_BOT":
		if r.LongLegOriginal != nil || r.ShortLegOriginal != nil {
			return fail()
		}
		pl, e := DecodeOwnerModePlanV3(r.PlanOriginal)
		if e != nil {
			return fail()
		}
		o, e := DecodeOwnerModeOutcomeV3(r.OutcomeOriginal, pl)
		if e != nil || o.Outcome != "COMMITTED" {
			return fail()
		}
		ref, rel, epoch, symbol, writer, generation, preS, preB, preSH, preBH = pl.PlanRef, pl.Intent.ReleaseRef, pl.Intent.ReleaseEpoch, pl.Intent.Symbol, pl.WriterID, pl.WriterGeneration, pl.CheckpointSequence, pl.BookSequence, pl.SourceHeadSHA256, pl.BookHeadSHA256
		kind = "owner-mode-outcome"
		n := 0
		match := func(rr *OwnerModeReceiptV3) bool {
			if rr == nil {
				return true
			}
			n++
			return bytes.Equal(effects[rr.Effect.EffectID], rr.ReceiptBytes) && ownerModeDigestV3(rr.ReceiptBytes) == rr.ReceiptSHA256
		}
		if !match(o.Reserve) || !match(o.Remainder) {
			return fail()
		}
		for j := range o.Fills {
			if !match(&o.Fills[j]) {
				return fail()
			}
		}
		if n != len(effects) {
			return fail()
		}
	case "EXIT_OWNER", "EXIT_BOT_CANCEL":
		if r.LongLegOriginal != nil || r.ShortLegOriginal != nil {
			return fail()
		}
		pl, e := DecodeAtomicV3ExitPlan(r.PlanOriginal)
		if e != nil || (r.Actor == "EXIT_BOT_CANCEL" && pl.Kind != "CANCEL") {
			return fail()
		}
		o, e := DecodeAtomicV3ExitReceipt(r.OutcomeOriginal, r.PlanOriginal)
		if e != nil || o.Status != "COMMITTED" || len(effects) != 1 || !bytes.Equal(effects[pl.EffectID], r.OutcomeOriginal) {
			return fail()
		}
		ref, rel, epoch, symbol, writer, generation, preS, preB, preSH, preBH = pl.ActionRef, pl.ReleaseRef, pl.ReleaseEpoch, pl.Symbol, pl.WriterID, pl.WriterGeneration, pl.SourceSequence, pl.BookSequence, pl.SourceSHA256, pl.BookSHA256
		kind = "owner-exit-outcome"
	case "EXIT_UNEQUAL_PAIRED":
		pl, e := DecodeStockUnequalPairedPlanV1(r.PlanOriginal)
		if e != nil {
			return fail()
		}
		o, e := DecodeStockUnequalPairedOriginalV1(r.PlanOriginal, r.OutcomeOriginal, r.LongLegOriginal, r.ShortLegOriginal)
		if e != nil || o.NativeTxID != r.NativeTxID || len(effects) != 1 || !bytes.Equal(effects[pl.EffectID], r.OutcomeOriginal) {
			return fail()
		}
		ref, rel, epoch, symbol, writer, generation, preS, preB, preSH, preBH = pl.ActionRef, pl.ReleaseRef, pl.ReleaseEpoch, pl.Symbol, pl.WriterID, pl.WriterGeneration, pl.SourceSequence, pl.BookSequence, pl.SourceSHA256, pl.BookSHA256
		kind = "unequal-paired-outcome"
	default:
		return fail()
	}
	if ref != r.ItemRef || rel != h.ReleaseRef || epoch != h.ReleaseEpoch || symbol != h.Symbol || generation > h.WriterGeneration || (generation == h.WriterGeneration && writer != h.WriterID) || preS != r.PreSourceSequence || preB != r.PreBookSequence || preSH != r.PreSourceSHA256 || preBH != r.PreBookSHA256 {
		return fail()
	}
	if r.Actor == "EXIT_UNEQUAL_PAIRED" {
		var ev stockUnequalNativeEventV1
		if !rnDecodeV1(r.EventOriginal, &ev, 16384) || ev != (stockUnequalNativeEventV1{1, StockUnequalPairedTypeV1, kind, rel, epoch, symbol, p.Destination, r.PlanSHA256, r.OutcomeSHA256, writer, generation, r.NativeTxID}) {
			return fail()
		}
	} else {
		var ev stockUnionOldEventV1
		if !rnDecodeV1(r.EventOriginal, &ev, 16384) || ev != (stockUnionOldEventV1{3, kind, rel, epoch, symbol, p.Destination, r.PlanSHA256, r.OutcomeSHA256, writer, generation}) {
			return fail()
		}
	}
	post := h
	post.WriterID, post.WriterGeneration, post.SourceSequence, post.BookSequence, post.SourceSHA256, post.BookSHA256 = writer, generation, r.PostSourceSequence, r.PostBookSequence, r.PostSourceSHA256, r.PostBookSHA256
	if (post.SourceSequence == h.SourceSequence && post.SourceSHA256 != h.SourceSHA256) || (post.BookSequence == h.BookSequence && post.BookSHA256 != h.BookSHA256) {
		return fail()
	}
	if _, ok = checkUnionImagesV1(r, post, r.PostSourceOriginal, r.PostBookOriginal, r.DispatchNo); !ok {
		return fail()
	}
	if _, ok = checkUnionImagesV1(r, h, r.CurrentSourceOriginal, r.CurrentBookOriginal, r.CurrentDispatch); !ok {
		return fail()
	}
	var postDoc, currentDoc ownerModeRecoverySourceImageV3
	if json.Unmarshal(r.PostSourceOriginal, &postDoc) != nil || json.Unmarshal(r.CurrentSourceOriginal, &currentDoc) != nil {
		return fail()
	}
	for j, raw := range postDoc.Outbox {
		var a, b ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(raw, &a, "planSha256", "eventSha256") || !ownerModeReadObjectV3(currentDoc.Outbox[j], &b, "planSha256", "eventSha256") || a != b {
			return fail()
		}
	}
	currentEffects := map[string]ownerModeRecoveryEffectV3{}
	for _, raw := range currentDoc.Effects {
		var v ownerModeRecoveryEffectV3
		if !ownerModeReadObjectV3(raw, &v, "effectId", "planSha256", "receiptSha256") {
			return fail()
		}
		currentEffects[v.EffectID] = v
	}
	for _, raw := range postDoc.Effects {
		var v ownerModeRecoveryEffectV3
		if !ownerModeReadObjectV3(raw, &v, "effectId", "planSha256", "receiptSha256") || currentEffects[v.EffectID] != v {
			return fail()
		}
	}
	currentOutcomes := map[string]ownerModeRecoveryOutcomeV3{}
	for _, raw := range currentDoc.Outcomes {
		var v ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &v, "planSha256", "outcomeSha256") {
			return fail()
		}
		currentOutcomes[v.PlanSHA256] = v
	}
	for _, raw := range postDoc.Outcomes {
		var v ownerModeRecoveryOutcomeV3
		if !ownerModeReadObjectV3(raw, &v, "planSha256", "outcomeSha256") || currentOutcomes[v.PlanSHA256] != v {
			return fail()
		}
	}
	return r, nil
}
func EncodeStockUnionPublicationReviewV1(r StockUnionPublicationReviewV1, p StockUnionPublicationReviewPinV1, now int64) ([]byte, error) {
	raw, e := json.Marshal(r)
	if e != nil {
		return nil, ErrStockUnionPublicationReviewV1
	}
	if _, e = DecodeStockUnionPublicationReviewV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
