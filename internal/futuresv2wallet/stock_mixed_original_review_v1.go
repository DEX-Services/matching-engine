package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"math"
	"math/big"
	"reflect"
	"strconv"
)

const StockMixedOriginalReviewDomainV1 = "BITDX_FUTURES_STOCK_MIXED_V3_ORIGINAL_REVIEW_APPROVAL_V1\n"

// Original reader and current checkpoint are independently provisioned. The
// historical intake pin is separately retained; no response may substitute
// keys, extend original authority or reconstruct original native preimages.
type StockMixedOriginalReviewPinsV1 struct {
	Intake         StockMixedIntakePinsV1
	Current        NativePlanPrestatePinV1
	Reviewer       OwnerFeeSignerPinV1
	ApprovalSHA256 string
}

// Original review is readback only. This is not an invocation, publication
// grant, ACK, admission token, journal release or proof of deployment.
type VerifiedStockMixedOriginalV1 struct {
	receipt []byte
	current NativePlanVerifiedPrestateV1
	expires int64
	valid   bool
}

func (v VerifiedStockMixedOriginalV1) OriginalReceipt(now int64) ([]byte, bool) {
	if !v.valid || now >= v.expires || !conditionalStockCurrentV1(v.current, now) {
		return nil, false
	}
	return bytes.Clone(v.receipt), true
}
func (v VerifiedStockMixedOriginalV1) ObservationExpiresUnix() (int64, bool) {
	return v.expires, v.valid
}

type stockMixedReviewHeadV1 struct {
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	LeaseSHA         string `json:"leaseSha256"`
	CheckpointRef    string `json:"checkpointRef"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA        string `json:"sourceSha256"`
	BookSHA          string `json:"bookSha256"`
	DispatchSequence int64  `json:"dispatchSequence"`
}
type StockMixedOriginalApprovalV1 struct {
	Version                 int                    `json:"version"`
	Kind                    string                 `json:"kind"`
	ActionRef               string                 `json:"actionRef"`
	EffectID                string                 `json:"effectId"`
	CurrentHead             stockMixedReviewHeadV1 `json:"currentHead"`
	ObservationSHA          string                 `json:"originalObservationSha256"`
	PlanSHA                 string                 `json:"originalPlanSha256"`
	ComponentSHA            string                 `json:"componentSha256"`
	ReceiptSHA              string                 `json:"receiptSha256"`
	EventSHA                string                 `json:"eventSha256"`
	MixedPublicationSHA     string                 `json:"originalMixedPublicationSha256"`
	LockedPreflightSHA      string                 `json:"lockedPreflightSha256"`
	ScopeAdvancesSHA        string                 `json:"scopeAdvancesSha256"`
	ExecutionProofRosterSHA string                 `json:"executionProofRosterSha256"`
	PoolMovementSHA         string                 `json:"poolMovementSha256"`
	OriginalGrantSHA        string                 `json:"originalGrantSha256"`
	OriginalGrantEpoch      int64                  `json:"originalGrantEpoch"`
	Destination             string                 `json:"destination"`
	PreviousDispatch        int64                  `json:"previousDispatch"`
	PreviousEventSHA        string                 `json:"previousEventSha256"`
	PrefixSHA               string                 `json:"prefixSha256"`
	DispatchNo              int64                  `json:"dispatchNo"`
	ReaderRole              string                 `json:"readerRole"`
	SignerRef               string                 `json:"signerRef"`
	ApprovedUntilUnix       int64                  `json:"approvedUntilUnix"`
}
type stockMixedOriginalReadV1 struct {
	Version                   int             `json:"version"`
	Kind                      string          `json:"kind"`
	ActionRef                 string          `json:"actionRef"`
	EffectID                  string          `json:"effectId"`
	NativeTxID                string          `json:"nativeTxID"`
	CurrentHead               json.RawMessage `json:"currentHead"`
	ScopeAdvances             json.RawMessage `json:"scopeAdvances"`
	ScopeAdvancesSHA          string          `json:"scopeAdvancesSha256"`
	ScopeAdvancesBytes        string          `json:"scopeAdvancesBytes"`
	LockedPreflightSHA        string          `json:"lockedPreflightSha256"`
	LockedPreflightBytes      string          `json:"lockedPreflightBytes"`
	ExecutionProofRosterSHA   string          `json:"executionProofRosterSha256"`
	ExecutionProofRosterBytes string          `json:"executionProofRosterBytes"`
	PoolMovementSHA           string          `json:"poolMovementSha256"`
	PoolMovementBytes         string          `json:"poolMovementBytes"`
	ReviewSignerRef           string          `json:"reviewSignerRef"`
	ReviewSignerKeySHA        string          `json:"reviewSignerKeySha256"`
	ReviewSignature           string          `json:"reviewSignature"`
	ReviewSHA                 string          `json:"reviewSha256"`
	ReviewBytes               string          `json:"reviewBytes"`
	PlanSHA                   string          `json:"planSha256"`
	PlanBytes                 string          `json:"planBytes"`
	ObservationSHA            string          `json:"observationSha256"`
	ObservationBytes          string          `json:"observationBytes"`
	ComponentSHA              string          `json:"componentSha256"`
	ComponentBytes            string          `json:"componentBytes"`
	ReceiptSHA                string          `json:"receiptSha256"`
	ReceiptBytes              string          `json:"receiptBytes"`
	EventSHA                  string          `json:"eventSha256"`
	EventBytes                string          `json:"eventBytes"`
	MixedPublicationSHA       string          `json:"originalMixedPublicationSha256"`
	MixedPublicationBytes     string          `json:"originalMixedPublicationBytes"`
	OriginalGrantEpoch        int64           `json:"originalGrantEpoch"`
	OriginalGrantSHA          string          `json:"originalGrantSha256"`
	Destination               string          `json:"destination"`
	DispatchNo                int64           `json:"dispatchNo"`
	PrefixSHA                 string          `json:"prefixSha256"`
	PrefixBytes               string          `json:"prefixBytes"`
	PreSourceSequence         int64           `json:"preSourceSequence"`
	PreBookSequence           int64           `json:"preBookSequence"`
	PreSourceSHA              string          `json:"preSourceSha256"`
	PreBookSHA                string          `json:"preBookSha256"`
	PostSourceSequence        int64           `json:"postSourceSequence"`
	PostBookSequence          int64           `json:"postBookSequence"`
	PostSourceSHA             string          `json:"postSourceSha256"`
	PostBookSHA               string          `json:"postBookSha256"`
	PostSourceBytes           string          `json:"postSourceBytes"`
	PostBookBytes             string          `json:"postBookBytes"`
	CurrentSourceBytes        string          `json:"currentSourceBytes"`
	CurrentBookBytes          string          `json:"currentBookBytes"`
	ExecutionOriginalProofs   json.RawMessage `json:"executionOriginalProofs"`
	OriginalScopeCheckpoints  json.RawMessage `json:"originalScopeCheckpoints"`
	OriginalCheckpoint        json.RawMessage `json:"originalCheckpoint"`
	CurrentCheckpoint         json.RawMessage `json:"currentCheckpoint"`
	ReadbackOnly              bool            `json:"readbackOnly"`
	OriginalGrantDigestProved bool            `json:"originalGrantDigestProved"`
	Acknowledged              bool            `json:"acknowledged"`
}
type stockMixedOriginalSignedV1 struct {
	SignerRef string `json:"signerRef"`
	KeySHA    string `json:"keySha256"`
	Bytes     string `json:"bytes"`
	Signature string `json:"signature"`
}
type stockMixedOriginalScopeCheckpointV1 struct {
	Symbol    string `json:"symbol"`
	SignerRef string `json:"signerRef"`
	KeySHA    string `json:"keySha256"`
	Bytes     string `json:"bytes"`
	Signature string `json:"signature"`
}
type stockMixedOriginalProofsV1 struct {
	Close          json.RawMessage `json:"close"`
	Absence        json.RawMessage `json:"absence"`
	Maker          json.RawMessage `json:"maker"`
	Pool           json.RawMessage `json:"pool"`
	Publication    json.RawMessage `json:"publication"`
	Plan           json.RawMessage `json:"plan"`
	InventoryBytes string          `json:"inventoryBytes"`
}
type stockMixedOriginalAdvanceV1 struct {
	Symbol                string `json:"symbol"`
	NativeTxID            string `json:"nativeTxID"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	LeaseSHA              string `json:"leaseSha256"`
	CheckpointRef         string `json:"checkpointRef"`
	CheckpointManifestSHA string `json:"checkpointManifestSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PreSourceSHA          string `json:"preSourceSha256"`
	PostSourceSHA         string `json:"postSourceSha256"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PreBookSHA            string `json:"preBookSha256"`
	PostBookSHA           string `json:"postBookSha256"`
	PreDispatchSequence   int64  `json:"preDispatchSequence"`
	PostDispatchSequence  int64  `json:"postDispatchSequence"`
}
type stockMixedOriginalPrefixV1 struct {
	DispatchNo int64  `json:"dispatchNo"`
	Lane       string `json:"lane"`
	EventSHA   string `json:"eventSha256"`
	PlanSHA    string `json:"planSha256"`
	NativeTxID string `json:"nativeTxID"`
}
type stockMixedOriginalReceiptV1 struct {
	Version      int    `json:"version"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	ActionRef    string `json:"actionRef"`
	EffectID     string `json:"effectId"`
	TradeID      string `json:"tradeId"`
	PlanSHA      string `json:"planSha256"`
	ComponentSHA string `json:"componentSha256"`
	Qty          int64  `json:"qtyRaw"`
	Price        int64  `json:"priceRaw"`
	DecisionUnix int64  `json:"decisionUnix"`
	NativeTxID   string `json:"nativeTxID"`
}
type stockMixedOriginalEventV1 struct {
	Version             int    `json:"version"`
	Kind                string `json:"kind"`
	ActionRef           string `json:"actionRef"`
	EffectID            string `json:"effectId"`
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	Symbol              string `json:"symbol"`
	PlanSHA             string `json:"planSha256"`
	ReceiptSHA          string `json:"receiptSha256"`
	GrantSHA            string `json:"grantSha256"`
	MixedPublicationSHA string `json:"mixedPublicationSha256"`
	DispatchNo          int64  `json:"dispatchNo"`
	NativeTxID          string `json:"nativeTxID"`
}

// Every DTO here is an exact flat native object (the nested ones are raw and
// independently parsed). No optional, extra, duplicate or null members.
func stockMixedReadExactV1[T any](raw []byte, out *T) bool {
	t := reflect.TypeFor[T]()
	if t.Kind() != reflect.Struct {
		return false
	}
	keys := make([]string, t.NumField())
	for i := range keys {
		keys[i] = t.Field(i).Tag.Get("json")
		if keys[i] == "" {
			return false
		}
	}
	return ownerModeReadObjectV3(raw, out, keys...)
}
func stockMixedReviewArrayV1[T any](raw []byte, max int) ([]T, bool) {
	var docs []json.RawMessage
	if json.Unmarshal(raw, &docs) != nil || docs == nil || len(docs) > max {
		return nil, false
	}
	out := make([]T, len(docs))
	for i, b := range docs {
		if !stockMixedReadExactV1(b, &out[i]) {
			return nil, false
		}
	}
	return out, true
}
func stockMixedReadHashedV1(encoded, digest string, max int) ([]byte, bool) {
	b, ok := ownerModeRecoveryB64V3(encoded, max)
	return b, ok && ownerModeValidDigestV3(digest) && ownerModeDigestV3(b) == digest
}
func stockMixedOriginalSignedRawV1(doc stockMixedOriginalSignedV1, p OwnerFeeSignerPinV1, max int) (StockMixedSignedRawV1, bool) {
	b, ok := ownerModeRecoveryB64V3(doc.Bytes, max)
	sig, sigOK := ownerModeRecoveryB64V3(doc.Signature, ed25519.SignatureSize)
	return StockMixedSignedRawV1{b, sig}, ok && sigOK && len(sig) == ed25519.SignatureSize && feeSignerPinGoodV1(p) && doc.SignerRef == p.Ref && doc.KeySHA == ownerModeDigestV3(p.Key)
}
func stockMixedOriginalSignedObjectV1(raw []byte, p OwnerFeeSignerPinV1, max int) (StockMixedSignedRawV1, bool) {
	var doc stockMixedOriginalSignedV1
	if !stockMixedReadExactV1(raw, &doc) {
		return StockMixedSignedRawV1{}, false
	}
	return stockMixedOriginalSignedRawV1(doc, p, max)
}
func stockMixedNativeXIDV1(s string) bool {
	n, e := strconv.ParseUint(s, 10, 64)
	return e == nil && n >= 3 && strconv.FormatUint(n, 10) == s
}
func stockMixedReviewHeadMatchesV1(h stockMixedReviewHeadV1, p NativePlanPrestatePinV1) bool {
	return h.ReleaseRef == p.ReleaseRef && h.ReleaseEpoch == p.ReleaseEpoch && h.Symbol == p.Symbol && h.WriterID == p.WriterID && h.WriterGeneration == p.WriterGeneration && h.LeaseSHA == p.LeaseSHA256 && h.CheckpointRef == p.CheckpointRef && h.SourceSequence == p.SourceSequence && h.BookSequence == p.BookSequence && h.SourceSHA == p.SourceSHA256 && h.BookSHA == p.BookSHA256 && h.DispatchSequence >= 1 && h.DispatchSequence <= 2048
}
func stockMixedReviewIdentitiesV1(p StockMixedOriginalReviewPinsV1) bool {
	if !feeSignerPinGoodV1(p.Reviewer) || !feeSignerPinGoodV1(OwnerFeeSignerPinV1{p.Current.CheckpointSignerRef, p.Current.CheckpointSigner}) {
		return false
	}
	review := stockMixedProofIdentityForV1(p.Reviewer)
	current := stockMixedProofIdentityForV1(OwnerFeeSignerPinV1{p.Current.CheckpointSignerRef, p.Current.CheckpointSigner})
	if stockMixedProofAliasV1(review, current) || review.ref == p.Current.WriterID || current.ref == p.Current.WriterID {
		return false
	}
	for _, key := range []OwnerFeeSignerPinV1{p.Intake.Book.CloseOwner, p.Intake.Book.ProtectionAbsenceSigner, p.Intake.Maker, p.Intake.OrdinaryPool, p.Intake.Publication, p.Intake.Plan} {
		id := stockMixedProofIdentityForV1(key)
		if stockMixedProofAliasV1(review, id) || stockMixedProofAliasV1(current, id) || id.ref == p.Current.WriterID {
			return false
		}
	}
	for _, cp := range p.Intake.ScopeCheckpoints {
		old := stockMixedProofIdentityForV1(OwnerFeeSignerPinV1{cp.CheckpointSignerRef, cp.CheckpointSigner})
		if stockMixedProofAliasV1(review, old) || review.ref == cp.WriterID || current.ref == cp.WriterID || old.ref == p.Current.WriterID {
			return false
		}
		// A continuing checkpoint role may keep its exact ref and key, but
		// a changed role/key is independently provisioned, never alias-derived.
		if stockMixedProofAliasV1(old, current) && old != current {
			return false
		}
	}
	return true
}

func stockMixedOriginalIntakeV1(p StockMixedOriginalReviewPinsV1, r stockMixedOriginalReadV1, plan, obs, roster []byte, retained []StockMixedScopeRawV1, decision int64) (NativePlanVerifiedPrestateV1, StockMixedExecutionPlanV1, StockMixedBookObservationV1, bool) {
	var zero NativePlanVerifiedPrestateV1
	var pp StockMixedExecutionPlanV1
	var oo StockMixedBookObservationV1
	if len(retained) != 9 || len(p.Intake.ScopeCheckpoints) != 9 || !ownerModeDecodeV3(plan, &pp, 16384) || !ownerModeDecodeV3(obs, &oo, 16384) {
		return zero, pp, oo, false
	}
	var proofs stockMixedOriginalProofsV1
	if !stockMixedReadExactV1(r.ExecutionOriginalProofs, &proofs) {
		return zero, pp, oo, false
	}
	inventory, ok := ownerModeRecoveryB64V3(proofs.InventoryBytes, 8192)
	if !ok {
		return zero, pp, oo, false
	}
	raw := StockMixedIntakeRawV1{Observation: obs, Inventory: inventory}
	for _, src := range []struct {
		doc []byte
		pin OwnerFeeSignerPinV1
		out *StockMixedSignedRawV1
		max int
	}{
		{proofs.Close, p.Intake.Book.CloseOwner, &raw.Close, 8192}, {proofs.Absence, p.Intake.Book.ProtectionAbsenceSigner, &raw.Absence, 8192},
		{proofs.Maker, p.Intake.Maker, &raw.Maker, 8192}, {proofs.Pool, p.Intake.OrdinaryPool, &raw.Pool, 8192},
		{proofs.Publication, p.Intake.Publication, &raw.Publication, 8192}, {proofs.Plan, p.Intake.Plan, &raw.Plan, 16384},
	} {
		v, ok := stockMixedOriginalSignedObjectV1(src.doc, src.pin, src.max)
		if !ok {
			return zero, pp, oo, false
		}
		*src.out = v
	}
	if !bytes.Equal(raw.Plan.Original, plan) || ownerModeDigestV3(raw.Publication.Original) != r.MixedPublicationSHA {
		return zero, pp, oo, false
	}
	pub, ok := stockMixedReadHashedV1(r.MixedPublicationBytes, r.MixedPublicationSHA, 8192)
	if !ok || !bytes.Equal(pub, raw.Publication.Original) {
		return zero, pp, oo, false
	}
	scoped, ok := stockMixedReviewArrayV1[stockMixedOriginalScopeCheckpointV1](r.OriginalScopeCheckpoints, 9)
	if !ok || len(scoped) != 9 {
		return zero, pp, oo, false
	}
	var target NativePlanVerifiedPrestateV1
	for i, cp := range p.Intake.ScopeCheckpoints {
		k := OwnerFeeSignerPinV1{cp.CheckpointSignerRef, cp.CheckpointSigner}
		x := scoped[i]
		signed, ok := stockMixedOriginalSignedRawV1(stockMixedOriginalSignedV1{x.SignerRef, x.KeySHA, x.Bytes, x.Signature}, k, 8192)
		if !ok || x.Symbol != cp.Symbol || !bytes.Equal(signed.Original, retained[i].CheckpointOriginal) || !bytes.Equal(signed.Signature, retained[i].CheckpointSignature) {
			return zero, pp, oo, false
		}
		raw.Scopes = append(raw.Scopes, StockMixedScopeRawV1{bytes.Clone(retained[i].ReaderOriginal), signed.Original, signed.Signature})
		if cp.Symbol == oo.Head.Symbol {
			same, ok := stockMixedOriginalSignedObjectV1(r.OriginalCheckpoint, k, 8192)
			if !ok || !bytes.Equal(same.Original, signed.Original) || !bytes.Equal(same.Signature, signed.Signature) {
				return zero, pp, oo, false
			}

		}
	}
	// Re-run the original signed intended invocation, at the original committed
	// decision, with all nine independent retained native readers.
	v, e := VerifyStockMixedIntakeV1(p.Intake, raw, decision)
	if e != nil {
		return zero, pp, oo, false
	}
	invoke, ok := v.NativeInvocation(decision)
	if !ok || !bytes.Equal(invoke.ProofRosterOriginal, roster) || invoke.ActionRef != r.ActionRef || invoke.EffectID != r.EffectID {
		return zero, pp, oo, false
	}
	for i, cp := range p.Intake.ScopeCheckpoints {
		if cp.Symbol == oo.Head.Symbol {
			target, e = VerifyNativePlanPrestateV1(cp, raw.Scopes[i].ReaderOriginal, raw.Scopes[i].CheckpointOriginal, raw.Scopes[i].CheckpointSignature, decision)
			if e != nil {
				return zero, pp, oo, false
			}
		}
	}
	return target, pp, oo, target.valid
}

func stockMixedOriginalAdvanceSetV1(r stockMixedOriginalReadV1, plan StockMixedExecutionPlanV1, raw []byte) (stockMixedOriginalAdvanceV1, bool) {
	var target stockMixedOriginalAdvanceV1
	advances, ok := stockMixedReviewArrayV1[stockMixedOriginalAdvanceV1](raw, 9)
	mirror, ok2 := stockMixedReviewArrayV1[stockMixedOriginalAdvanceV1](r.ScopeAdvances, 9)
	if !ok || !ok2 || len(advances) != 9 || len(mirror) != 9 || len(plan.ScopePreheads) != 9 {
		return target, false
	}
	for i, x := range advances {
		p := plan.ScopePreheads[i]
		if x != mirror[i] || x.Symbol != stockMixedSymbolsV1[i] || x.Symbol != p.Symbol || x.NativeTxID != r.NativeTxID ||
			x.WriterID != p.WriterID || x.WriterGeneration != p.WriterGeneration || x.LeaseSHA != p.LeaseSHA256 || x.CheckpointRef != p.CheckpointRef || x.CheckpointManifestSHA != p.CheckpointManifestSHA256 ||
			x.PreSourceSequence != p.SourceSequence || x.PreBookSequence != p.BookSequence || x.PreSourceSHA != p.SourceSHA256 || x.PreBookSHA != p.BookSHA256 || x.PreDispatchSequence != p.DispatchSequence ||
			x.PreSourceSequence == math.MaxInt64 || x.PostSourceSequence != x.PreSourceSequence+1 || x.PreBookSequence == math.MaxInt64 ||
			(x.PostBookSequence != x.PreBookSequence && x.PostBookSequence != x.PreBookSequence+1) ||
			(x.PostBookSequence == x.PreBookSequence) != (x.PreBookSHA == x.PostBookSHA) ||
			x.PreSourceSHA == x.PostSourceSHA || !ownerModeDigestsV3(x.PostSourceSHA, x.PostBookSHA) {
			return target, false
		}
		if x.Symbol == plan.Head.Symbol {
			if x.PostDispatchSequence != x.PreDispatchSequence+1 || x.PostDispatchSequence != r.DispatchNo || x.PostBookSequence != x.PreBookSequence+1 ||
				x.PreSourceSequence != r.PreSourceSequence || x.PostSourceSequence != r.PostSourceSequence || x.PreBookSequence != r.PreBookSequence || x.PostBookSequence != r.PostBookSequence ||
				x.PreSourceSHA != r.PreSourceSHA || x.PostSourceSHA != r.PostSourceSHA || x.PreBookSHA != r.PreBookSHA || x.PostBookSHA != r.PostBookSHA {
				return target, false
			}
			target = x
		} else if x.PostDispatchSequence != x.PreDispatchSequence {
			return target, false
		}
	}
	return target, target.Symbol != ""
}
func stockMixedOriginalOrderV1(source []byte) ([]ownerModeRecoveryEventV3, bool) {
	var s ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(source, &s, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") {
		return nil, false
	}
	return stockMixedReviewArrayV1[ownerModeRecoveryEventV3](mustStockMixedArrayV1(s.Outbox), 2048)
}
func mustStockMixedArrayV1(rows []json.RawMessage) []byte { b, _ := json.Marshal(rows); return b }
func stockMixedNativePrefixLaneV1(lane string) bool {
	switch lane {
	case "OPEN", "HISTORICAL_RELEASE_ONLY", "EXIT_OWNER", "EXIT_BOT_CANCEL", "EXIT_UNEQUAL_PAIRED", "EXIT_MIXED_CLOSE_OPEN":
		return true
	default:
		return false
	}
}
func stockMixedOriginalPrefixCheckV1(pre, post, current []byte, prefix []byte, r stockMixedOriginalReadV1, a StockMixedOriginalApprovalV1) bool {
	old, ok := stockMixedOriginalOrderV1(pre)
	after, ok2 := stockMixedOriginalOrderV1(post)
	now, ok3 := stockMixedOriginalOrderV1(current)
	rows, ok4 := stockMixedReviewArrayV1[stockMixedOriginalPrefixV1](prefix, 2048)
	if !ok || !ok2 || !ok3 || !ok4 || len(rows) != len(old) || int64(len(old)) != a.PreviousDispatch || len(after) != len(old)+1 || len(now) < len(after) {
		return false
	}
	for i, x := range rows {
		if x.DispatchNo != int64(i+1) || !stockMixedNativeXIDV1(x.NativeTxID) || !stockMixedNativePrefixLaneV1(x.Lane) ||
			old[i].PlanSHA256 != x.PlanSHA || old[i].EventSHA256 != x.EventSHA || old[i] != after[i] || old[i] != now[i] {
			return false
		}
	}
	last := ""
	if len(rows) > 0 {
		last = rows[len(rows)-1].EventSHA
	}
	if last != a.PreviousEventSHA {
		return false
	}
	entry := ownerModeRecoveryEventV3{r.PlanSHA, r.EventSHA}
	if after[len(old)] != entry || now[len(old)] != entry {
		return false
	}
	return true
}

func stockMixedOriginalCurrentV1(p StockMixedOriginalReviewPinsV1, r stockMixedOriginalReadV1, h stockMixedReviewHeadV1, x stockMixedOriginalAdvanceV1, now int64) (NativePlanVerifiedPrestateV1, []byte, bool) {
	var zero NativePlanVerifiedPrestateV1
	if !stockMixedReviewHeadMatchesV1(h, p.Current) || h.ReleaseRef != p.Intake.Book.Head.ReleaseRef || h.ReleaseEpoch != p.Intake.Book.Head.ReleaseEpoch || h.Symbol != x.Symbol ||
		h.SourceSequence < x.PostSourceSequence || h.BookSequence < x.PostBookSequence || h.DispatchSequence < x.PostDispatchSequence || h.WriterGeneration < x.WriterGeneration ||
		(h.SourceSequence == x.PostSourceSequence && (h.SourceSHA != x.PostSourceSHA || h.BookSequence != x.PostBookSequence || h.BookSHA != x.PostBookSHA)) ||
		(h.BookSequence == x.PostBookSequence && h.BookSHA != x.PostBookSHA) ||
		(h.WriterGeneration == x.WriterGeneration && (h.WriterID != x.WriterID || h.LeaseSHA != x.LeaseSHA)) ||
		(h.WriterGeneration > x.WriterGeneration && h.LeaseSHA == x.LeaseSHA) {
		return zero, nil, false
	}
	cp, ok := stockMixedOriginalSignedObjectV1(r.CurrentCheckpoint, OwnerFeeSignerPinV1{p.Current.CheckpointSignerRef, p.Current.CheckpointSigner}, 8192)
	source, ok2 := stockMixedReadHashedV1(r.CurrentSourceBytes, h.SourceSHA, ownerModeMaxRecoverySourceV3)
	_, ok3 := stockMixedReadHashedV1(r.CurrentBookBytes, h.BookSHA, ownerModeMaxRecoveryBookV3)
	if !ok || !ok2 || !ok3 {
		return zero, nil, false
	}
	reader, e := json.Marshal(nativePlanPrestateReadV1{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA, BookSHA256: h.BookSHA, SourceBytes: r.CurrentSourceBytes, BookBytes: r.CurrentBookBytes})
	if e != nil {
		return zero, nil, false
	}
	v, e := VerifyNativePlanPrestateV1(p.Current, reader, cp.Original, cp.Signature, now)
	count, ok := stockMixedNativeDispatchV1(reader)
	return v, source, e == nil && ok && count == h.DispatchSequence && conditionalStockCurrentV1(v, now)
}

type stockMixedOriginalPreflightV1 struct {
	Kind                  string                      `json:"kind"`
	ActionRef             string                      `json:"actionRef"`
	EffectID              string                      `json:"effectId"`
	ObservationSHA        string                      `json:"observationSha256"`
	Head                  ConditionalProtectionHeadV1 `json:"head"`
	ClosedQty             int64                       `json:"closedQtyRaw"`
	Price                 int64                       `json:"priceRaw"`
	CloserLot             string                      `json:"closerLotId"`
	CloserPnL             int64                       `json:"closerPnLRaw"`
	CloserRiskReleased    int64                       `json:"closerRiskReleasedRaw"`
	CloserFeeReleased     int64                       `json:"closerFeeReleasedRaw"`
	OpenerOrder           string                      `json:"openerOrderId"`
	OpenerPnL             int64                       `json:"openerPnLRaw"`
	OpenerEntryNotional   int64                       `json:"openerEntryNotionalRaw"`
	OpenerRiskHeld        int64                       `json:"openerRiskHeldRaw"`
	OpenerFeeHeld         int64                       `json:"openerFeeHeldRaw"`
	OpenerReserveReleased int64                       `json:"openerReserveReleasedRaw"`
	PoolBeforeSHA         string                      `json:"poolBeforeSHA256"`
	PoolOwner             string                      `json:"poolOwnerId"`
	PoolCustodyRef        string                      `json:"poolCustodyRef"`
	PoolFunded            int64                       `json:"poolFundedRaw"`
	PoolVersionBefore     int64                       `json:"poolVersionBefore"`
	PoolPrincipalBefore   int64                       `json:"poolPrincipalBeforeRaw"`
	PoolSurplusBefore     int64                       `json:"poolSurplusBeforeRaw"`
	PoolPrincipalAfter    int64                       `json:"poolPrincipalAfterRaw"`
	PoolSurplusAfter      int64                       `json:"poolSurplusAfterRaw"`
	PoolVersionAfter      int64                       `json:"poolVersionAfter"`
	NativeTxID            string                      `json:"nativeTxID"`
	Committed             bool                        `json:"committed"`
}
type stockMixedOriginalComponentV1 struct {
	Version                 int    `json:"version"`
	Kind                    string `json:"kind"`
	ActionRef               string `json:"actionRef"`
	EffectID                string `json:"effectId"`
	LockedProjectionSHA     string `json:"lockedProjectionSha256"`
	PlanSHA                 string `json:"planSha256"`
	SameXID                 string `json:"sameXid"`
	CloserLot               string `json:"closerLotId"`
	CloserLotVersion        int64  `json:"closerLotVersion"`
	OpenerOrder             string `json:"openerOrderId"`
	OpenerLot               string `json:"openerLotId"`
	OpenerOrderVersionAfter int64  `json:"openerOrderVersionAfter"`
	CloserCustodyBeforeSHA  string `json:"closerCustodyBeforeSha256"`
	CloserCustodyAfterSHA   string `json:"closerCustodyAfterSha256"`
	OpenerCustodyBeforeSHA  string `json:"openerCustodyBeforeSha256"`
	OpenerCustodyAfterSHA   string `json:"openerCustodyAfterSha256"`
	PoolBeforeSHA           string `json:"poolBeforeSha256"`
	PoolAfterSHA            string `json:"poolAfterSha256"`
	PoolOwner               string `json:"poolOwnerId"`
	PoolCustodyRef          string `json:"poolCustodyRef"`
	PoolFunded              int64  `json:"poolFundedRaw"`
	PoolVersionBefore       int64  `json:"poolVersionBefore"`
	PoolPrincipalBefore     int64  `json:"poolPrincipalBeforeRaw"`
	PoolSurplusBefore       int64  `json:"poolSurplusBeforeRaw"`
	PoolVersionAfter        int64  `json:"poolVersionAfter"`
	PoolPrincipalAfter      int64  `json:"poolPrincipalAfterRaw"`
	PoolSurplusAfter        int64  `json:"poolSurplusAfterRaw"`
	CloserPnL               int64  `json:"closerPnLRaw"`
	OpenerPnL               int64  `json:"openerPnLRaw"`
	Qty                     int64  `json:"qtyRaw"`
	Price                   int64  `json:"priceRaw"`
	CloserTotalBefore       string `json:"closerTotalBeforeRaw"`
	CloserTotalAfter        string `json:"closerTotalAfterRaw"`
	CloserHeldBefore        string `json:"closerHeldBeforeRaw"`
	CloserHeldAfter         string `json:"closerHeldAfterRaw"`
	CloserRevBefore         int64  `json:"closerRevBefore"`
	CloserRevAfter          int64  `json:"closerRevAfter"`
	OpenerTotalBefore       string `json:"openerTotalBeforeRaw"`
	OpenerTotalAfter        string `json:"openerTotalAfterRaw"`
	OpenerHeldBefore        string `json:"openerHeldBeforeRaw"`
	OpenerHeldAfter         string `json:"openerHeldAfterRaw"`
	OpenerRevBefore         int64  `json:"openerRevBefore"`
	OpenerRevAfter          int64  `json:"openerRevAfter"`
	OpenerReserveReleased   string `json:"openerReserveReleasedRaw"`
	MakerFilledBefore       int64  `json:"makerFilledBeforeRaw"`
	MakerFilledAfter        int64  `json:"makerFilledAfterRaw"`
	MakerCanceledAfter      int64  `json:"makerCanceledAfterRaw"`
	CloserRiskReleased      int64  `json:"closerRiskReleasedRaw"`
	CloserFeeReleased       int64  `json:"closerFeeReleasedRaw"`
	OpenerEntryNotional     string `json:"openerEntryNotionalRaw"`
	OpenerRiskHeld          int64  `json:"openerRiskHeldRaw"`
	OpenerFeeHeld           int64  `json:"openerFeeHeldRaw"`
	PreDispatch             int64  `json:"preDispatchSeq"`
}

func stockMixedCashV1(s string) (*big.Int, bool) { return ownerModeRecoveryIntegerV3(json.Number(s)) }
func stockMixedCashDeltaV1(before, after string, delta *big.Int) bool {
	b, ok := stockMixedCashV1(before)
	a, ok2 := stockMixedCashV1(after)
	return ok && ok2 && new(big.Int).Sub(a, b).Cmp(delta) == 0
}
func stockMixedCashSolventV1(total, held string) bool {
	t, ok := stockMixedCashV1(total)
	h, ok2 := stockMixedCashV1(held)
	return ok && ok2 && t.Cmp(h) >= 0
}
func stockMixedComponentMathV1(c stockMixedOriginalComponentV1, f stockMixedOriginalPreflightV1, o StockMixedBookObservationV1, p StockMixedExecutionPlanV1, r stockMixedOriginalReadV1) bool {
	if c.Version != 1 || c.Kind != "STOCK_MIXED_V3_COMPONENT" || f.Kind != "STOCK_MIXED_V3_LOCKED_PREFLIGHT_ONLY" || f.Committed ||
		c.ActionRef != r.ActionRef || f.ActionRef != r.ActionRef || c.EffectID != r.EffectID || f.EffectID != r.EffectID ||
		c.SameXID != r.NativeTxID || f.NativeTxID != r.NativeTxID || c.PlanSHA != r.PlanSHA || c.LockedProjectionSHA != r.LockedPreflightSHA ||
		f.ObservationSHA != r.ObservationSHA || f.Head != p.Head || c.CloserLot != o.Closer.LotID || f.CloserLot != c.CloserLot || c.CloserLotVersion != o.Closer.Version ||
		c.OpenerOrder != o.Opener.ID || f.OpenerOrder != c.OpenerOrder || c.OpenerLot != r.EffectID+":"+o.Closer.Side ||
		o.Opener.Version == math.MaxInt64 || c.OpenerOrderVersionAfter != o.Opener.Version+1 ||
		c.Qty != o.QtyRaw || f.ClosedQty != c.Qty || c.Price != o.PriceRaw || f.Price != c.Price ||
		c.CloserRiskReleased != o.Closer.RiskRaw || f.CloserRiskReleased != c.CloserRiskReleased || c.CloserFeeReleased != o.Closer.FeeRaw || f.CloserFeeReleased != c.CloserFeeReleased ||
		c.OpenerPnL != 0 || f.OpenerPnL != 0 || c.CloserPnL != f.CloserPnL || c.CloserPnL < -o.Closer.RiskRaw ||
		c.OpenerRiskHeld <= 0 || c.OpenerFeeHeld < 0 || c.OpenerRiskHeld > o.Opener.HeldRiskRaw || c.OpenerFeeHeld > o.Opener.HeldFeeRaw ||
		f.OpenerRiskHeld != c.OpenerRiskHeld || f.OpenerFeeHeld != c.OpenerFeeHeld ||
		c.CloserRevBefore != o.Closer.CustodyVersion || c.CloserRevBefore == math.MaxInt64 || c.CloserRevAfter != c.CloserRevBefore+1 ||
		c.OpenerRevBefore != o.Opener.CustodyVersion || c.OpenerRevBefore == math.MaxInt64 || c.OpenerRevAfter != c.OpenerRevBefore+1 ||
		c.CloserCustodyBeforeSHA != o.Closer.CustodySHA256 || c.OpenerCustodyBeforeSHA != o.Opener.CustodySHA256 ||
		c.CloserCustodyBeforeSHA == c.CloserCustodyAfterSHA || c.OpenerCustodyBeforeSHA == c.OpenerCustodyAfterSHA ||
		!ownerModeDigestsV3(c.CloserCustodyAfterSHA, c.OpenerCustodyAfterSHA, c.PoolBeforeSHA, c.PoolAfterSHA) ||
		c.PoolBeforeSHA != f.PoolBeforeSHA || c.MakerFilledBefore != o.Opener.FilledRaw || c.MakerFilledAfter != o.Opener.QtyRaw || c.MakerCanceledAfter != 0 || c.PreDispatch != r.DispatchNo-1 {
		return false
	}
	entry := new(big.Int).Quo(new(big.Int).Mul(big.NewInt(c.Qty), big.NewInt(c.Price)), big.NewInt(10000000000))
	if !entry.IsInt64() || entry.Sign() <= 0 || entry.Int64() != f.OpenerEntryNotional || entry.String() != c.OpenerEntryNotional {
		return false
	}
	risk := new(big.Int).Quo(new(big.Int).Add(new(big.Int).Set(entry), big.NewInt(o.Opener.Leverage-1)), big.NewInt(o.Opener.Leverage))
	if !risk.IsInt64() || risk.Int64() != c.OpenerRiskHeld {
		return false
	}
	pnl := new(big.Int).Sub(entry, big.NewInt(o.Closer.EntryNotionalRaw))
	if o.Closer.Side == "SHORT" {
		pnl.Neg(pnl)
	}
	if !pnl.IsInt64() || pnl.Int64() != c.CloserPnL {
		return false
	}
	release := new(big.Int).Add(big.NewInt(o.Opener.HeldRiskRaw-c.OpenerRiskHeld), big.NewInt(o.Opener.HeldFeeRaw-c.OpenerFeeHeld))
	if !release.IsInt64() || release.Int64() != f.OpenerReserveReleased || release.String() != c.OpenerReserveReleased {
		return false
	}
	closerReleased := new(big.Int).Neg(new(big.Int).Add(big.NewInt(c.CloserRiskReleased), big.NewInt(c.CloserFeeReleased)))
	return stockMixedCashDeltaV1(c.CloserTotalBefore, c.CloserTotalAfter, pnl) && stockMixedCashDeltaV1(c.CloserHeldBefore, c.CloserHeldAfter, closerReleased) &&
		stockMixedCashDeltaV1(c.OpenerTotalBefore, c.OpenerTotalAfter, big.NewInt(0)) && stockMixedCashDeltaV1(c.OpenerHeldBefore, c.OpenerHeldAfter, new(big.Int).Neg(release)) &&
		stockMixedCashSolventV1(c.CloserTotalBefore, c.CloserHeldBefore) && stockMixedCashSolventV1(c.CloserTotalAfter, c.CloserHeldAfter) &&
		stockMixedCashSolventV1(c.OpenerTotalBefore, c.OpenerHeldBefore) && stockMixedCashSolventV1(c.OpenerTotalAfter, c.OpenerHeldAfter)
}

func stockMixedOriginalProjectionV1(pre NativePlanVerifiedPrestateV1, post *ownerModeRecoveryImagesV3, obs StockMixedBookObservationV1, c stockMixedOriginalComponentV1, poolOwner, poolRef string, poolBeforeVersion, poolAfterVersion int64) bool {
	if post == nil || len(post.book) != len(pre.currentRows)-1 || len(post.lots) != len(pre.lots) || len(post.cust) != len(pre.custody) {
		return false
	}
	// Exact two trader revisions and independently retained separate pool.
	for owner, b := range pre.custody {
		a, ok := post.cust[owner]
		if !ok {
			return false
		}
		switch owner {
		case obs.Closer.OwnerID:
			if b.CustodyRef != obs.Closer.CustodyRef || a.CustodyRef != b.CustodyRef || b.CustodySHA256 != c.CloserCustodyBeforeSHA || a.CustodySHA256 != c.CloserCustodyAfterSHA || b.Version != c.CloserRevBefore || a.Version != c.CloserRevAfter {
				return false
			}
		case obs.Opener.Account:
			if b.CustodyRef != obs.Opener.CustodyRef || a.CustodyRef != b.CustodyRef || b.CustodySHA256 != c.OpenerCustodyBeforeSHA || a.CustodySHA256 != c.OpenerCustodyAfterSHA || b.Version != c.OpenerRevBefore || a.Version != c.OpenerRevAfter {
				return false
			}
		case poolOwner:
			if b.CustodyRef != poolRef || a.CustodyRef != poolRef || b.CustodySHA256 != c.PoolBeforeSHA || a.CustodySHA256 != c.PoolAfterSHA || b.Version != poolBeforeVersion || a.Version != poolAfterVersion {
				return false
			}
		default:
			if b != a {
				return false
			}
		}
	}
	// No unrelated order is changed except custody projection references for
	// the exact two participants. No other position is consumed or created.
	byID := make(map[string]OwnerModeRecoveryBookRowV3, len(post.book))
	for _, a := range post.book {
		byID[a.ID] = a
	}
	for _, b := range pre.currentRows {
		if b.ID == obs.Opener.ID {
			if _, ok := byID[b.ID]; ok {
				return false
			}
			continue
		}
		a, ok := byID[b.ID]
		if !ok {
			return false
		}
		if b.Account == obs.Opener.Account || b.Account == obs.Closer.OwnerID {
			m := post.cust[b.Account]
			b.CustodyVersion, b.CustodySHA256 = m.Version, m.CustodySHA256
		}
		if a != b {
			return false
		}
	}
	if _, ok := post.lots[obs.Closer.LotID]; ok {
		return false
	}
	if _, ok := pre.lots[c.OpenerLot]; ok {
		return false
	}
	for id, b := range pre.lots {
		if id == obs.Closer.LotID {
			continue
		}
		if post.lots[id] != b {
			return false
		}
	}
	a, ok := post.lots[c.OpenerLot]
	return ok && a.ID == c.OpenerLot && a.Account == obs.Opener.Account && a.Side == obs.Closer.Side && a.QtyRaw == obs.QtyRaw && a.EntryPriceRaw == obs.PriceRaw && string(a.EntryNotionalRaw) == c.OpenerEntryNotional && a.RiskRaw == c.OpenerRiskHeld && a.FeeRaw == c.OpenerFeeHeld && a.Version == 1 && a.OriginOrderID == obs.Opener.ID
}

type stockMixedOriginalPoolMovementV1 struct {
	Version             int    `json:"version"`
	Kind                string `json:"kind"`
	ActionRef           string `json:"actionRef"`
	EffectID            string `json:"effectId"`
	NativeTxID          string `json:"nativeTxID"`
	ReleaseRef          string `json:"releaseRef"`
	ReleaseEpoch        int64  `json:"releaseEpoch"`
	Symbol              string `json:"symbol"`
	ComponentSHA        string `json:"componentSha256"`
	PoolOwner           string `json:"poolOwnerId"`
	PoolCustodyRef      string `json:"poolCustodyRef"`
	PoolFunded          int64  `json:"poolFundedRaw"`
	PoolBeforeSHA       string `json:"poolBeforeSha256"`
	PoolAfterSHA        string `json:"poolAfterSha256"`
	PoolVersionBefore   int64  `json:"poolVersionBefore"`
	PoolVersionAfter    int64  `json:"poolVersionAfter"`
	PoolPrincipalBefore int64  `json:"poolPrincipalBeforeRaw"`
	PoolPrincipalAfter  int64  `json:"poolPrincipalAfterRaw"`
	PoolSurplusBefore   int64  `json:"poolSurplusBeforeRaw"`
	PoolSurplusAfter    int64  `json:"poolSurplusAfterRaw"`
	CloserPnL           int64  `json:"closerPnLRaw"`
	OpenerPnL           int64  `json:"openerPnLRaw"`
	CloserRiskReleased  int64  `json:"closerRiskReleasedRaw"`
}

func stockMixedPoolMathV1(m stockMixedOriginalPoolMovementV1) bool {
	if m.PoolFunded <= 0 || m.PoolVersionBefore < 1 || m.PoolVersionBefore == math.MaxInt64 || m.PoolPrincipalBefore < 0 || m.PoolPrincipalBefore > m.PoolFunded ||
		m.PoolPrincipalAfter < 0 || m.PoolPrincipalAfter > m.PoolFunded || m.PoolSurplusBefore < 0 || m.PoolSurplusAfter < 0 ||
		(m.PoolSurplusBefore != 0 && m.PoolPrincipalBefore != m.PoolFunded) ||
		(m.PoolSurplusAfter != 0 && m.PoolPrincipalAfter != m.PoolFunded) || m.CloserRiskReleased <= 0 ||
		m.CloserPnL < -m.CloserRiskReleased || m.OpenerPnL != 0 {
		return false
	}
	before := new(big.Int).Add(big.NewInt(m.PoolPrincipalBefore), big.NewInt(m.PoolSurplusBefore))
	after := new(big.Int).Add(big.NewInt(m.PoolPrincipalAfter), big.NewInt(m.PoolSurplusAfter))
	if !before.IsInt64() || !after.IsInt64() {
		return false
	}
	if m.CloserPnL == 0 {
		return m.PoolVersionAfter == m.PoolVersionBefore && m.PoolBeforeSHA == m.PoolAfterSHA && m.PoolPrincipalBefore == m.PoolPrincipalAfter && m.PoolSurplusBefore == m.PoolSurplusAfter
	}
	if m.PoolVersionAfter != m.PoolVersionBefore+1 || m.PoolBeforeSHA == m.PoolAfterSHA {
		return false
	}
	if new(big.Int).Sub(before, after).Cmp(big.NewInt(m.CloserPnL)) != 0 {
		return false
	}
	if m.CloserPnL > 0 {
		if before.Cmp(big.NewInt(m.CloserPnL)) < 0 {
			return false
		}
		useSurplus := min(m.PoolSurplusBefore, m.CloserPnL)
		return m.PoolSurplusAfter == m.PoolSurplusBefore-useSurplus && m.PoolPrincipalAfter == m.PoolPrincipalBefore-(m.CloserPnL-useSurplus)
	}
	// Ordinary loss is closer-funded, replenishes principal up to the
	// actual locked original funded cap, then accumulates surplus.
	gain := -m.CloserPnL
	toPrincipal := min(m.PoolFunded-m.PoolPrincipalBefore, gain)
	nextSurplus := new(big.Int).Add(big.NewInt(m.PoolSurplusBefore), big.NewInt(gain-toPrincipal))
	return m.PoolPrincipalAfter == m.PoolPrincipalBefore+toPrincipal && nextSurplus.IsInt64() && nextSurplus.Int64() == m.PoolSurplusAfter
}
func stockMixedOriginalPoolAndProjectionV1(p StockMixedOriginalReviewPinsV1, r stockMixedOriginalReadV1, a StockMixedOriginalApprovalV1, pre NativePlanVerifiedPrestateV1, post *ownerModeRecoveryImagesV3, plan StockMixedExecutionPlanV1, obs StockMixedBookObservationV1, c stockMixedOriginalComponentV1, f stockMixedOriginalPreflightV1) bool {
	raw, ok := stockMixedReadHashedV1(r.PoolMovementBytes, r.PoolMovementSHA, 8192)
	var m stockMixedOriginalPoolMovementV1
	if !ok || a.PoolMovementSHA != r.PoolMovementSHA || !stockMixedReadExactV1(raw, &m) || m.Version != 1 || m.Kind != "STOCK_MIXED_V3_ORIGINAL_POOL_MOVEMENT" ||
		m.ActionRef != r.ActionRef || m.EffectID != r.EffectID || m.NativeTxID != r.NativeTxID || m.ComponentSHA != r.ComponentSHA ||
		m.ReleaseRef != plan.Head.ReleaseRef || m.ReleaseEpoch != plan.Head.ReleaseEpoch || m.Symbol != plan.Head.Symbol || m.PoolOwner != p.Intake.PoolOwnerID || m.PoolCustodyRef != p.Intake.PoolCustodyRef ||
		m.PoolOwner == obs.Closer.OwnerID || m.PoolOwner == obs.Opener.Account || m.PoolCustodyRef == obs.Closer.CustodyRef || m.PoolCustodyRef == obs.Opener.CustodyRef ||
		m.PoolBeforeSHA != c.PoolBeforeSHA || m.PoolAfterSHA != c.PoolAfterSHA || m.PoolBeforeSHA != f.PoolBeforeSHA ||
		m.PoolOwner != c.PoolOwner || m.PoolOwner != f.PoolOwner || m.PoolCustodyRef != c.PoolCustodyRef || m.PoolCustodyRef != f.PoolCustodyRef ||
		m.PoolFunded != c.PoolFunded || m.PoolFunded != f.PoolFunded ||
		m.PoolVersionBefore != c.PoolVersionBefore || m.PoolVersionBefore != f.PoolVersionBefore || m.PoolVersionAfter != c.PoolVersionAfter || m.PoolVersionAfter != f.PoolVersionAfter ||
		m.PoolPrincipalBefore != c.PoolPrincipalBefore || m.PoolPrincipalBefore != f.PoolPrincipalBefore || m.PoolPrincipalAfter != c.PoolPrincipalAfter || m.PoolPrincipalAfter != f.PoolPrincipalAfter ||
		m.PoolSurplusBefore != c.PoolSurplusBefore || m.PoolSurplusBefore != f.PoolSurplusBefore || m.PoolSurplusAfter != c.PoolSurplusAfter || m.PoolSurplusAfter != f.PoolSurplusAfter ||
		m.CloserPnL != c.CloserPnL || m.OpenerPnL != 0 || m.CloserRiskReleased != c.CloserRiskReleased ||
		!stockMixedPoolMathV1(m) {
		return false
	}
	return stockMixedOriginalProjectionV1(pre, post, obs, c, m.PoolOwner, m.PoolCustodyRef, m.PoolVersionBefore, m.PoolVersionAfter)
}

// VerifyStockMixedOriginalV1 is the exact protected mixed original-reader
// consumer. It remains a local read verifier; it exposes no grant/ACK,
// admission, native invocation or mutation handle.
//
// retained holds the exact independently retained nine historical reader
// originals, not a reconstruction from the returned checkpoint digests.
func VerifyStockMixedOriginalV1(p StockMixedOriginalReviewPinsV1, response []byte, retained []StockMixedScopeRawV1, now int64) (VerifiedStockMixedOriginalV1, error) {
	var zero VerifiedStockMixedOriginalV1
	fail := ErrOwnerModeInvalidV3
	if len(response) < 1 || len(response) > 12<<20 || now < 1 || !ownerModeValidDigestV3(p.ApprovalSHA256) || !stockMixedReviewIdentitiesV1(p) || p.Current.Version != 3 || p.Current.Lane != NativeStockPlanLaneV1 {
		return zero, fail
	}
	// Own the raw bytes before exact nested parsing. This response cannot
	// supply configured role, signing key, historical pins or current head.
	response = bytes.Clone(response)
	var r stockMixedOriginalReadV1
	var h stockMixedReviewHeadV1
	if !stockMixedReadExactV1(response, &r) || !stockMixedReadExactV1(r.CurrentHead, &h) || r.Version != 1 || r.Kind != "STOCK_MIXED_V3_ORIGINAL_REVIEW" ||
		!r.ReadbackOnly || r.OriginalGrantDigestProved || r.Acknowledged || !stockMixedNativeXIDV1(r.NativeTxID) ||
		r.ReviewSHA != p.ApprovalSHA256 || r.ReviewSignerRef != p.Reviewer.Ref || r.ReviewSignerKeySHA != ownerModeDigestV3(p.Reviewer.Key) ||
		r.ActionRef != p.Intake.ActionRef || r.PlanSHA != p.Intake.PlanSHA256 || r.OriginalGrantEpoch != p.Intake.OriginalGrantEpoch || r.OriginalGrantSHA != p.Intake.OriginalGrantSHA256 || r.Destination != p.Intake.Destination ||
		r.DispatchNo < 1 || r.DispatchNo > 2048 || !stockMixedReviewHeadMatchesV1(h, p.Current) {
		return zero, fail
	}
	approval, ok := stockMixedReadHashedV1(r.ReviewBytes, r.ReviewSHA, 16384)
	sig, ok2 := ownerModeRecoveryB64V3(r.ReviewSignature, ed25519.SignatureSize)
	var a StockMixedOriginalApprovalV1
	if !ok || !ok2 || !feeVerifyV1(p.Reviewer, StockMixedOriginalReviewDomainV1, approval, sig) || !ownerModeDecodeV3(approval, &a, 16384) ||
		a.Version != 1 || a.Kind != "STOCK_MIXED_V3_ORIGINAL_REVIEW_APPROVAL" || a.ActionRef != r.ActionRef || a.EffectID != r.EffectID || a.CurrentHead != h ||
		a.ObservationSHA != r.ObservationSHA || a.PlanSHA != r.PlanSHA || a.ComponentSHA != r.ComponentSHA || a.ReceiptSHA != r.ReceiptSHA || a.EventSHA != r.EventSHA ||
		a.MixedPublicationSHA != r.MixedPublicationSHA || a.LockedPreflightSHA != r.LockedPreflightSHA || a.ScopeAdvancesSHA != r.ScopeAdvancesSHA || a.ExecutionProofRosterSHA != r.ExecutionProofRosterSHA ||
		a.OriginalGrantSHA != r.OriginalGrantSHA || a.OriginalGrantEpoch != r.OriginalGrantEpoch || a.Destination != r.Destination ||
		a.PreviousDispatch != r.DispatchNo-1 || a.DispatchNo != r.DispatchNo || a.PrefixSHA != r.PrefixSHA ||
		a.ReaderRole != StockMixedPublicationReaderRoleV1 || a.SignerRef != p.Reviewer.Ref ||
		a.ApprovedUntilUnix <= now || a.ApprovedUntilUnix > p.Current.ExpiresUnix {
		return zero, fail
	}
	receipt, ok := stockMixedReadHashedV1(r.ReceiptBytes, r.ReceiptSHA, 16384)
	event, ok2 := stockMixedReadHashedV1(r.EventBytes, r.EventSHA, 16384)
	plan, ok3 := stockMixedReadHashedV1(r.PlanBytes, r.PlanSHA, 16384)
	obs, ok4 := stockMixedReadHashedV1(r.ObservationBytes, r.ObservationSHA, 16384)
	roster, ok5 := stockMixedReadHashedV1(r.ExecutionProofRosterBytes, r.ExecutionProofRosterSHA, 8192)
	comp, ok6 := stockMixedReadHashedV1(r.ComponentBytes, r.ComponentSHA, 16384)
	locked, ok7 := stockMixedReadHashedV1(r.LockedPreflightBytes, r.LockedPreflightSHA, 16384)
	advances, ok8 := stockMixedReadHashedV1(r.ScopeAdvancesBytes, r.ScopeAdvancesSHA, 16384)
	prefix, ok9 := stockMixedReadHashedV1(r.PrefixBytes, r.PrefixSHA, 1<<20)
	if !ok || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 {
		return zero, fail
	}
	var rec stockMixedOriginalReceiptV1
	var ev stockMixedOriginalEventV1
	if !stockMixedReadExactV1(receipt, &rec) || !stockMixedReadExactV1(event, &ev) ||
		rec.Version != 1 || rec.Kind != "STOCK_MIXED_V3_RECEIPT" || rec.Status != "COMMITTED" || rec.ActionRef != r.ActionRef || rec.EffectID != r.EffectID || rec.PlanSHA != r.PlanSHA || rec.ComponentSHA != r.ComponentSHA || rec.NativeTxID != r.NativeTxID || rec.DecisionUnix < 1 || rec.DecisionUnix > now ||
		ev.Version != 1 || ev.Kind != "STOCK_MIXED_V3_OUTCOME" || ev.ActionRef != r.ActionRef || ev.EffectID != r.EffectID || ev.ReleaseRef != h.ReleaseRef || ev.ReleaseEpoch != h.ReleaseEpoch || ev.Symbol != h.Symbol ||
		ev.PlanSHA != r.PlanSHA || ev.ReceiptSHA != r.ReceiptSHA || ev.GrantSHA != r.OriginalGrantSHA || ev.MixedPublicationSHA != r.MixedPublicationSHA || ev.DispatchNo != r.DispatchNo || ev.NativeTxID != r.NativeTxID {
		return zero, fail
	}
	pre, pp, oo, ok := stockMixedOriginalIntakeV1(p, r, plan, obs, roster, retained, rec.DecisionUnix)
	if !ok || rec.Qty != oo.QtyRaw || rec.Price != oo.PriceRaw || rec.TradeID != pp.TradeID {
		return zero, fail
	}
	x, ok := stockMixedOriginalAdvanceSetV1(r, pp, advances)
	if !ok {
		return zero, fail
	}
	current, currentSource, ok := stockMixedOriginalCurrentV1(p, r, h, x, now)
	if !ok || current.checkpoint.ObservedUnix < rec.DecisionUnix || a.ApprovedUntilUnix > current.checkpoint.ExpiresUnix {
		return zero, fail
	}
	postSource, ok := stockMixedReadHashedV1(r.PostSourceBytes, r.PostSourceSHA, ownerModeMaxRecoverySourceV3)
	postBook, ok2 := stockMixedReadHashedV1(r.PostBookBytes, r.PostBookSHA, ownerModeMaxRecoveryBookV3)
	if !ok || !ok2 {
		return zero, fail
	}
	post, ok := readOwnerModeNativeImagesInScopeV3(pp.Head.ReleaseRef, x.Symbol, x.WriterID, pp.Head.ReleaseEpoch, x.WriterGeneration,
		ownerModeRecoveryReadV3{PostSourceSequence: x.PostSourceSequence, PostBookSequence: x.PostBookSequence, PostBookSHA256: x.PostBookSHA}, postBook, postSource, ownerModeStockScopeV3, false)
	if !ok {
		return zero, fail
	}
	postHistory, ok := readNativeStockImmutableHistoryV1(postSource)
	if !ok || !unequalOriginalHistoryV1(pre.stockHistory, postHistory, current.stockHistory, r.PlanSHA, r.ReceiptSHA, r.EventSHA, r.EffectID) {
		return zero, fail
	}
	var beforeSource []byte
	for i, cp := range p.Intake.ScopeCheckpoints {
		if cp.Symbol != x.Symbol {
			continue
		}
		var before nativePlanPrestateReadV1
		if !ownerModeReadObjectV3(retained[i].ReaderOriginal, &before, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "sourceSha256", "bookSha256", "sourceBytes", "bookBytes") {
			return zero, fail
		}
		beforeSource, ok = stockMixedReadHashedV1(before.SourceBytes, x.PreSourceSHA, ownerModeMaxRecoverySourceV3)
		if !ok {
			return zero, fail
		}
	}
	if !stockMixedOriginalPrefixCheckV1(beforeSource, postSource, currentSource, prefix, r, a) {
		return zero, fail
	}
	var c stockMixedOriginalComponentV1
	var f stockMixedOriginalPreflightV1
	if !stockMixedReadExactV1(comp, &c) || !stockMixedReadExactV1(locked, &f) || !stockMixedComponentMathV1(c, f, oo, pp, r) {
		return zero, fail
	}
	// Exact immutable original pool movement will be checked below before
	// readback succeeds; no current-state funding numbers may substitute it.
	if !stockMixedOriginalPoolAndProjectionV1(p, r, a, pre, post, pp, oo, c, f) {
		return zero, fail
	}
	return VerifiedStockMixedOriginalV1{bytes.Clone(receipt), current, a.ApprovedUntilUnix, true}, nil
}
