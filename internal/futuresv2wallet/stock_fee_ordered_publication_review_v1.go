package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strconv"
)

const StockFeeOrderedReviewRoleV1 = "bitdx_futures_v3_fee_publication_caller"
const StockFeeOrderedReviewKindV1 = "STOCK_FEE_ORDERED_ORIGINAL_REVIEW"
const StockFeeOrderedReviewMaxV1 = 24 << 20

var ErrStockFeeOrderedReviewV1 = errors.New("invalid stock fee ordered original review")

// These pins are independently configured/verified, never obtained from
// the reader response. The legacy V5 outbox has no original grant digest;
// the current grant hash and immutable original epoch/destination are
// separate facts. No signature domain is assumed for review approval.
type StockFeeOrderedReviewPinV1 struct {
	Head                                                                                       ConditionalProtectionHeadV1
	GrantEpoch                                                                                 int64
	GrantSHA256, Destination                                                                   string
	PreviousDispatch, NextDispatch                                                             int64
	PreviousEventSHA256                                                                        string
	ApprovalRef, ApprovalSHA256, ApprovalSignerRef, ApprovalKeySHA256, ApprovalSignatureSHA256 string
	CurrentCheckpointSigner, OriginalCheckpointSigner, OriginalRecipientSigner                 OwnerFeeSignerPinV1
	CurrentCheckpointSHA256, OriginalCheckpointSHA256, OriginalLeaseSHA256                     string
	ExpiresUnix                                                                                int64
}
type stockFeeOrderedApprovalV1 struct {
	Version             int                         `json:"version"`
	Kind                string                      `json:"kind"`
	Lane                string                      `json:"lane"`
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
type stockFeeOrderedOriginalV1 struct {
	EffectID       string `json:"effectId"`
	Kind           string `json:"kind"`
	Role           string `json:"role"`
	OriginalSHA256 string `json:"originalSha256"`
	OriginalBytes  []byte `json:"originalBytes"`
}
type stockFeeOrderedOpenFactV1 struct {
	EffectID       string `json:"effectId"`
	Role           string `json:"role"`
	Kind           string `json:"kind"`
	OriginalSHA256 string `json:"originalSha256"`
	FactSHA256     string `json:"factSha256"`
	FactBytes      []byte `json:"factBytes"`
}
type stockFeeOrderedExitFactV1 struct {
	Role           string `json:"role"`
	Kind           string `json:"kind"`
	OriginalSHA256 string `json:"originalSha256"`
	OriginalBytes  []byte `json:"originalBytes"`
	FactSHA256     string `json:"factSha256"`
	FactBytes      []byte `json:"factBytes"`
}
type stockFeeOrderedTermsProofV1 struct {
	TermsSHA256   string `json:"termsSha256"`
	TermsOriginal []byte `json:"termsOriginal"`
	SignerRef     string `json:"signerRef"`
	KeySHA256     string `json:"keySha256"`
	Signature     []byte `json:"signature"`
}
type stockFeeOrderedMakerProofV1 struct {
	EffectID            string `json:"effectId"`
	MakerOwnerID        string `json:"makerOwnerId"`
	MakerConsentRef     string `json:"makerConsentRef"`
	MakerConsentSHA256  string `json:"makerConsentSha256"`
	MakerSignerRef      string `json:"makerSignerRef"`
	MakerKeySHA256      string `json:"makerKeySha256"`
	InnerMakerSignature []byte `json:"innerMakerSignature"`
	OuterMakerSignature []byte `json:"outerMakerSignature"`
	OuterMakerKeySHA256 string `json:"outerMakerKeySha256"`
	TermsSHA256         string `json:"termsSha256"`
}
type stockFeeOrderedRecipientProofV1 struct {
	ProofOriginal          []byte `json:"proofOriginal"`
	SignerRef              string `json:"signerRef"`
	KeySHA256              string `json:"keySha256"`
	Signature              []byte `json:"signature"`
	IndependentApprovalRef string `json:"independentApprovalRef"`
}
type stockFeeOrderedOpenProofV1 struct {
	OwnerSignerRef                         string                           `json:"ownerSignerRef"`
	PolicySignerRef                        string                           `json:"policySignerRef"`
	InnerOwnerSignature                    []byte                           `json:"innerOwnerSignature"`
	InnerPolicySignature                   []byte                           `json:"innerPolicySignature"`
	CurrentRecipientProof                  *stockFeeOrderedRecipientProofV1 `json:"currentRecipientProof"`
	MakerConsents                          []stockFeeOrderedMakerProofV1    `json:"makerConsents"`
	Terms                                  []stockFeeOrderedTermsProofV1    `json:"terms"`
	ExternalOriginalAuthorityStillRequired bool                             `json:"externalOriginalAuthorityStillRequired"`
	OwnerKeySHA256                         string                           `json:"ownerKeySha256"`
	OwnerSignature                         []byte                           `json:"ownerSignature"`
	PolicyKeySHA256                        string                           `json:"policyKeySha256"`
	PolicySignature                        []byte                           `json:"policySignature"`
	OriginalLeaseSHA256                    string                           `json:"originalLeaseSha256"`
}
type stockFeeOrderedExitProofV1 struct {
	InnerProofOriginal                     []byte                        `json:"innerProofOriginal"`
	FirstTermsSignatureSHA256              *string                       `json:"firstTermsSignatureSha256"`
	SecondTermsSignatureSHA256             *string                       `json:"secondTermsSignatureSha256"`
	Terms                                  []stockFeeOrderedTermsProofV1 `json:"terms"`
	ExternalOriginalAuthorityStillRequired bool                          `json:"externalOriginalAuthorityStillRequired"`
	ProofOriginal                          []byte                        `json:"proofOriginal"`
	OriginalLeaseSHA256                    string                        `json:"originalLeaseSha256"`
	CurrentRecipientProofOriginal          []byte                        `json:"currentRecipientProofOriginal"`
	CurrentRecipientSignerRef              *string                       `json:"currentRecipientSignerRef"`
	CurrentRecipientKeySHA256              *string                       `json:"currentRecipientKeySha256"`
	CurrentRecipientSignature              []byte                        `json:"currentRecipientSignature"`
}
type stockFeeOrderedPartyV1 struct {
	Role      string `json:"role"`
	OwnerID   string `json:"ownerId"`
	SignerRef string `json:"signerRef"`
	KeySHA256 string `json:"keySha256"`
	Signature []byte `json:"signature"`
}
type stockFeeOrderedEventV1 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	Kind             string `json:"kind"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	Destination      string `json:"destination"`
	OuterPlanSHA256  string `json:"outerPlanSha256"`
	OutcomeSHA256    string `json:"outcomeSha256"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	InnerPlanSHA256  string `json:"innerPlanSha256,omitempty"`
}
type StockFeeOrderedReviewV1 struct {
	Version                     int                         `json:"version"`
	Kind                        string                      `json:"kind"`
	Lane                        string                      `json:"lane"`
	ReviewOnly                  bool                        `json:"reviewOnly"`
	PublicationAuthorized       bool                        `json:"publicationAuthorized"`
	OriginalGrantDigestProved   bool                        `json:"originalGrantDigestProved"`
	Head                        ConditionalProtectionHeadV1 `json:"head"`
	GrantEpoch                  int64                       `json:"grantEpoch"`
	GrantSHA256                 string                      `json:"grantSha256"`
	Destination                 string                      `json:"destination"`
	PreviousDispatch            int64                       `json:"previousDispatch"`
	PreviousEventSHA256         string                      `json:"previousEventSha256"`
	PreviousEventOriginal       []byte                      `json:"previousEventOriginal"`
	PreviousActor               string                      `json:"previousActor"`
	PreviousNativeTxID          string                      `json:"previousNativeTxID"`
	DispatchNo                  int64                       `json:"dispatchNo"`
	CurrentDispatch             int64                       `json:"currentDispatch"`
	Actor                       string                      `json:"actor"`
	ItemRef                     string                      `json:"itemRef"`
	NativeTxID                  string                      `json:"nativeTxID"`
	OuterPlanOriginal           []byte                      `json:"outerPlanOriginal"`
	InnerPlanOriginal           []byte                      `json:"innerPlanOriginal"`
	OutcomeOriginal             []byte                      `json:"outcomeOriginal"`
	EventOriginal               []byte                      `json:"eventOriginal"`
	Effects                     []stockFeeOrderedOriginalV1 `json:"effects"`
	Postings                    []stockFeeOrderedOriginalV1 `json:"postings"`
	NativeFacts                 json.RawMessage             `json:"nativeFacts"`
	OriginalProof               json.RawMessage             `json:"originalProof"`
	ConservationOriginal        []byte                      `json:"conservationOriginal"`
	PreSourceSequence           int64                       `json:"preSourceSequence"`
	PreBookSequence             int64                       `json:"preBookSequence"`
	PreSourceSHA256             string                      `json:"preSourceSha256"`
	PreBookSHA256               string                      `json:"preBookSha256"`
	PostSourceSequence          int64                       `json:"postSourceSequence"`
	PostBookSequence            int64                       `json:"postBookSequence"`
	PostSourceSHA256            string                      `json:"postSourceSha256"`
	PostBookSHA256              string                      `json:"postBookSha256"`
	PostSourceOriginal          []byte                      `json:"postSourceOriginal"`
	PostBookOriginal            []byte                      `json:"postBookOriginal"`
	CurrentSourceOriginal       []byte                      `json:"currentSourceOriginal"`
	CurrentBookOriginal         []byte                      `json:"currentBookOriginal"`
	OriginalCheckpointOriginal  []byte                      `json:"originalCheckpointOriginal"`
	OriginalCheckpointSignerRef string                      `json:"originalCheckpointSignerRef"`
	OriginalCheckpointKeySHA256 string                      `json:"originalCheckpointKeySha256"`
	OriginalCheckpointSignature []byte                      `json:"originalCheckpointSignature"`
	CurrentCheckpointOriginal   []byte                      `json:"currentCheckpointOriginal"`
	CurrentCheckpointSignerRef  string                      `json:"currentCheckpointSignerRef"`
	CurrentCheckpointKeySHA256  string                      `json:"currentCheckpointKeySha256"`
	CurrentCheckpointSignature  []byte                      `json:"currentCheckpointSignature"`
	ReadApprovalOriginal        []byte                      `json:"readApprovalOriginal"`
	ReadApprovalSignerRef       string                      `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256       string                      `json:"readApprovalKeySha256"`
	ReadApprovalSignature       []byte                      `json:"readApprovalSignature"`
}

func OwnStockFeeOrderedReviewPinV1(p StockFeeOrderedReviewPinV1) (StockFeeOrderedReviewPinV1, bool) {
	h := p.Head
	if !ownerModeStockV3(h.Symbol) || h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || p.GrantEpoch < 1 ||
		p.PreviousDispatch < 0 || p.PreviousDispatch >= 2048 || p.NextDispatch != p.PreviousDispatch+1 || p.ExpiresUnix < 1 || p.ExpiresUnix > 999999999999 ||
		!ownerModeIDsV3(h.ReleaseRef, h.WriterID, h.CheckpointRef, p.Destination, p.ApprovalRef, p.ApprovalSignerRef) ||
		!ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.GrantSHA256, p.ApprovalSHA256, p.ApprovalKeySHA256, p.ApprovalSignatureSHA256, p.CurrentCheckpointSHA256, p.OriginalCheckpointSHA256, p.OriginalLeaseSHA256) ||
		(p.PreviousDispatch == 0 && p.PreviousEventSHA256 != "") || (p.PreviousDispatch > 0 && !ownerModeDigestsV3(p.PreviousEventSHA256)) ||
		len(p.CurrentCheckpointSigner.Key) != 32 || len(p.OriginalCheckpointSigner.Key) != 32 || (len(p.OriginalRecipientSigner.Key) != 0 && len(p.OriginalRecipientSigner.Key) != 32) {
		return StockFeeOrderedReviewPinV1{}, false
	}
	p.CurrentCheckpointSigner.Key = bytes.Clone(p.CurrentCheckpointSigner.Key)
	p.OriginalCheckpointSigner.Key = bytes.Clone(p.OriginalCheckpointSigner.Key)
	p.OriginalRecipientSigner.Key = bytes.Clone(p.OriginalRecipientSigner.Key)
	for _, k := range []OwnerFeeSignerPinV1{p.CurrentCheckpointSigner, p.OriginalCheckpointSigner} {
		if !feeSignerPinGoodV1(k) || k.Ref == p.ApprovalSignerRef || ownerModeDigestV3(k.Key) == p.ApprovalKeySHA256 {
			return StockFeeOrderedReviewPinV1{}, false
		}
	}
	if len(p.OriginalRecipientSigner.Key) > 0 {
		k := p.OriginalRecipientSigner
		if !feeSignerPinGoodV1(k) || k.Ref == p.ApprovalSignerRef || ownerModeDigestV3(k.Key) == p.ApprovalKeySHA256 || k.Ref == p.OriginalCheckpointSigner.Ref || bytes.Equal(k.Key, p.OriginalCheckpointSigner.Key) || k.Ref == p.CurrentCheckpointSigner.Ref || bytes.Equal(k.Key, p.CurrentCheckpointSigner.Key) {
			return StockFeeOrderedReviewPinV1{}, false
		}
	} else if p.OriginalRecipientSigner.Ref != "" {
		return StockFeeOrderedReviewPinV1{}, false
	}
	return p, true
}
func feeOrderedTxV1(v string) bool {
	n, e := strconv.ParseUint(v, 10, 64)
	return e == nil && n > 0 && strconv.FormatUint(n, 10) == v
}
func feeOrderedEventV1(raw []byte, actor string, h ConditionalProtectionHeadV1, dest string) (stockFeeOrderedEventV1, bool) {
	var e stockFeeOrderedEventV1
	if !rnDecodeV1(raw, &e, 16384) || e.Version != 5 || e.Lane != OwnerFeeLaneV1 || e.ReleaseRef != h.ReleaseRef || e.ReleaseEpoch != h.ReleaseEpoch || e.Symbol != h.Symbol || e.Destination != dest || !ownerModeIDsV3(e.WriterID) || e.WriterGeneration < 1 || e.WriterGeneration > h.WriterGeneration || (e.WriterGeneration == h.WriterGeneration && e.WriterID != h.WriterID) || !ownerModeDigestsV3(e.OuterPlanSHA256, e.OutcomeSHA256) {
		return e, false
	}
	switch actor {
	case "FEE_OPEN":
		return e, e.Kind == "owner-fee-mode-outcome" && e.InnerPlanSHA256 == ""
	case "FEE_EXIT":
		return e, e.Kind == "owner-fee-exit-outcome" && ownerModeDigestsV3(e.InnerPlanSHA256)
	}
	return e, false
}
func feeOrderedCPV1(raw, sig []byte, ref, keyHash, manifestHash string, key OwnerFeeSignerPinV1) (OwnerFeeCheckpointManifestV5, bool) {
	var c OwnerFeeCheckpointManifestV5
	ok := len(raw) > 0 && len(raw) <= 8192 && ownerModeDigestV3(raw) == manifestHash && ref == key.Ref && keyHash == ownerModeDigestV3(key.Key) && ownerModeDecodeV3(raw, &c, 8192) && c.Version == 5 && c.Lane == OwnerFeeLaneV1 && feeVerifyV1(key, OwnerFeeCheckpointDomainV5, raw, sig) && c.ObservedUnix > 0 && c.ExpiresUnix > c.ObservedUnix && c.ExpiresUnix <= 999999999999
	return c, ok
}

// Semantic fact comparison only after exact native-original fact hash is
// checked. Never serialize a JSON object and call it original bytes.
func feeOrderedFactEqualV1(a, b []byte) bool {
	var x, y json.RawMessage
	if !rnDecodeV1(a, &x, 16384) || !rnDecodeV1(b, &y, 16384) {
		return false
	}
	da, db := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	da.UseNumber()
	db.UseNumber()
	var va, vb any
	return da.Decode(&va) == nil && db.Decode(&vb) == nil && reflect.DeepEqual(va, vb)
}
func feeOrderedConsumeFactsV1(actual [][]byte, expected []json.RawMessage) bool {
	if len(actual) != len(expected) {
		return false
	}
	used := make([]bool, len(expected))
	for _, a := range actual {
		found := false
		for j, b := range expected {
			if !used[j] && feeOrderedFactEqualV1(a, b) {
				used[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// V5 opening conservation retains a digest-only posting summary, whereas
// native fact storage retains the original recipient before/after facts.
// Bind each exact posting and its full raw fact before matching that summary.
func feeOrderedOpenPostingFactsV1(facts []stockFeeOrderedOpenFactV1, postings []stockFeeOrderedOriginalV1, summaries []json.RawMessage) bool {
	if len(facts) != len(postings) || len(facts) != len(summaries) {
		return false
	}
	originals := map[string]stockFeeOrderedOriginalV1{}
	byDigest := map[string]bool{}
	for _, p := range postings {
		if len(p.OriginalBytes) == 0 || len(p.OriginalBytes) > 8192 || ownerModeDigestV3(p.OriginalBytes) != p.OriginalSHA256 {
			return false
		}
		k := p.EffectID + "\x00" + p.Role + "\x00" + p.Kind
		if originals[k].OriginalSHA256 != "" || byDigest[p.OriginalSHA256] {
			return false
		}
		originals[k] = p
		byDigest[p.OriginalSHA256] = true
	}
	for _, f := range facts {
		key := f.EffectID + "\x00" + f.Role + "\x00" + f.Kind
		po, ok := originals[key]
		if !ok || po.OriginalSHA256 != f.OriginalSHA256 || len(f.FactBytes) == 0 || len(f.FactBytes) > 16384 || ownerModeDigestV3(f.FactBytes) != f.FactSHA256 {
			return false
		}
		var fact struct {
			OriginalSHA256  string          `json:"originalSha256"`
			RecipientBefore json.RawMessage `json:"recipientBefore"`
			RecipientAfter  json.RawMessage `json:"recipientAfter"`
		}
		var original OwnerFeeRecipientPostingV1
		if !ownerModeReadObjectV3(f.FactBytes, &fact, "originalSha256", "recipientBefore", "recipientAfter") || fact.OriginalSHA256 != f.OriginalSHA256 || !rnDecodeV1(po.OriginalBytes, &original, 8192) || original.EffectID != f.EffectID || original.Role != f.Role || original.Kind != f.Kind {
			return false
		}
		heads, ok := feeRecoveryHeadsV5([]json.RawMessage{fact.RecipientBefore, fact.RecipientAfter})
		if !ok || len(heads) != 2 || heads[0] != (OwnerFeeRecipientHeadV1{OwnerFeeRecipientV1{original.RecipientID, original.CustodyRef, original.CustodyVersionBefore, original.CustodySHA256Before, original.ApprovalRef, original.ApprovalSHA256}, original.CreditedBeforeRaw}) ||
			heads[1] != (OwnerFeeRecipientHeadV1{OwnerFeeRecipientV1{original.RecipientID, original.CustodyRef, original.CustodyVersionAfter, original.CustodySHA256After, original.ApprovalRef, original.ApprovalSHA256}, original.CreditedAfterRaw}) {
			return false
		}
		delete(originals, key)
	}
	if len(originals) != 0 {
		return false
	}
	for _, raw := range summaries {
		var x struct {
			OriginalSHA256 string `json:"originalSha256"`
		}
		if !ownerModeReadObjectV3(raw, &x, "originalSha256") || !byDigest[x.OriginalSHA256] {
			return false
		}
		delete(byDigest, x.OriginalSHA256)
	}
	return len(byDigest) == 0
}
func feeOrderedDecisionHorizonV1(raw []byte, observed int64) bool {
	var clock struct {
		DecisionUnix int64 `json:"decisionUnix"`
	}
	return observed > 0 && json.Unmarshal(raw, &clock) == nil && clock.DecisionUnix > 0 && clock.DecisionUnix <= observed
}
func feeOrderedTermsV1(v []stockFeeOrderedTermsProofV1, p StockFeeOrderedReviewPinV1) (map[string]stockFeeOrderedTermsProofV1, bool) {
	if len(v) < 1 || len(v) > 65 {
		return nil, false
	}
	m := map[string]stockFeeOrderedTermsProofV1{}
	for _, t := range v {
		if len(t.TermsOriginal) == 0 || len(t.TermsOriginal) > 8192 || ownerModeDigestV3(t.TermsOriginal) != t.TermsSHA256 || !ownerModeDigestsV3(t.KeySHA256) || !ownerModeIDsV3(t.SignerRef) || len(t.Signature) != 64 || t.SignerRef == p.ApprovalSignerRef || t.KeySHA256 == p.ApprovalKeySHA256 || m[t.TermsSHA256].TermsSHA256 != "" {
			return nil, false
		}
		if _, e := DecodeOwnerFeeTermsV1(t.TermsOriginal); e != nil {
			return nil, false
		}
		m[t.TermsSHA256] = t
	}
	return m, true
}
func feeOrderedVerifyRostersV1(r StockFeeOrderedReviewV1, v *ownerFeeImagesV5) bool {
	ph := ownerModeDigestV3(r.OuterPlanOriginal)
	if len(r.Effects) < 1 || len(r.Effects) > 132 || r.Postings == nil || len(r.Postings) > 256 || v.effectCount != len(r.Effects) || v.postingCount != len(r.Postings) {
		return false
	}
	seen := map[string]bool{}
	for _, x := range r.Effects {
		if !atomicV3ExitID(x.EffectID) || len(x.OriginalBytes) == 0 || len(x.OriginalBytes) > 131072 || ownerModeDigestV3(x.OriginalBytes) != x.OriginalSHA256 {
			return false
		}
		k := ownerFeeImageEffectV5{x.EffectID, x.Kind, x.Role, ph, x.OriginalSHA256}
		if seen[k.key()] || v.effects[k.key()] != k {
			return false
		}
		seen[k.key()] = true
	}
	seen = map[string]bool{}
	for _, x := range r.Postings {
		if !atomicV3ExitID(x.EffectID) || len(x.OriginalBytes) == 0 || len(x.OriginalBytes) > 8192 || ownerModeDigestV3(x.OriginalBytes) != x.OriginalSHA256 {
			return false
		}
		k := ownerFeeImagePostingV5{EffectID: x.EffectID, Role: x.Role, Kind: x.Kind}.key()
		q, ok := v.postings[k]
		if !ok || seen[k] || q.OuterPlanSHA256 != ph || q.PostingSHA256 != x.OriginalSHA256 {
			return false
		}
		seen[k] = true
	}
	return true
}
func feeOrderedHistoryV1(post, current ownerFeeRecoverySourceV5, pv, cv *ownerFeeImagesV5, r StockFeeOrderedReviewV1, prior stockFeeOrderedEventV1) bool {
	if int64(len(post.Outbox)) != r.DispatchNo || int64(len(current.Outbox)) != r.CurrentDispatch || r.DispatchNo < 1 || r.DispatchNo > r.CurrentDispatch || r.PreviousDispatch != r.DispatchNo-1 {
		return false
	}
	for j, raw := range post.Outbox {
		var a, b ownerFeeImageEventV5
		if !ownerModeReadObjectV3(raw, &a, "outerPlanSha256", "eventSha256") || !ownerModeReadObjectV3(current.Outbox[j], &b, "outerPlanSha256", "eventSha256") || a != b {
			return false
		}
		if int64(j)+1 == r.DispatchNo && (a.OuterPlanSHA256 != ownerModeDigestV3(r.OuterPlanOriginal) || a.EventSHA256 != ownerModeDigestV3(r.EventOriginal)) {
			return false
		}
		if int64(j)+1 == r.PreviousDispatch && (a.OuterPlanSHA256 != prior.OuterPlanSHA256 || a.EventSHA256 != r.PreviousEventSHA256) {
			return false
		}
	}
	for k, x := range pv.effects {
		if cv.effects[k] != x {
			return false
		}
	}
	for k, x := range pv.postings {
		if cv.postings[k] != x {
			return false
		}
	}
	outcomes := map[string]ownerFeeImageOutcomeV5{}
	for _, raw := range current.Outcomes {
		var x ownerFeeImageOutcomeV5
		if !ownerModeReadObjectV3(raw, &x, "outerPlanSha256", "outcomeSha256") {
			return false
		}
		outcomes[x.OuterPlanSHA256] = x
	}
	for _, raw := range post.Outcomes {
		var x ownerFeeImageOutcomeV5
		if !ownerModeReadObjectV3(raw, &x, "outerPlanSha256", "outcomeSha256") || outcomes[x.OuterPlanSHA256] != x {
			return false
		}
	}
	return true
}
func feeOrderedOpenV1(r StockFeeOrderedReviewV1, p StockFeeOrderedReviewPinV1, cp OwnerFeeCheckpointManifestV5, now int64) (OwnerModePlanV3, *ownerFeeImagesV5, bool) {
	var z OwnerModePlanV3
	var q stockFeeOrderedOpenProofV1
	if !rnDecodeV1(r.OriginalProof, &q, 2<<20) || !q.ExternalOriginalAuthorityStillRequired || q.OriginalLeaseSHA256 != p.OriginalLeaseSHA256 || q.MakerConsents == nil ||
		!ownerModeIDsV3(q.OwnerSignerRef, q.PolicySignerRef) || q.OwnerSignerRef == q.PolicySignerRef || !ownerModeDigestsV3(q.OwnerKeySHA256, q.PolicyKeySHA256) || q.OwnerKeySHA256 == q.PolicyKeySHA256 ||
		q.OwnerSignerRef == p.ApprovalSignerRef || q.PolicySignerRef == p.ApprovalSignerRef || q.OwnerKeySHA256 == p.ApprovalKeySHA256 || q.PolicyKeySHA256 == p.ApprovalKeySHA256 ||
		len(q.InnerOwnerSignature) != 64 || len(q.InnerPolicySignature) != 64 || len(q.OwnerSignature) != 64 || len(q.PolicySignature) != 64 {
		return z, nil, false
	}
	pl, e := decodeOwnerFeePlanRecipientModeV1(r.OuterPlanOriginal, q.CurrentRecipientProof != nil)
	if e != nil || !bytes.Equal(pl.InnerPlan, r.InnerPlanOriginal) {
		return z, nil, false
	}
	i, e := DecodeOwnerModePlanV3(pl.InnerPlan)
	if e != nil || i.PlanRef != r.ItemRef || i.CheckpointRef != cp.CheckpointRef || i.CheckpointSequence != r.PreSourceSequence || i.BookSequence != r.PreBookSequence || i.SourceHeadSHA256 != r.PreSourceSHA256 || i.BookHeadSHA256 != r.PreBookSHA256 {
		return z, nil, false
	}
	if _, e = decodeOwnerFeeCheckpointRecipientModeV5(r.OriginalCheckpointOriginal, pl, q.CurrentRecipientProof != nil); e != nil {
		return z, nil, false
	}
	terms, ok := feeOrderedTermsV1(q.Terms, p)
	if !ok || !bytes.Equal(terms[pl.TakerTermsSHA256].TermsOriginal, pl.TakerTerms) || len(q.MakerConsents) != len(pl.Fills) {
		return z, nil, false
	}
	for _, t := range terms {
		if t.SignerRef != q.PolicySignerRef || t.KeySHA256 != q.PolicyKeySHA256 {
			return z, nil, false
		}
	}
	usedTerms := map[string]bool{pl.TakerTermsSHA256: true}
	makers := map[string]stockFeeOrderedMakerProofV1{}
	for _, m := range q.MakerConsents {
		if !ownerModeIDsV3(m.EffectID, m.MakerOwnerID, m.MakerConsentRef, m.MakerSignerRef) || !ownerModeDigestsV3(m.MakerConsentSHA256, m.MakerKeySHA256, m.OuterMakerKeySHA256, m.TermsSHA256) || m.MakerKeySHA256 != m.OuterMakerKeySHA256 || len(m.InnerMakerSignature) != 64 || len(m.OuterMakerSignature) != 64 || m.MakerSignerRef == p.ApprovalSignerRef || m.MakerKeySHA256 == p.ApprovalKeySHA256 || makers[m.EffectID].EffectID != "" {
			return z, nil, false
		}
		want := ownerModeDigestV3(append([]byte("BITDX_FUTURES_V3_MAKER_PLAN_V1\n"+m.EffectID+"\n"+m.MakerOwnerID+"\n"), r.InnerPlanOriginal...))
		if want != m.MakerConsentSHA256 {
			return z, nil, false
		}
		makers[m.EffectID] = m
	}
	for j, f := range pl.Fills {
		m := makers[f.EffectID]
		if m.EffectID == "" || m.MakerOwnerID != i.Fills[j].MakerOwnerID || m.TermsSHA256 != f.MakerTermsSHA256 || !bytes.Equal(terms[f.MakerTermsSHA256].TermsOriginal, f.MakerTerms) {
			return z, nil, false
		}
		usedTerms[f.MakerTermsSHA256] = true
	}
	if len(usedTerms) != len(terms) {
		return z, nil, false
	}
	o, e := decodeOwnerFeeOutcomeRecipientModeV1(r.OutcomeOriginal, r.OuterPlanOriginal, q.CurrentRecipientProof != nil)
	if e != nil || o.Outcome != "COMMITTED" || !feeOrderedDecisionHorizonV1(r.OutcomeOriginal, now) {
		return z, nil, false
	}
	rr := ownerFeeRecoveryReadV5{OuterPlanSHA256: ownerModeDigestV3(r.OuterPlanOriginal), OutcomeSHA256: ownerModeDigestV3(r.OutcomeOriginal), PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}
	v, ok := readOwnerFeeNativeImagesModeV5(i, rr, r.PostBookOriginal, r.PostSourceOriginal, true, true)
	if !ok || !feeOrderedVerifyRostersV1(r, v) {
		return z, nil, false
	}
	var facts []stockFeeOrderedOpenFactV1
	if !rnDecodeV1(r.NativeFacts, &facts, 8<<20) || facts == nil || len(facts) > 512 {
		return z, nil, false
	}
	var orderFacts, legFacts [][]byte
	var postingFacts []stockFeeOrderedOpenFactV1
	seen := map[string]bool{}
	receipts := map[string]string{}
	postings := map[string]string{}
	for _, x := range r.Effects {
		receipts[x.EffectID+"\x00"+x.Role+"\x00"+x.Kind] = x.OriginalSHA256
	}
	for _, x := range r.Postings {
		postings[x.EffectID+"\x00"+x.Role+"\x00"+x.Kind] = x.OriginalSHA256
	}
	for _, f := range facts {
		k := f.EffectID + "\x00" + f.Role + "\x00" + f.Kind
		if seen[k] || len(f.FactBytes) == 0 || len(f.FactBytes) > 16384 || ownerModeDigestV3(f.FactBytes) != f.FactSHA256 {
			return z, nil, false
		}
		seen[k] = true
		switch f.Kind {
		case "reserve", "cancel":
			if receipts[k] != f.OriginalSHA256 || f.Role != "" {
				return z, nil, false
			}
			orderFacts = append(orderFacts, f.FactBytes)
		case "execute":
			if receipts[k] != f.OriginalSHA256 || f.Role != "MAKER" && f.Role != "TAKER" {
				return z, nil, false
			}
			legFacts = append(legFacts, f.FactBytes)
		case "REFERRAL", "TREASURY":
			if postings[k] != f.OriginalSHA256 {
				return z, nil, false
			}
			postingFacts = append(postingFacts, f)
		default:
			return z, nil, false
		}
	}
	if len(seen) != len(receipts)+len(postings) {
		return z, nil, false
	}
	var w ownerFeeConservationV5
	if q.CurrentRecipientProof != nil {
		rp := q.CurrentRecipientProof
		if len(p.OriginalRecipientSigner.Key) != 32 || rp.SignerRef != p.OriginalRecipientSigner.Ref || rp.KeySHA256 != ownerModeDigestV3(p.OriginalRecipientSigner.Key) || !ownerModeIDsV3(rp.IndependentApprovalRef) || len(rp.Signature) != 64 {
			return z, nil, false
		}
		var wc ownerFeeCurrentConservationV5
		if json.Unmarshal(r.ConservationOriginal, &wc) != nil || wc.CurrentRecipientProofBytes != base64TextFeeOrderedV1(rp.ProofOriginal) || wc.CurrentRecipientProofSHA256 != ownerModeDigestV3(rp.ProofOriginal) || wc.CurrentRecipientSignerRef != rp.SignerRef || wc.CurrentRecipientSignerKeySHA256 != rp.KeySHA256 || wc.CurrentRecipientSignature != base64TextFeeOrderedV1(rp.Signature) ||
			!verifyOwnerFeeCurrentConservationV5(OwnerFeeCurrentRecipientRecoveryPinV5{OriginalRecipientSigner: p.OriginalRecipientSigner, OriginalLeaseSHA256: p.OriginalLeaseSHA256}, r.OuterPlanOriginal, r.OutcomeOriginal, pl, i, o, rr, r.ConservationOriginal, v) {
			return z, nil, false
		}
		w = wc.ownerFeeConservationV5
	} else {
		if len(p.OriginalRecipientSigner.Key) != 0 || json.Unmarshal(r.ConservationOriginal, &w) != nil || !verifyOwnerFeeConservationV5(r.OuterPlanOriginal, pl, i, o, rr, r.ConservationOriginal, v) {
			return z, nil, false
		}
	}
	if !feeOrderedConsumeFactsV1(orderFacts, w.OrderEffects) || !feeOrderedConsumeFactsV1(legFacts, w.Legs) || !feeOrderedOpenPostingFactsV1(postingFacts, r.Postings, w.Postings) {
		return z, nil, false
	}
	return i, v, true
}
func base64TextFeeOrderedV1(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func feeOrderedExitV1(r StockFeeOrderedReviewV1, p StockFeeOrderedReviewPinV1, cp OwnerFeeCheckpointManifestV5, now int64) (OwnerModePlanV3, *ownerFeeImagesV5, bool) {
	var z OwnerModePlanV3
	var q stockFeeOrderedExitProofV1
	if !rnDecodeV1(r.OriginalProof, &q, 2<<20) || !q.ExternalOriginalAuthorityStillRequired || q.OriginalLeaseSHA256 != p.OriginalLeaseSHA256 {
		return z, nil, false
	}
	pl, e := DecodeOwnerFeeExitPlanV1(r.OuterPlanOriginal)
	if e != nil || !bytes.Equal(pl.InnerExitPlan, r.InnerPlanOriginal) {
		return z, nil, false
	}
	i, e := DecodeAtomicV3ExitPlan(pl.InnerExitPlan)
	if e != nil || i.ActionRef != r.ItemRef || i.CheckpointRef != cp.CheckpointRef || i.SourceSequence != r.PreSourceSequence || i.BookSequence != r.PreBookSequence || i.SourceSHA256 != r.PreSourceSHA256 || i.BookSHA256 != r.PreBookSHA256 || cp.ObservedUnix > i.ObservedUnix || cp.ExpiresUnix < i.ExpiresUnix {
		return z, nil, false
	}
	var a, b []stockFeeOrderedPartyV1
	if !rnDecodeV1(q.InnerProofOriginal, &a, 8192) || !rnDecodeV1(q.ProofOriginal, &b, 8192) || len(a) != len(b) {
		return z, nil, false
	}
	roles := []string{"OWNER", "POLICY"}
	owners := []string{i.First.OwnerID, ""}
	if i.Kind != "CANCEL" {
		if i.Second == nil || i.Clearing == nil {
			return z, nil, false
		}
		roles = []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}
		owners = []string{i.First.OwnerID, i.Second.OwnerID, "", i.Clearing.OwnerID, ""}
	}
	if len(a) != len(roles) {
		return z, nil, false
	}
	refs, keys := map[string]bool{}, map[string]bool{}
	for j, x := range a {
		y := b[j]
		if x.Role != roles[j] || x.OwnerID != owners[j] || x.Role != y.Role || x.OwnerID != y.OwnerID || x.SignerRef != y.SignerRef || x.KeySHA256 != y.KeySHA256 || !ownerModeIDsV3(x.SignerRef) || !ownerModeDigestsV3(x.KeySHA256) || len(x.Signature) != 64 || len(y.Signature) != 64 || refs[x.SignerRef] || keys[x.KeySHA256] || x.SignerRef == p.ApprovalSignerRef || x.KeySHA256 == p.ApprovalKeySHA256 {
			return z, nil, false
		}
		refs[x.SignerRef] = true
		keys[x.KeySHA256] = true
	}
	terms, ok := feeOrderedTermsV1(q.Terms, p)
	if !ok {
		return z, nil, false
	}
	if i.Kind == "CANCEL" {
		if q.FirstTermsSignatureSHA256 != nil || q.SecondTermsSignatureSHA256 != nil || q.CurrentRecipientProofOriginal != nil || q.CurrentRecipientSignerRef != nil || q.CurrentRecipientKeySHA256 != nil || q.CurrentRecipientSignature != nil || len(p.OriginalRecipientSigner.Key) != 0 {
			return z, nil, false
		}
	} else {
		f, s := terms[pl.FirstTermsSHA256], terms[pl.SecondTermsSHA256]
		if q.FirstTermsSignatureSHA256 == nil || q.SecondTermsSignatureSHA256 == nil || !bytes.Equal(f.TermsOriginal, pl.FirstTerms) || !bytes.Equal(s.TermsOriginal, pl.SecondTerms) || ownerModeDigestV3(f.Signature) != *q.FirstTermsSignatureSHA256 || ownerModeDigestV3(s.Signature) != *q.SecondTermsSignatureSHA256 ||
			f.KeySHA256 != a[2].KeySHA256 || s.KeySHA256 != a[2].KeySHA256 || f.SignerRef != a[2].SignerRef || s.SignerRef != a[2].SignerRef ||
			q.CurrentRecipientSignerRef == nil || q.CurrentRecipientKeySHA256 == nil || *q.CurrentRecipientSignerRef != p.OriginalRecipientSigner.Ref || *q.CurrentRecipientKeySHA256 != ownerModeDigestV3(p.OriginalRecipientSigner.Key) || len(q.CurrentRecipientSignature) != 64 || len(p.OriginalRecipientSigner.Key) != 32 {
			return z, nil, false
		}
	}
	context := OwnerModePlanV3{Intent: OwnerModeIntentV3{ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol}, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration}
	ph, rh := ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.OutcomeOriginal)
	rr := ownerFeeExitRecoveryReadV5{OuterPlanSHA256: ph, InnerPlanSHA256: ownerModeDigestV3(r.InnerPlanOriginal), ReceiptSHA256: rh, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}
	v, ok := readOwnerFeeNativeImagesModeV5(context, ownerFeeRecoveryReadV5{OuterPlanSHA256: ph, OutcomeSHA256: rh, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}, r.PostBookOriginal, r.PostSourceOriginal, true, true)
	if !ok || !feeOrderedDecisionHorizonV1(r.OutcomeOriginal, now) || !feeOrderedVerifyRostersV1(r, v) || !verifyFeeExitConservationV5(OwnerFeeExitRecoveryPinV5{OriginalRecipientSigner: p.OriginalRecipientSigner, OriginalLeaseSHA256: p.OriginalLeaseSHA256}, pl, i, rr, r.OuterPlanOriginal, r.OutcomeOriginal, r.ConservationOriginal, now, v) || len(r.Effects) != 1 || !bytes.Equal(r.Effects[0].OriginalBytes, r.OutcomeOriginal) {
		return z, nil, false
	}
	var w feeExitConservationV5
	if json.Unmarshal(r.ConservationOriginal, &w) != nil {
		return z, nil, false
	}
	if i.Kind != "CANCEL" {
		if w.CurrentRecipientProofBytes == nil || w.CurrentRecipientSignature == nil || *w.CurrentRecipientProofBytes != base64TextFeeOrderedV1(q.CurrentRecipientProofOriginal) || *w.CurrentRecipientSignature != base64TextFeeOrderedV1(q.CurrentRecipientSignature) {
			return z, nil, false
		}
	}
	// The already validated receipt retains exact leg/posting originals.
	var actual OwnerFeeExitReceiptV1
	if json.Unmarshal(r.OutcomeOriginal, &actual) != nil {
		return z, nil, false
	}
	actualLegs := map[string]OwnerFeeOriginalV1{}
	actualPostings := map[string]OwnerFeeOriginalV1{}
	for _, o := range actual.Legs {
		var x OwnerFeeExitLegReceiptV1
		if !rnDecodeV1(o.OriginalBytes, &x, 8192) || actualLegs[x.Role].OriginalSHA256 != "" {
			return z, nil, false
		}
		actualLegs[x.Role] = o
	}
	// Map postings by their exact stored original digest, never a remarshal.
	for _, o := range actual.Postings {
		if actualPostings[o.OriginalSHA256].OriginalSHA256 != "" {
			return z, nil, false
		}
		actualPostings[o.OriginalSHA256] = o
	}
	var facts []stockFeeOrderedExitFactV1
	if !rnDecodeV1(r.NativeFacts, &facts, 2<<20) || facts == nil || len(facts) > 6 {
		return z, nil, false
	}
	var legFacts, postingFacts [][]byte
	seen := map[string]bool{}
	postings := map[string]string{}
	for _, x := range r.Postings {
		postings[x.Role+"\x00"+x.Kind] = x.OriginalSHA256
	}
	for _, f := range facts {
		k := f.Role + "\x00" + f.Kind
		if seen[k] || len(f.OriginalBytes) < 1 || len(f.OriginalBytes) > 8192 || ownerModeDigestV3(f.OriginalBytes) != f.OriginalSHA256 || len(f.FactBytes) == 0 || len(f.FactBytes) > 16384 || ownerModeDigestV3(f.FactBytes) != f.FactSHA256 {
			return z, nil, false
		}
		seen[k] = true
		if f.Kind == "leg" {
			o, ok := actualLegs[f.Role]
			if !ok || o.OriginalSHA256 != f.OriginalSHA256 || !bytes.Equal(o.OriginalBytes, f.OriginalBytes) {
				return z, nil, false
			}
			delete(actualLegs, f.Role)
			legFacts = append(legFacts, f.FactBytes)
		} else if f.Kind == "REFERRAL" || f.Kind == "TREASURY" {
			o, ok := actualPostings[f.OriginalSHA256]
			if postings[k] != f.OriginalSHA256 || !ok || !bytes.Equal(o.OriginalBytes, f.OriginalBytes) {
				return z, nil, false
			}
			delete(actualPostings, f.OriginalSHA256)
			postingFacts = append(postingFacts, f.FactBytes)
		} else {
			return z, nil, false
		}
	}
	if len(actualLegs) != 0 || len(actualPostings) != 0 || !feeOrderedConsumeFactsV1(legFacts, w.Legs) || !feeOrderedConsumeFactsV1(postingFacts, w.Postings) {
		return z, nil, false
	}
	return context, v, true
}

// Fixed review-only original correspondence. Native same-XID/physical
// scope is verified by its separately trusted read-only reader; original
// signer authority beyond these exact retained bytes still requires
// independent external proof. Neither a publication grant for an original
// fee event nor a broker acknowledgment or current Book adoption is inferred.
func DecodeStockFeeOrderedReviewV1(raw []byte, p StockFeeOrderedReviewPinV1, now int64) (StockFeeOrderedReviewV1, error) {
	fail := func() (StockFeeOrderedReviewV1, error) { return StockFeeOrderedReviewV1{}, ErrStockFeeOrderedReviewV1 }
	p, ok := OwnStockFeeOrderedReviewPinV1(p)
	if !ok || now < 1 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > StockFeeOrderedReviewMaxV1 {
		return fail()
	}
	raw = bytes.Clone(raw)
	var r StockFeeOrderedReviewV1
	h := p.Head
	if !rnDecodeV1(raw, &r, StockFeeOrderedReviewMaxV1) || r.Version != 1 || r.Kind != StockFeeOrderedReviewKindV1 || r.Lane != OwnerFeeLaneV1 || !r.ReviewOnly || r.PublicationAuthorized || r.OriginalGrantDigestProved || r.Head != h || r.GrantEpoch != p.GrantEpoch || r.GrantSHA256 != p.GrantSHA256 || r.Destination != p.Destination || r.PreviousDispatch != p.PreviousDispatch || r.PreviousEventSHA256 != p.PreviousEventSHA256 || r.DispatchNo != p.NextDispatch || r.CurrentDispatch < r.DispatchNo || r.CurrentDispatch > 2048 || !feeOrderedTxV1(r.NativeTxID) || !atomicV3ExitID(r.ItemRef) {
		return fail()
	}
	for _, b := range []struct {
		raw []byte
		max int
	}{{r.OuterPlanOriginal, feeMaxPlanBytesV1}, {r.InnerPlanOriginal, 131072}, {r.OutcomeOriginal, ownerFeeOutcomeMaxV1}, {r.EventOriginal, 16384}, {r.ConservationOriginal, ownerFeeRecoveryConservationMaxV5}, {r.PostSourceOriginal, ownerFeeRecoverySourceMaxV5}, {r.CurrentSourceOriginal, ownerFeeRecoverySourceMaxV5}, {r.PostBookOriginal, ownerModeMaxRecoveryBookV3}, {r.CurrentBookOriginal, ownerModeMaxRecoveryBookV3}} {
		if len(b.raw) == 0 || len(b.raw) > b.max {
			return fail()
		}
	}
	var ad stockFeeOrderedApprovalV1
	if !rnDecodeV1(r.ReadApprovalOriginal, &ad, 8192) || ad != (stockFeeOrderedApprovalV1{1, StockFeeOrderedReviewKindV1, OwnerFeeLaneV1, p.ApprovalRef, h, p.GrantEpoch, p.GrantSHA256, p.Destination, p.PreviousDispatch, p.PreviousEventSHA256, p.NextDispatch, StockFeeOrderedReviewRoleV1, p.ExpiresUnix}) ||
		ownerModeDigestV3(r.ReadApprovalOriginal) != p.ApprovalSHA256 || r.ReadApprovalSignerRef != p.ApprovalSignerRef || r.ReadApprovalKeySHA256 != p.ApprovalKeySHA256 || len(r.ReadApprovalSignature) != 64 || ownerModeDigestV3(r.ReadApprovalSignature) != p.ApprovalSignatureSHA256 {
		return fail()
	}
	cur, ok := feeOrderedCPV1(r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature, r.CurrentCheckpointSignerRef, r.CurrentCheckpointKeySHA256, p.CurrentCheckpointSHA256, p.CurrentCheckpointSigner)
	if !ok || cur.CheckpointRef != h.CheckpointRef || cur.ReleaseRef != h.ReleaseRef || cur.ReleaseEpoch != h.ReleaseEpoch || cur.Symbol != h.Symbol || cur.WriterID != h.WriterID || cur.WriterGeneration != h.WriterGeneration || cur.SourceSequence != h.SourceSequence || cur.BookSequence != h.BookSequence || cur.SourceSHA256 != h.SourceSHA256 || cur.BookSHA256 != h.BookSHA256 || cur.ObservedUnix > now || cur.ExpiresUnix < p.ExpiresUnix {
		return fail()
	}
	orig, ok := feeOrderedCPV1(r.OriginalCheckpointOriginal, r.OriginalCheckpointSignature, r.OriginalCheckpointSignerRef, r.OriginalCheckpointKeySHA256, p.OriginalCheckpointSHA256, p.OriginalCheckpointSigner)
	if !ok || orig.ReleaseRef != h.ReleaseRef || orig.ReleaseEpoch != h.ReleaseEpoch || orig.Symbol != h.Symbol || orig.SourceSequence != r.PreSourceSequence || orig.BookSequence != r.PreBookSequence || orig.SourceSHA256 != r.PreSourceSHA256 || orig.BookSHA256 != r.PreBookSHA256 || orig.ObservedUnix > now || orig.CheckpointRef == cur.CheckpointRef {
		return fail()
	}
	var prior stockFeeOrderedEventV1
	if r.PreviousDispatch == 0 {
		if len(r.PreviousEventOriginal) != 0 || r.PreviousActor != "" || r.PreviousNativeTxID != "" {
			return fail()
		}
	} else {
		prior, ok = feeOrderedEventV1(r.PreviousEventOriginal, r.PreviousActor, h, r.Destination)
		if !ok || ownerModeDigestV3(r.PreviousEventOriginal) != r.PreviousEventSHA256 || !feeOrderedTxV1(r.PreviousNativeTxID) {
			return fail()
		}
	}
	if r.PreSourceSequence < 1 || r.PreSourceSequence == math.MaxInt64 || r.PreBookSequence < 1 || r.PreBookSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 || r.PostBookSequence < r.PreBookSequence || r.PostBookSequence > r.PreBookSequence+1 ||
		r.PostSourceSHA256 == r.PreSourceSHA256 || (r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) || r.PostSourceSequence > h.SourceSequence || r.PostBookSequence > h.BookSequence || h.BookSequence-r.PostBookSequence > h.SourceSequence-r.PostSourceSequence ||
		ownerModeDigestV3(r.PostSourceOriginal) != r.PostSourceSHA256 || ownerModeDigestV3(r.PostBookOriginal) != r.PostBookSHA256 || ownerModeDigestV3(r.CurrentSourceOriginal) != h.SourceSHA256 || ownerModeDigestV3(r.CurrentBookOriginal) != h.BookSHA256 ||
		(r.PostSourceSequence == h.SourceSequence && r.PostSourceSHA256 != h.SourceSHA256) || (r.PostBookSequence == h.BookSequence && r.PostBookSHA256 != h.BookSHA256) {
		return fail()
	}
	var context OwnerModePlanV3
	var v *ownerFeeImagesV5
	switch r.Actor {
	case "FEE_OPEN":
		context, v, ok = feeOrderedOpenV1(r, p, orig, cur.ObservedUnix)
	case "FEE_EXIT":
		context, v, ok = feeOrderedExitV1(r, p, orig, cur.ObservedUnix)
	default:
		return fail()
	}
	if !ok || context.Intent.ReleaseRef != h.ReleaseRef || context.Intent.ReleaseEpoch != h.ReleaseEpoch || context.Intent.Symbol != h.Symbol || context.WriterID != orig.WriterID || context.WriterGeneration != orig.WriterGeneration {
		return fail()
	}
	ph, rh := ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.OutcomeOriginal)
	ev, ok := feeOrderedEventV1(r.EventOriginal, r.Actor, h, r.Destination)
	if !ok || ev.OuterPlanSHA256 != ph || ev.OutcomeSHA256 != rh || ev.WriterID != context.WriterID || ev.WriterGeneration != context.WriterGeneration || (r.Actor == "FEE_EXIT" && ev.InnerPlanSHA256 != ownerModeDigestV3(r.InnerPlanOriginal)) {
		return fail()
	}
	context.WriterID, context.WriterGeneration = h.WriterID, h.WriterGeneration
	cv, ok := readOwnerFeeNativeImagesModeV5(context, ownerFeeRecoveryReadV5{OuterPlanSHA256: ph, OutcomeSHA256: rh, PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostBookSHA256: h.BookSHA256}, r.CurrentBookOriginal, r.CurrentSourceOriginal, true, true)
	if !ok || !feeOrderedVerifyRostersV1(r, cv) {
		return fail()
	}
	var pd, cd ownerFeeRecoverySourceV5
	if json.Unmarshal(r.PostSourceOriginal, &pd) != nil || json.Unmarshal(r.CurrentSourceOriginal, &cd) != nil || !feeOrderedHistoryV1(pd, cd, v, cv, r, prior) {
		return fail()
	}
	return r, nil
}
