package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
)

const StockUnequalOriginalPathV1 = "/internal/v3/futures/atomic/unequal/original"
const StockUnequalOriginalReadMaxV1 = 8 << 20

var ErrStockUnequalOriginalReadV1 = errors.New("invalid independently scoped unequal original readback")

// Explicit separate read scope. The retained proof digest is pre-admitted by
// external authority, not a newly invented unequal-plan signature protocol.
// Known stock checkpoint signatures are verified; original owner proofs are
// exact raw role envelopes and digest only, never execution authority.
type StockUnequalOriginalReadPinV1 struct {
	Head                             ConditionalProtectionHeadV1 `json:"head"`
	ActionRef                        string                      `json:"actionRef"`
	EffectID                         string                      `json:"effectId"`
	LongOwnerID                      string                      `json:"longOwnerId"`
	ShortOwnerID                     string                      `json:"shortOwnerId"`
	PlanSHA256                       string                      `json:"planSha256"`
	ProofSHA256                      string                      `json:"proofSha256"`
	OriginalWriterLeaseSHA256        string                      `json:"originalWriterLeaseSha256"`
	OriginalCheckpointSigner         OwnerFeeSignerPinV1         `json:"originalCheckpointSigner"`
	CurrentCheckpointSigner          OwnerFeeSignerPinV1         `json:"currentCheckpointSigner"`
	OriginalCheckpointManifestSHA256 string                      `json:"originalCheckpointManifestSha256"`
	CurrentCheckpointManifestSHA256  string                      `json:"currentCheckpointManifestSha256"`
	ReadApprovalRef                  string                      `json:"readApprovalRef"`
	ReadApprovalSHA256               string                      `json:"readApprovalSha256"`
	ReadApprovalSignerRef            string                      `json:"readApprovalSignerRef"`
	ReadApprovalKeySHA256            string                      `json:"readApprovalKeySha256"`
	ReadApprovalSignatureSHA256      string                      `json:"readApprovalSignatureSha256"`
	ExpiresUnix                      int64                       `json:"expiresUnix"`
}

func OwnStockUnequalOriginalReadPinV1(p StockUnequalOriginalReadPinV1) (StockUnequalOriginalReadPinV1, bool) {
	h := p.Head
	if !ownerModeStockV3(h.Symbol) || h.ReleaseEpoch < 1 || h.WriterGeneration < 1 || h.SourceSequence < 1 || h.BookSequence < 1 || p.ExpiresUnix < 1 || p.ExpiresUnix > 999999999999 || !atomicV3ExitID(p.ActionRef) || !atomicV3ExitID(p.EffectID) || !ownerModeIDsV3(h.ReleaseRef, h.WriterID, h.CheckpointRef, p.LongOwnerID, p.ShortOwnerID, p.ReadApprovalRef, p.ReadApprovalSignerRef) || p.LongOwnerID == p.ShortOwnerID || !ownerModeDigestsV3(h.LeaseSHA256, h.SourceSHA256, h.BookSHA256, p.PlanSHA256, p.ProofSHA256, p.OriginalWriterLeaseSHA256, p.OriginalCheckpointManifestSHA256, p.CurrentCheckpointManifestSHA256, p.ReadApprovalSHA256, p.ReadApprovalKeySHA256, p.ReadApprovalSignatureSHA256) {
		return StockUnequalOriginalReadPinV1{}, false
	}
	for _, x := range []*OwnerFeeSignerPinV1{&p.OriginalCheckpointSigner, &p.CurrentCheckpointSigner} {
		if len(x.Key) != 32 {
			return StockUnequalOriginalReadPinV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		if !feeSignerPinGoodV1(*x) || x.Ref == p.ReadApprovalSignerRef || ownerModeDigestV3(x.Key) == p.ReadApprovalKeySHA256 {
			return StockUnequalOriginalReadPinV1{}, false
		}
	}
	if (p.OriginalCheckpointSigner.Ref == p.CurrentCheckpointSigner.Ref) != bytes.Equal(p.OriginalCheckpointSigner.Key, p.CurrentCheckpointSigner.Key) {
		return StockUnequalOriginalReadPinV1{}, false
	}
	return p, true
}

type StockUnequalOriginalReadRequestV1 struct {
	Symbol    string `json:"symbol"`
	ActionRef string `json:"actionRef"`
}
type StockUnequalOriginalReadbackV1 struct {
	PlanOriginal                []byte `json:"planOriginal"`
	IndependentProofsOriginal   []byte `json:"independentProofsOriginal"`
	ReceiptOriginal             []byte `json:"receiptOriginal"`
	LongLegOriginal             []byte `json:"longLegOriginal"`
	ShortLegOriginal            []byte `json:"shortLegOriginal"`
	PostSourceOriginal          []byte `json:"postSourceOriginal"`
	PostBookOriginal            []byte `json:"postBookOriginal"`
	EventOriginal               []byte `json:"eventOriginal"`
	OriginalWriterLeaseDigest   []byte `json:"originalWriterLeaseDigest"`
	OriginalCheckpointBytes     []byte `json:"originalCheckpointBytes"`
	OriginalCheckpointSignerRef string `json:"originalCheckpointSignerRef"`
	OriginalCheckpointKeyDigest []byte `json:"originalCheckpointKeyDigest"`
	OriginalCheckpointSignature []byte `json:"originalCheckpointSignature"`
	CurrentCheckpointBytes      []byte `json:"currentCheckpointBytes"`
	CurrentCheckpointSignerRef  string `json:"currentCheckpointSignerRef"`
	CurrentCheckpointKeyDigest  []byte `json:"currentCheckpointKeyDigest"`
	CurrentCheckpointSignature  []byte `json:"currentCheckpointSignature"`
	CurrentSourceBytes          []byte `json:"currentSourceBytes"`
	CurrentBookBytes            []byte `json:"currentBookBytes"`
	PreSourceSeq                int64  `json:"preSourceSeq"`
	PreBookSeq                  int64  `json:"preBookSeq"`
	PreSourceDigest             []byte `json:"preSourceDigest"`
	PreBookDigest               []byte `json:"preBookDigest"`
	PostSourceSeq               int64  `json:"postSourceSeq"`
	PostBookSeq                 int64  `json:"postBookSeq"`
	PostSourceDigest            []byte `json:"postSourceDigest"`
	PostBookDigest              []byte `json:"postBookDigest"`
	ReadApprovalOriginal        []byte `json:"readApprovalOriginal"`
	ReadApprovalSignerRef       string `json:"readApprovalSignerRef"`
	ReadApprovalKeyDigest       []byte `json:"readApprovalKeyDigest"`
	ReadApprovalSignature       []byte `json:"readApprovalSignature"`
}
type stockUnequalReadApprovalV1 struct {
	Version                   int                         `json:"version"`
	ApprovalRef               string                      `json:"approvalRef"`
	ActionRef                 string                      `json:"actionRef"`
	EffectID                  string                      `json:"effectId"`
	PlanSHA256                string                      `json:"planSha256"`
	ProofSHA256               string                      `json:"proofSha256"`
	OriginalWriterLeaseSHA256 string                      `json:"originalWriterLeaseSha256"`
	ReleaseRef                string                      `json:"releaseRef"`
	ReleaseEpoch              int64                       `json:"releaseEpoch"`
	Symbol                    string                      `json:"symbol"`
	LongOwnerID               string                      `json:"longOwnerId"`
	ShortOwnerID              string                      `json:"shortOwnerId"`
	Head                      ConditionalProtectionHeadV1 `json:"head"`
	ReaderRole                string                      `json:"readerRole"`
	ApprovedUntilUnix         int64                       `json:"approvedUntilUnix"`
}
type stockUnequalNativeEventV1 struct {
	Version          int    `json:"version"`
	Type             string `json:"type"`
	Kind             string `json:"kind"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	Destination      string `json:"destination"`
	PlanSHA256       string `json:"planSha256"`
	OutcomeSHA256    string `json:"outcomeSha256"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	NativeTxID       string `json:"nativeTxID"`
}

func stockUnequalReadBoundV1(r StockUnequalOriginalReadbackV1) bool {
	for _, x := range [][]byte{r.PlanOriginal, r.LongLegOriginal, r.ShortLegOriginal, r.EventOriginal} {
		if len(x) == 0 || len(x) > 16384 {
			return false
		}
	}
	for _, x := range [][]byte{r.IndependentProofsOriginal, r.ReceiptOriginal, r.OriginalCheckpointBytes, r.CurrentCheckpointBytes, r.ReadApprovalOriginal} {
		if len(x) == 0 || len(x) > 8192 {
			return false
		}
	}
	for _, x := range [][]byte{r.PostSourceOriginal, r.CurrentSourceBytes} {
		if len(x) == 0 || len(x) > 2<<20 {
			return false
		}
	}
	for _, x := range [][]byte{r.PostBookOriginal, r.CurrentBookBytes} {
		if len(x) == 0 || len(x) > 512<<10 {
			return false
		}
	}
	for _, x := range [][]byte{r.OriginalWriterLeaseDigest, r.OriginalCheckpointKeyDigest, r.CurrentCheckpointKeyDigest, r.ReadApprovalKeyDigest, r.PreSourceDigest, r.PreBookDigest, r.PostSourceDigest, r.PostBookDigest} {
		if len(x) != 32 {
			return false
		}
	}
	for _, x := range [][]byte{r.OriginalCheckpointSignature, r.CurrentCheckpointSignature, r.ReadApprovalSignature} {
		if len(x) != 64 {
			return false
		}
	}
	return ownerModeIDsV3(r.OriginalCheckpointSignerRef, r.CurrentCheckpointSignerRef, r.ReadApprovalSignerRef)
}
func stockUnequalOriginalProofRowsV1(raw []byte, p StockUnequalPairedPlanV1, pin StockUnequalOriginalReadPinV1) bool {
	var rows []conditionalSLExitProofRowV1
	if !rnDecodeV1(raw, &rows, 8192) || len(rows) != 5 {
		return false
	}
	roles := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}
	owners := []string{p.First.OwnerID, p.Second.OwnerID, "", p.Clearing.OwnerID, ""}
	refs := map[string]bool{pin.ReadApprovalSignerRef: true, pin.OriginalCheckpointSigner.Ref: true, pin.CurrentCheckpointSigner.Ref: true}
	keys := map[string]bool{pin.ReadApprovalKeySHA256: true, ownerModeDigestV3(pin.OriginalCheckpointSigner.Key): true, ownerModeDigestV3(pin.CurrentCheckpointSigner.Key): true}
	for j, x := range rows {
		if x.Role != roles[j] || x.OwnerID != owners[j] || !ownerModeIDsV3(x.SignerRef) || !ownerModeDigestsV3(x.KeySHA256) || len(x.Signature) != 64 || refs[x.SignerRef] || keys[x.KeySHA256] {
			return false
		}
		refs[x.SignerRef] = true
		keys[x.KeySHA256] = true
	}
	return true
}
func stockUnequalReadImageV1(src, book []byte, h ConditionalProtectionHeadV1, plan StockUnequalPairedPlanV1, planSHA, receiptSHA, eventSHA string) (*ownerModeRecoveryImagesV3, bool) {
	if ownerModeDigestV3(src) != h.SourceSHA256 || ownerModeDigestV3(book) != h.BookSHA256 {
		return nil, false
	}
	xr := ownerModeRecoveryReadV3{PlanSHA256: planSHA, OutcomeSHA256: receiptSHA, PostSourceSequence: h.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: h.SourceSHA256, PostBookSHA256: h.BookSHA256}
	im, ok := readOwnerModeNativeImagesInScopeV3(h.ReleaseRef, h.Symbol, h.WriterID, h.ReleaseEpoch, h.WriterGeneration, xr, book, src, ownerModeStockScopeV3, true)
	if !ok || im.actualCount != 1 || im.effects[plan.EffectID].PlanSHA256 != planSHA || im.effects[plan.EffectID].ReceiptSHA256 != receiptSHA || !im.events[planSHA] {
		return nil, false
	}
	var ns ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(src, &ns, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") {
		return nil, false
	}
	found := false
	for _, raw := range ns.Outbox {
		var ev ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(raw, &ev, "planSha256", "eventSha256") {
			return nil, false
		}
		if ev.PlanSHA256 == planSHA {
			if found || ev.EventSHA256 != eventSHA {
				return nil, false
			}
			found = true
		}
	}
	return im, found
}
func stockUnequalReadLegPostV1(im *ownerModeRecoveryImagesV3, p AtomicV3ExitLeg, m StockUnequalLegAllocationV1, r StockUnequalLegOriginalV1) bool {
	c, ok := im.cust[p.OwnerID]
	if !ok || c.CustodyRef != r.CustodyRef || c.Version != r.CustodyVersionAfter || c.CustodySHA256 != r.CustodySHA256After {
		return false
	}
	l, exists := im.lots[p.LotID]
	if m.Terminal {
		return !exists
	}
	if !exists || m.VersionAfter == nil || l.Account != p.OwnerID || l.OriginOrderID != p.OrderID || l.Side != p.Side || l.Version != *m.VersionAfter || l.QtyRaw != m.QtyAfter || l.RiskRaw != m.RiskAfter || l.FeeRaw != m.FeeAfter {
		return false
	}
	basis, ok := ownerModeRecoveryIntegerV3(l.EntryNotionalRaw)
	return ok && basis.Cmp(big.NewInt(m.BasisAfter)) == 0
}
func checkStockUnequalOriginalReadV1(r StockUnequalOriginalReadbackV1, p StockUnequalOriginalReadPinV1, now int64) bool {
	p, ok := OwnStockUnequalOriginalReadPinV1(p)
	h := p.Head
	if !ok || now < 1 || now >= p.ExpiresUnix || !stockUnequalReadBoundV1(r) || ownerModeDigestV3(r.PlanOriginal) != p.PlanSHA256 || ownerModeDigestV3(r.IndependentProofsOriginal) != p.ProofSHA256 || hex.EncodeToString(r.OriginalWriterLeaseDigest) != p.OriginalWriterLeaseSHA256 || r.ReadApprovalSignerRef != p.ReadApprovalSignerRef || hex.EncodeToString(r.ReadApprovalKeyDigest) != p.ReadApprovalKeySHA256 || ownerModeDigestV3(r.ReadApprovalSignature) != p.ReadApprovalSignatureSHA256 || ownerModeDigestV3(r.ReadApprovalOriginal) != p.ReadApprovalSHA256 || r.OriginalCheckpointSignerRef != p.OriginalCheckpointSigner.Ref || !slReadKeyV1(r.OriginalCheckpointKeyDigest, p.OriginalCheckpointSigner) || ownerModeDigestV3(r.OriginalCheckpointBytes) != p.OriginalCheckpointManifestSHA256 || !feeVerifyV1(p.OriginalCheckpointSigner, nativeStockCheckpointDomainV1, r.OriginalCheckpointBytes, r.OriginalCheckpointSignature) || r.CurrentCheckpointSignerRef != p.CurrentCheckpointSigner.Ref || !slReadKeyV1(r.CurrentCheckpointKeyDigest, p.CurrentCheckpointSigner) || ownerModeDigestV3(r.CurrentCheckpointBytes) != p.CurrentCheckpointManifestSHA256 || !feeVerifyV1(p.CurrentCheckpointSigner, nativeStockCheckpointDomainV1, r.CurrentCheckpointBytes, r.CurrentCheckpointSignature) {
		return false
	}
	plan, e := DecodeStockUnequalPairedPlanV1(r.PlanOriginal)
	if e != nil || plan.ActionRef != p.ActionRef || plan.EffectID != p.EffectID || plan.ReleaseRef != h.ReleaseRef || plan.ReleaseEpoch != h.ReleaseEpoch || plan.Symbol != h.Symbol || plan.First.OwnerID != p.LongOwnerID || plan.Second.OwnerID != p.ShortOwnerID || !stockUnequalOriginalProofRowsV1(r.IndependentProofsOriginal, plan, p) || plan.WriterGeneration > h.WriterGeneration || (plan.WriterGeneration == h.WriterGeneration && (plan.WriterID != h.WriterID || p.OriginalWriterLeaseSHA256 != h.LeaseSHA256)) {
		return false
	}
	receipt, e := DecodeStockUnequalPairedOriginalV1(r.PlanOriginal, r.ReceiptOriginal, r.LongLegOriginal, r.ShortLegOriginal)
	if e != nil {
		return false
	}
	var oc, cc NativePlanCheckpointV1
	match := func(c NativePlanCheckpointV1, h ConditionalProtectionHeadV1) bool {
		return c.Version == 3 && c.Lane == "" && c.CustodyLane == "" && c.CheckpointRef == h.CheckpointRef && c.ReleaseRef == h.ReleaseRef && c.ReleaseEpoch == h.ReleaseEpoch && c.Symbol == h.Symbol && c.WriterID == h.WriterID && c.WriterGeneration == h.WriterGeneration && c.SourceSequence == h.SourceSequence && c.BookSequence == h.BookSequence && c.SourceSHA256 == h.SourceSHA256 && c.BookSHA256 == h.BookSHA256 && c.ObservedUnix > 0 && c.ExpiresUnix > c.ObservedUnix
	}
	pre := ConditionalProtectionHeadV1{plan.ReleaseRef, plan.ReleaseEpoch, plan.Symbol, plan.WriterID, plan.WriterGeneration, p.OriginalWriterLeaseSHA256, plan.CheckpointRef, plan.SourceSequence, plan.BookSequence, plan.SourceSHA256, plan.BookSHA256}
	if !ownerModeDecodeV3(r.OriginalCheckpointBytes, &oc, 8192) || !match(oc, pre) || oc.ObservedUnix > plan.ObservedUnix || oc.ExpiresUnix < plan.ExpiresUnix || !ownerModeDecodeV3(r.CurrentCheckpointBytes, &cc, 8192) || !match(cc, h) || cc.ObservedUnix > now || cc.ExpiresUnix < p.ExpiresUnix {
		return false
	}
	var ra stockUnequalReadApprovalV1
	if !rnDecodeV1(r.ReadApprovalOriginal, &ra, 8192) || ra != (stockUnequalReadApprovalV1{1, p.ReadApprovalRef, p.ActionRef, p.EffectID, p.PlanSHA256, p.ProofSHA256, p.OriginalWriterLeaseSHA256, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, p.LongOwnerID, p.ShortOwnerID, h, "bitdx_futures_v2_atomic_exit_recovery_reader", p.ExpiresUnix}) {
		return false
	}
	if r.PreSourceSeq != pre.SourceSequence || r.PreBookSeq != pre.BookSequence || hex.EncodeToString(r.PreSourceDigest) != pre.SourceSHA256 || hex.EncodeToString(r.PreBookDigest) != pre.BookSHA256 || r.PreSourceSeq == math.MaxInt64 || r.PreBookSeq == math.MaxInt64 || r.PostSourceSeq != r.PreSourceSeq+1 || r.PostBookSeq < r.PreBookSeq || r.PostBookSeq > r.PreBookSeq+1 || h.SourceSequence < r.PostSourceSeq || h.BookSequence < r.PostBookSeq {
		return false
	}
	post := pre
	post.SourceSequence, post.BookSequence, post.SourceSHA256, post.BookSHA256 = r.PostSourceSeq, r.PostBookSeq, hex.EncodeToString(r.PostSourceDigest), hex.EncodeToString(r.PostBookDigest)
	if post.SourceSHA256 == pre.SourceSHA256 || (post.BookSequence == pre.BookSequence) != (post.BookSHA256 == pre.BookSHA256) || (h.WriterGeneration == pre.WriterGeneration && h.SourceSequence == post.SourceSequence && h.SourceSHA256 != post.SourceSHA256) || (h.BookSequence == post.BookSequence && h.BookSHA256 != post.BookSHA256) {
		return false
	}
	receiptHash, eventHash := ownerModeDigestV3(r.ReceiptOriginal), ownerModeDigestV3(r.EventOriginal)
	var ev stockUnequalNativeEventV1
	if !rnDecodeV1(r.EventOriginal, &ev, 16384) || ev.Version != 1 || ev.Type != StockUnequalPairedTypeV1 || ev.Kind != "unequal-paired-outcome" || ev.ReleaseRef != pre.ReleaseRef || ev.ReleaseEpoch != pre.ReleaseEpoch || ev.Symbol != pre.Symbol || !ownerModeIDsV3(ev.Destination) || ev.PlanSHA256 != p.PlanSHA256 || ev.OutcomeSHA256 != receiptHash || ev.WriterID != pre.WriterID || ev.WriterGeneration != pre.WriterGeneration || ev.NativeTxID != receipt.NativeTxID {
		return false
	}
	orig, ok := stockUnequalReadImageV1(r.PostSourceOriginal, r.PostBookOriginal, post, plan, p.PlanSHA256, receiptHash, eventHash)
	if !ok {
		return false
	}
	m, e := CalculateStockUnequalPairedV1(plan)
	if e != nil {
		return false
	}
	var l, s StockUnequalLegOriginalV1
	if !rnDecodeV1(r.LongLegOriginal, &l, 16384) || !rnDecodeV1(r.ShortLegOriginal, &s, 16384) || !stockUnequalReadLegPostV1(orig, plan.First, m.Long, l) || !stockUnequalReadLegPostV1(orig, plan.Second, m.Short, s) {
		return false
	}
	pool, ok := orig.cust[plan.Clearing.OwnerID]
	if !ok || pool.CustodyRef != plan.Clearing.CustodyRef || pool.Version != receipt.PoolVersionAfter || pool.CustodySHA256 == plan.Clearing.CustodySHA256 {
		return false
	}
	// The current independently verified cumulative image retains the actual
	// original receipt/effect/event lineage. Historical originals never
	// imply current residual adoption or another authorized effect.
	_, ok = stockUnequalReadImageV1(r.CurrentSourceBytes, r.CurrentBookBytes, h, plan, p.PlanSHA256, receiptHash, eventHash)
	return ok
}
func DecodeStockUnequalOriginalReadbackV1(raw []byte, p StockUnequalOriginalReadPinV1, now int64) (StockUnequalOriginalReadbackV1, error) {
	var r StockUnequalOriginalReadbackV1
	p, ok := OwnStockUnequalOriginalReadPinV1(p)
	if !ok || now < 1 || now >= p.ExpiresUnix || len(raw) == 0 || len(raw) > StockUnequalOriginalReadMaxV1 || !ownerModeDecodeV3(bytes.Clone(raw), &r, StockUnequalOriginalReadMaxV1) || !checkStockUnequalOriginalReadV1(r, p, now) {
		return StockUnequalOriginalReadbackV1{}, ErrStockUnequalOriginalReadV1
	}
	return r, nil
}
func EncodeStockUnequalOriginalReadbackV1(r StockUnequalOriginalReadbackV1, p StockUnequalOriginalReadPinV1, now int64) ([]byte, error) {
	if !stockUnequalReadBoundV1(r) {
		return nil, ErrStockUnequalOriginalReadV1
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > StockUnequalOriginalReadMaxV1 {
		return nil, ErrStockUnequalOriginalReadV1
	}
	if _, e = DecodeStockUnequalOriginalReadbackV1(raw, p, now); e != nil {
		return nil, e
	}
	return raw, nil
}
