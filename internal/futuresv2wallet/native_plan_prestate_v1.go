package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"sort"
	"time"
)

const NativeStockPlanLaneV1 = "STOCK_ZERO_V3"
const NativePlanPreparationDomainV1 = "BITDX_FUTURES_NATIVE_PLAN_PREPARATION_V1\n"
const nativeStockCheckpointDomainV1 = "BITDX_FUTURES_V3_CHECKPOINT_V1\n"

// Independently provisioned current checkpoint role and exact expected head.
// Native prestate is a separate read-only operation: not original recovery,
// not a request supplied by an arbitrary user, and not execution authority.
type NativePlanPrestatePinV1 struct {
	Version                                                      int
	Lane, ReleaseRef, Symbol, WriterID, CheckpointRef            string
	ReleaseEpoch, WriterGeneration, SourceSequence, BookSequence int64
	SourceSHA256, BookSHA256, LeaseSHA256, CheckpointSignerRef   string
	CheckpointSigner                                             ed25519.PublicKey
	ExpiresUnix                                                  int64
}
type NativePlanCheckpointV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	Lane             string `json:"lane,omitempty"`
	CheckpointRef    string `json:"checkpointRef"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	ObservedUnix     int64  `json:"observedUnix"`
	ExpiresUnix      int64  `json:"expiresUnix"`
}
type nativePlanPrestateReadV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	Lane             string `json:"lane,omitempty"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
	SourceSequence   int64  `json:"sourceSequence"`
	BookSequence     int64  `json:"bookSequence"`
	SourceSHA256     string `json:"sourceSha256"`
	BookSHA256       string `json:"bookSha256"`
	SourceBytes      string `json:"sourceBytes"`
	BookBytes        string `json:"bookBytes"`
}
type NativePlanVerifiedPrestateV1 struct {
	pin           NativePlanPrestatePinV1
	checkpoint    NativePlanCheckpointV1
	currentRows   []OwnerModeRecoveryBookRowV3
	feeRows       []OwnerFeeRecoveryBookRowV5
	feeRecipients map[string]ownerFeeImageRecipientV5
	feeOutcomes   map[string]string
	custody       map[string]ownerModeRecoveryCustodyV3
	lots          map[string]ownerModeRecoveryLotV3
	effects       map[string]bool
	stockHistory  *nativeStockImmutableHistoryV1
	valid         bool
	cumulativeFee bool
}

func (v NativePlanVerifiedPrestateV1) CurrentBook(nowUnix int64) ([]OwnerModeRecoveryBookRowV3, bool) {
	if !v.valid || nowUnix < v.checkpoint.ObservedUnix || nowUnix >= v.checkpoint.ExpiresUnix || nowUnix >= v.pin.ExpiresUnix {
		return nil, false
	}
	return append([]OwnerModeRecoveryBookRowV3{}, v.currentRows...), true
}
func (v NativePlanVerifiedPrestateV1) ExpiryUnix() (int64, bool) {
	if !v.valid {
		return 0, false
	}
	return min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix), true
}
func nativePlanLaneV1(version int, lane, symbol string) (ownerModeScopeV3, string, bool) {
	switch version {
	case 3:
		return ownerModeStockScopeV3, nativeStockCheckpointDomainV1, lane == NativeStockPlanLaneV1 && ownerModeStockV3(symbol)
	case 4:
		return ownerModeBI2XScopeV1, BI2XAtomicCheckpointDomainV1, lane == BI2XAtomicCustodyLaneV1 && ownerModeScopeSymbolV3(ownerModeBI2XScopeV1, symbol)
	case 5:
		return ownerModeStockScopeV3, OwnerFeeCheckpointDomainV5, lane == OwnerFeeLaneV1 && ownerModeStockV3(symbol)
	default:
		return ownerModeStockScopeV3, "", false
	}
}
func VerifyNativePlanPrestateV1(pin NativePlanPrestatePinV1, readerRaw, checkpointRaw, signature []byte, nowUnix int64) (NativePlanVerifiedPrestateV1, error) {
	return verifyNativePlanPrestateModeV1(pin, readerRaw, checkpointRaw, signature, nowUnix, false)
}

// Explicit protected V5 current source after fee exits. Old V3/V4/V5
// entry points retain strict prior source grammar.
func VerifyNativeFeeCumulativePrestateV1(pin NativePlanPrestatePinV1, readerRaw, checkpointRaw, signature []byte, nowUnix int64) (NativePlanVerifiedPrestateV1, error) {
	if pin.Version != 5 || pin.Lane != OwnerFeeLaneV1 {
		return NativePlanVerifiedPrestateV1{}, ErrOwnerModeInvalidV3
	}
	return verifyNativePlanPrestateModeV1(pin, readerRaw, checkpointRaw, signature, nowUnix, true)
}
func verifyNativePlanPrestateModeV1(pin NativePlanPrestatePinV1, readerRaw, checkpointRaw, signature []byte, nowUnix int64, cumulative bool) (NativePlanVerifiedPrestateV1, error) {
	var zero NativePlanVerifiedPrestateV1
	scope, domain, ok := nativePlanLaneV1(pin.Version, pin.Lane, pin.Symbol)
	if !ok || len(pin.CheckpointSigner) != ed25519.PublicKeySize || len(readerRaw) == 0 || len(readerRaw) > 4<<20 || len(checkpointRaw) == 0 || len(checkpointRaw) > 8192 || len(signature) != ed25519.SignatureSize || nowUnix < 1 || nowUnix >= pin.ExpiresUnix {
		return zero, ErrOwnerModeInvalidV3
	}
	pin.CheckpointSigner = bytes.Clone(pin.CheckpointSigner)
	readerRaw, checkpointRaw, signature = bytes.Clone(readerRaw), bytes.Clone(checkpointRaw), bytes.Clone(signature)
	if bytes.Equal(pin.CheckpointSigner, make([]byte, 32)) || !ownerModeIDsV3(pin.ReleaseRef, pin.WriterID, pin.CheckpointRef, pin.CheckpointSignerRef) || pin.ReleaseEpoch < 1 || pin.WriterGeneration < 1 || pin.SourceSequence < 1 || pin.BookSequence < 1 || !ownerModeDigestsV3(pin.SourceSHA256, pin.BookSHA256, pin.LeaseSHA256) {
		return zero, ErrOwnerModeInvalidV3
	}
	var c NativePlanCheckpointV1
	if !ownerModeDecodeV3(checkpointRaw, &c, 8192) || !ed25519.Verify(pin.CheckpointSigner, append([]byte(domain), checkpointRaw...), signature) || c.Version != pin.Version || c.CheckpointRef != pin.CheckpointRef || c.ReleaseRef != pin.ReleaseRef || c.ReleaseEpoch != pin.ReleaseEpoch || c.Symbol != pin.Symbol || c.WriterID != pin.WriterID || c.WriterGeneration != pin.WriterGeneration || c.SourceSequence != pin.SourceSequence || c.BookSequence != pin.BookSequence || c.SourceSHA256 != pin.SourceSHA256 || c.BookSHA256 != pin.BookSHA256 || c.ObservedUnix < 1 || c.ObservedUnix > nowUnix || c.ObservedUnix > 999999999999 || c.ExpiresUnix <= nowUnix || c.ExpiresUnix > 999999999999 || c.ExpiresUnix > pin.ExpiresUnix {
		return zero, ErrOwnerModeInvalidV3
	}
	var r nativePlanPrestateReadV1
	keys := []string{"version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "sourceSha256", "bookSha256", "sourceBytes", "bookBytes"}
	switch pin.Version {
	case 3:
		if c.CustodyLane != "" || c.Lane != "" {
			return zero, ErrOwnerModeInvalidV3
		}
	case 4:
		keys = append(keys, "custodyLane")
		if c.CustodyLane != pin.Lane || c.Lane != "" {
			return zero, ErrOwnerModeInvalidV3
		}
	case 5:
		keys = append(keys, "lane")
		if c.Lane != pin.Lane || c.CustodyLane != "" {
			return zero, ErrOwnerModeInvalidV3
		}
	}
	if !ownerModeReadObjectV3(readerRaw, &r, keys...) || r.Version != c.Version || r.CustodyLane != c.CustodyLane || r.Lane != c.Lane || r.ReleaseRef != c.ReleaseRef || r.ReleaseEpoch != c.ReleaseEpoch || r.Symbol != c.Symbol || r.WriterID != c.WriterID || r.WriterGeneration != c.WriterGeneration || r.SourceSequence != c.SourceSequence || r.BookSequence != c.BookSequence || r.SourceSHA256 != c.SourceSHA256 || r.BookSHA256 != c.BookSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	b, ok := ownerModeRecoveryB64V3(r.BookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(b) != c.BookSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	maxSource := ownerModeMaxRecoverySourceV3
	if pin.Version == 5 {
		maxSource = ownerFeeRecoverySourceMaxV5
	}
	s, ok := ownerModeRecoveryB64V3(r.SourceBytes, maxSource)
	if !ok || ownerModeDigestV3(s) != c.SourceSHA256 {
		return zero, ErrOwnerModeInvalidV3
	}
	v := NativePlanVerifiedPrestateV1{pin: pin, checkpoint: c, effects: map[string]bool{}, valid: true, cumulativeFee: cumulative}
	if pin.Version == 5 {
		contextOnly := OwnerModePlanV3{Intent: OwnerModeIntentV3{ReleaseRef: c.ReleaseRef, ReleaseEpoch: c.ReleaseEpoch, Symbol: c.Symbol}, WriterID: c.WriterID, WriterGeneration: c.WriterGeneration}
		image, ok := readOwnerFeeNativeImagesModeV5(contextOnly, ownerFeeRecoveryReadV5{PostSourceSequence: c.SourceSequence, PostBookSequence: c.BookSequence, PostBookSHA256: c.BookSHA256}, b, s, false, cumulative)
		if !ok {
			return zero, ErrOwnerModeInvalidV3
		}
		v.feeRows = image.book
		v.feeRecipients = image.recipients
		// The exact already verified native fee source carries immutable
		// original outcome heads. Keep them solely for local store fencing.
		var native ownerFeeRecoverySourceV5
		if json.Unmarshal(s, &native) != nil {
			return zero, ErrOwnerModeInvalidV3
		}
		v.feeOutcomes = map[string]string{}
		for _, raw := range native.Outcomes {
			var o ownerFeeImageOutcomeV5
			if !ownerModeReadObjectV3(raw, &o, "outerPlanSha256", "outcomeSha256") || !ownerModeDigestsV3(o.OuterPlanSHA256, o.OutcomeSHA256) || v.feeOutcomes[o.OuterPlanSHA256] != "" {
				return zero, ErrOwnerModeInvalidV3
			}
			v.feeOutcomes[o.OuterPlanSHA256] = o.OutcomeSHA256
		}
		v.currentRows = make([]OwnerModeRecoveryBookRowV3, 0, len(image.book))
		for _, r := range image.book {
			v.currentRows = append(v.currentRows, r.OwnerModeRecoveryBookRowV3)
		}
		v.custody = image.custody
		v.lots = image.lots
		for _, e := range image.effects {
			v.effects[e.EffectID] = true
		}
	} else {
		image, ok := readOwnerModeNativeImagesInScopeV3(c.ReleaseRef, c.Symbol, c.WriterID, c.ReleaseEpoch, c.WriterGeneration, ownerModeRecoveryReadV3{PostSourceSequence: c.SourceSequence, PostBookSequence: c.BookSequence, PostBookSHA256: c.BookSHA256}, b, s, scope, false)
		if !ok {
			return zero, ErrOwnerModeInvalidV3
		}
		v.currentRows = image.book
		v.custody = image.cust
		v.lots = image.lots
		for id := range image.effects {
			v.effects[id] = true
		}
		// Retain actual immutable STOCK V3 history tuples from the exact
		// already signed source; no change to accepted old wire fields.
		if pin.Version == 3 {
			history, ok := readNativeStockImmutableHistoryV1(s)
			if !ok {
				return zero, ErrOwnerModeInvalidV3
			}
			v.stockHistory = history
		}
	}
	return v, nil
}

// An externally supplied allocation is not a maker approval. Every ID is
// specifically preallocated by the admitted preparation authority; final
// native signatures still bind the resulting exact canonical plan.
type NativePlanFillAllocationV1 struct {
	MakerOrderID        string `json:"makerOrderId"`
	MakerVersion        int64  `json:"makerVersion"`
	EffectID            string `json:"effectId"`
	TradeID             string `json:"tradeId"`
	EvidenceID          string `json:"evidenceId"`
	EvidenceSHA256      string `json:"evidenceSha256"`
	MakerFeeTermsSHA256 string `json:"makerFeeTermsSha256"`
}
type NativePlanPreparationV1 struct {
	Version             int                          `json:"version"`
	Lane                string                       `json:"lane"`
	GrantRef            string                       `json:"grantRef"`
	SignerRef           string                       `json:"signerRef"`
	Intent              OwnerModeIntentV3            `json:"intent"`
	IntentSHA256        string                       `json:"intentSha256"`
	PlanRef             string                       `json:"planRef"`
	ApprovalRef         string                       `json:"approvalRef"`
	ApprovalSHA256      string                       `json:"approvalSha256"`
	WriterID            string                       `json:"writerId"`
	WriterGeneration    int64                        `json:"writerGeneration"`
	CheckpointRef       string                       `json:"checkpointRef"`
	SourceSequence      int64                        `json:"sourceSequence"`
	BookSequence        int64                        `json:"bookSequence"`
	SourceSHA256        string                       `json:"sourceSha256"`
	BookSHA256          string                       `json:"bookSha256"`
	LeaseSHA256         string                       `json:"leaseSha256"`
	ReserveEffectID     string                       `json:"reserveEffectId"`
	RemainderEffectID   string                       `json:"remainderEffectId"`
	Fills               []NativePlanFillAllocationV1 `json:"fills"`
	MarkSHA256          string                       `json:"markSha256"`
	TakerFeeTermsSHA256 string                       `json:"takerFeeTermsSha256"`
	ObservedUnix        int64                        `json:"observedUnix"`
	ExpiresUnix         int64                        `json:"expiresUnix"`
}
type NativePlanPreparationPinV1 struct {
	SignerRef, GrantRef, IntentSHA256 string
	Signer                            ed25519.PublicKey
}

// Original fee terms are bytes independently identified by the preparation
// request, not rates fabricated by a planner. Native separate fee policy and
// owner/maker signatures still apply to its final exact result.
type NativePlanPreparationTermsV1 struct {
	Taker  []byte
	Makers [][]byte
}
type NativePlanPreparationMarkV1 struct {
	Mark      BI2XAtomicNativeMarkV1
	Signature []byte
	// These must be independently configured and originate from the actual
	// protected standing reader in the engine binding, never a user quote.
	MarkSignerRef, HostRef, ReaderPolicySHA256 string
	MarkSigner                                 ed25519.PublicKey
	Observation                                BI2XStandingObservationV1
	NowMillis                                  int64
}

// Exact native command bytes, not a generated approval or a new effect ID.
// All IDs in these fields have already passed the native ASCII wire grammar.
type nativePlanCommandV1 struct {
	Version          int    `json:"version"`
	CustodyLane      string `json:"custodyLane,omitempty"`
	PlanRef          string `json:"planRef"`
	IntentSHA256     string `json:"intentSha256"`
	MarkSHA256       string `json:"markSha256,omitempty"`
	EffectID         string `json:"effectId"`
	Kind             string `json:"kind"`
	Symbol           string `json:"symbol"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	WriterGeneration int64  `json:"writerGeneration"`
	OrderID          string `json:"orderId"`
	OwnerID          string `json:"ownerId"`
	MakerOrderID     string `json:"makerOrderId"`
	MakerOwnerID     string `json:"makerOwnerId"`
	MakerVersion     int64  `json:"makerVersion"`
	TradeID          string `json:"tradeId"`
	EvidenceID       string `json:"evidenceId"`
	QtyRaw           int64  `json:"qtyRaw"`
	PriceRaw         int64  `json:"priceRaw"`
}

func nativePlanExpectedEffectV1(g NativePlanPreparationV1, id, kind string, m OwnerModeRecoveryBookRowV3, a NativePlanFillAllocationV1, q, px int64) (OwnerModeEffectV3, bool) {
	v := nativePlanCommandV1{Version: g.Intent.Version, PlanRef: g.PlanRef, IntentSHA256: g.IntentSHA256, EffectID: id, Kind: kind, Symbol: g.Intent.Symbol, ReleaseRef: g.Intent.ReleaseRef, ReleaseEpoch: g.Intent.ReleaseEpoch, WriterGeneration: g.WriterGeneration, OrderID: g.Intent.OrderID, OwnerID: g.Intent.OwnerID, MakerOrderID: m.ID, MakerOwnerID: m.Account, MakerVersion: m.Version, TradeID: a.TradeID, EvidenceID: a.EvidenceID, QtyRaw: q, PriceRaw: px}
	if g.Lane == BI2XAtomicCustodyLaneV1 {
		v.CustodyLane = g.Lane
		v.MarkSHA256 = g.MarkSHA256
	}
	raw, e := json.Marshal(v)
	return OwnerModeEffectV3{EffectID: id, CommandSHA256: ownerModeDigestV3(raw)}, e == nil && len(raw) > 0 && len(raw) <= 4096 && ownerModeIDsV3(id)
}

// Read-only price/FIFO results are independently determined from the exact
// signed native Book. The engine must additionally compare its real private
// serialized Book traversal to these results before exposing the proposal.
type NativePlanPreparedV1 struct {
	Core OwnerModePlanV3
	Raw  []byte
}

func PrepareNativeOwnerModeV1(v NativePlanVerifiedPrestateV1, pin NativePlanPreparationPinV1, grantRaw, signature []byte, terms NativePlanPreparationTermsV1, mark *NativePlanPreparationMarkV1, nowUnix int64) (NativePlanPreparedV1, error) {
	if v.cumulativeFee {
		return NativePlanPreparedV1{}, ErrOwnerModeInvalidV3
	}
	return prepareNativeOwnerModeRecipientV1(v, pin, grantRaw, signature, terms, mark, nowUnix, false)
}

// Current-recipient proposal only: original immutable fee economics remain
// exact; separately signed actual posting-recipient proof must still bind
// this exact proposal and current native source before native execution.
func PrepareNativeOwnerFeeCurrentRecipientV1(v NativePlanVerifiedPrestateV1, pin NativePlanPreparationPinV1, grantRaw, signature []byte, terms NativePlanPreparationTermsV1, nowUnix int64) (NativePlanPreparedV1, error) {
	if v.pin.Version != 5 || v.pin.Lane != OwnerFeeLaneV1 || v.cumulativeFee {
		return NativePlanPreparedV1{}, ErrOwnerModeInvalidV3
	}
	return prepareNativeOwnerModeRecipientV1(v, pin, grantRaw, signature, terms, nil, nowUnix, true)
}

// Explicit unsigned proposal for the cumulative V5 source, including
// original fee exits. Requires the separately verified cumulative prestate.
func PrepareNativeOwnerFeeCumulativeV1(v NativePlanVerifiedPrestateV1, pin NativePlanPreparationPinV1, grantRaw, signature []byte, terms NativePlanPreparationTermsV1, nowUnix int64) (NativePlanPreparedV1, error) {
	if !v.cumulativeFee || v.pin.Version != 5 || v.pin.Lane != OwnerFeeLaneV1 {
		return NativePlanPreparedV1{}, ErrOwnerModeInvalidV3
	}
	return prepareNativeOwnerModeRecipientV1(v, pin, grantRaw, signature, terms, nil, nowUnix, true)
}
func prepareNativeOwnerModeRecipientV1(v NativePlanVerifiedPrestateV1, pin NativePlanPreparationPinV1, grantRaw, signature []byte, terms NativePlanPreparationTermsV1, mark *NativePlanPreparationMarkV1, nowUnix int64, current bool) (NativePlanPreparedV1, error) {
	var zero NativePlanPreparedV1
	deny := ErrOwnerModeInvalidV3
	if !v.valid || len(pin.Signer) != 32 || len(grantRaw) == 0 || len(grantRaw) > 128<<10 || len(signature) != 64 || nowUnix < 1 {
		return zero, deny
	}
	if len(terms.Taker) > feeMaxTermsBytesV1 || len(terms.Makers) > OwnerModeMaxFillsV3 {
		return zero, deny
	}
	for _, mr := range terms.Makers {
		if len(mr) > feeMaxTermsBytesV1 {
			return zero, deny
		}
	}
	terms.Taker = bytes.Clone(terms.Taker)
	ownedMakers := make([][]byte, len(terms.Makers))
	for j, mr := range terms.Makers {
		ownedMakers[j] = bytes.Clone(mr)
	}
	terms.Makers = ownedMakers
	if mark != nil {
		if len(mark.Signature) != 64 || len(mark.MarkSigner) != 32 {
			return zero, deny
		}
		owned := *mark
		owned.Signature = bytes.Clone(mark.Signature)
		owned.MarkSigner = bytes.Clone(mark.MarkSigner)
		mark = &owned
	}
	pin.Signer = bytes.Clone(pin.Signer)
	grantRaw = bytes.Clone(grantRaw)
	signature = bytes.Clone(signature)
	if !ownerModeIDsV3(pin.SignerRef, pin.GrantRef) || !ownerModeDigestsV3(pin.IntentSHA256) || pin.SignerRef == v.pin.CheckpointSignerRef || bytes.Equal(pin.Signer, v.pin.CheckpointSigner) || bytes.Equal(pin.Signer, make([]byte, 32)) {
		return zero, deny
	}
	var g NativePlanPreparationV1
	if !ownerModeDecodeV3(grantRaw, &g, 128<<10) || !ed25519.Verify(pin.Signer, append([]byte(NativePlanPreparationDomainV1), grantRaw...), signature) || g.Version != 1 || g.GrantRef != pin.GrantRef || g.SignerRef != pin.SignerRef || g.IntentSHA256 != pin.IntentSHA256 || g.Lane != v.pin.Lane || g.WriterID != v.pin.WriterID || g.WriterGeneration != v.pin.WriterGeneration || g.CheckpointRef != v.pin.CheckpointRef || g.SourceSequence != v.pin.SourceSequence || g.BookSequence != v.pin.BookSequence || g.SourceSHA256 != v.pin.SourceSHA256 || g.BookSHA256 != v.pin.BookSHA256 || g.LeaseSHA256 != v.pin.LeaseSHA256 || g.Fills == nil || len(g.Fills) > OwnerModeMaxFillsV3 || !ownerModeIDsV3(g.PlanRef, g.ApprovalRef) || !ownerModeDigestsV3(g.ApprovalSHA256) || g.ObservedUnix < v.checkpoint.ObservedUnix || g.ObservedUnix > nowUnix || g.ExpiresUnix <= nowUnix || g.ExpiresUnix > min(v.pin.ExpiresUnix, v.checkpoint.ExpiresUnix) {
		return zero, deny
	}
	i := g.Intent
	scope, _, ok := nativePlanLaneV1(v.pin.Version, v.pin.Lane, v.pin.Symbol)
	if !ok || i.ReduceOnly || i.ReleaseRef != v.pin.ReleaseRef || i.ReleaseEpoch != v.pin.ReleaseEpoch || i.Symbol != v.pin.Symbol || i.validateEnvelopeInScopeV3(scope) != nil || g.ObservedUnix < i.NotBeforeUnix || g.ExpiresUnix > i.ExpiresUnix {
		return zero, deny
	}
	d, e := ownerModeIntentDigestInScopeV3(i, scope)
	if e != nil || d != g.IntentSHA256 {
		return zero, deny
	}
	c, exists := v.custody[i.OwnerID]
	if !exists || c.CustodyRef != i.CustodyRef || c.Version != i.CustodyVersion || c.CustodySHA256 != i.CustodySHA256 {
		return zero, deny
	}
	opposed := func(owner, side string) bool {
		for _, l := range v.lots {
			if l.Account == owner && l.Side != side {
				return true
			}
		}
		return false
	}
	if opposed(i.OwnerID, i.Side) {
		return zero, deny
	}
	// An already resting order ID cannot be proposed again. The executor
	// must independently enforce historical cross-mode identity as well.
	opposite := make([]OwnerModeRecoveryBookRowV3, 0, len(v.currentRows))
	for _, r := range v.currentRows {
		if r.ID == i.OrderID {
			return zero, deny
		}
		if r.Side != i.Side {
			opposite = append(opposite, r)
		}
	}
	// Original complete image was verified ordered by CreatedNS,ID; stable
	// price ordering preserves exact FIFO for equal prices.
	sort.SliceStable(opposite, func(a, b int) bool {
		if i.Side == "LONG" {
			return opposite[a].PriceRaw < opposite[b].PriceRaw
		}
		return opposite[a].PriceRaw > opposite[b].PriceRaw
	})
	core := OwnerModePlanV3{Version: i.Version, PlanRef: g.PlanRef, Intent: i, IntentSHA256: g.IntentSHA256, ApprovalRef: g.ApprovalRef, ApprovalSHA256: g.ApprovalSHA256, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration, CheckpointRef: g.CheckpointRef, CheckpointSequence: g.SourceSequence, SourceHeadSHA256: g.SourceSHA256, BookHeadSHA256: g.BookSHA256, BookSequence: g.BookSequence, ObservedUnix: g.ObservedUnix, ExpiresUnix: g.ExpiresUnix, Fills: []OwnerModeFillV3{}}
	if ownerModeRestingInScopeV3(scope, i) {
		if len(opposite) > 0 {
			core.BestOpposingPriceRaw = opposite[0].PriceRaw
		}
		crossing := core.BestOpposingPriceRaw > 0 && ((i.Side == "LONG" && core.BestOpposingPriceRaw <= i.LimitPriceRaw) || (i.Side == "SHORT" && core.BestOpposingPriceRaw >= i.LimitPriceRaw))
		if crossing {
			if !i.PostOnly {
				return zero, deny
			}
			core.RefusalReason = "POST_ONLY_CROSS"
		}
	} else {
		remaining := i.QtyRaw
		bound := i.LimitPriceRaw
		if i.OrderType == "MARKET" {
			bound = i.MarketWorstPriceRaw
		}
		for _, r := range opposite {
			if (i.Side == "LONG" && r.PriceRaw > bound) || (i.Side == "SHORT" && r.PriceRaw < bound) {
				break
			}
			// Never skip a higher-priority price that exceeds the approved risk
			// cap, nor an owned maker. Refuse this entire proposal.
			if !i.acceptsPriceV3(r.PriceRaw) || r.Account == i.OwnerID || len(core.Fills) == OwnerModeMaxFillsV3 {
				return zero, deny
			}
			q := min(remaining, r.RemainingRaw)
			if q < 1 {
				return zero, deny
			}
			remaining -= q
			core.Fills = append(core.Fills, OwnerModeFillV3{MakerOrderID: r.ID, MakerOwnerID: r.Account, MakerOrderVersion: r.Version, MakerCustodyVersion: r.CustodyVersion, MakerCustodySHA256: r.CustodySHA256, MakerPolicySHA256: r.PolicySHA256, MakerSide: r.Side, MakerAvailableQtyRaw: r.RemainingRaw, PriceRaw: r.PriceRaw, QtyRaw: q})
			if remaining == 0 {
				break
			}
		}
		core.MatchableQtyRaw = i.QtyRaw - remaining
		if i.TimeInForce == "FOK" && remaining != 0 {
			core.RefusalReason = "FOK_UNFILLABLE"
			core.Fills = []OwnerModeFillV3{}
		}
	}
	use := map[string]bool{}
	claim := func(id string) bool {
		if !ownerModeIDsV3(id) || use[id] || v.effects[id] {
			return false
		}
		use[id] = true
		return true
	}
	if len(g.Fills) != len(core.Fills) {
		return zero, deny
	}
	if core.RefusalReason != "" {
		if g.ReserveEffectID != "" || g.RemainderEffectID != "" {
			return zero, deny
		}
	} else {
		if !claim(g.ReserveEffectID) {
			return zero, deny
		}
		a, ok := nativePlanExpectedEffectV1(g, g.ReserveEffectID, "reserve", OwnerModeRecoveryBookRowV3{}, NativePlanFillAllocationV1{}, i.QtyRaw, i.MaxPriceRaw)
		if !ok {
			return zero, deny
		}
		core.Reserve = &a
		remaining := i.QtyRaw
		for j := range core.Fills {
			f, a := &core.Fills[j], g.Fills[j]
			if opposed(f.MakerOwnerID, f.MakerSide) {
				return zero, deny
			}
			if a.MakerOrderID != f.MakerOrderID || a.MakerVersion != f.MakerOrderVersion || !claim(a.EffectID) || !claim(a.TradeID) || !claim(a.EvidenceID) || !ownerModeDigestsV3(a.EvidenceSHA256) {
				return zero, deny
			}
			if _, exists := v.lots[a.TradeID+":LONG"]; exists {
				return zero, deny
			}
			if _, exists := v.lots[a.TradeID+":SHORT"]; exists {
				return zero, deny
			}
			f.TradeID, f.EvidenceID, f.EvidenceSHA256 = a.TradeID, a.EvidenceID, a.EvidenceSHA256
			ef, ok := nativePlanExpectedEffectV1(g, a.EffectID, "execute", OwnerModeRecoveryBookRowV3{ID: f.MakerOrderID, Account: f.MakerOwnerID, Version: f.MakerOrderVersion}, a, f.QtyRaw, f.PriceRaw)
			if !ok {
				return zero, deny
			}
			f.Effect = ef
			remaining -= f.QtyRaw
		}
		if !ownerModeRestingInScopeV3(scope, i) && i.TimeInForce == "IOC" && remaining > 0 {
			if !claim(g.RemainderEffectID) {
				return zero, deny
			}
			ef, ok := nativePlanExpectedEffectV1(g, g.RemainderEffectID, "cancel", OwnerModeRecoveryBookRowV3{}, NativePlanFillAllocationV1{}, remaining, 0)
			if !ok {
				return zero, deny
			}
			core.Remainder = &ef
		} else if g.RemainderEffectID != "" {
			return zero, deny
		}
	}
	if core.validateEnvelopeInScopeV3(scope) != nil {
		return zero, deny
	}
	switch v.pin.Version {
	case 3:
		if mark != nil || g.MarkSHA256 != "" || g.TakerFeeTermsSHA256 != "" || len(terms.Taker) != 0 || len(terms.Makers) != 0 {
			return zero, deny
		}
		for _, a := range g.Fills {
			if a.MakerFeeTermsSHA256 != "" {
				return zero, deny
			}
		}
		raw, e := EncodeOwnerModePlanV3(core)
		if e != nil {
			return zero, e
		}
		return NativePlanPreparedV1{core, raw}, nil
	case 4:
		if mark == nil || len(mark.Signature) != 64 || len(mark.MarkSigner) != 32 || mark.NowMillis/1000 != nowUnix || !ownerModeDigestsV3(g.MarkSHA256) || g.TakerFeeTermsSHA256 != "" || len(terms.Taker) != 0 || len(terms.Makers) != 0 {
			return zero, deny
		}
		for _, a := range g.Fills {
			if a.MakerFeeTermsSHA256 != "" {
				return zero, deny
			}
		}
		// The engine must additionally verify the independently pinned mark key
		// and actual same standing-reader observation, not a caller-supplied mark.
		p := BI2XAtomicPlanV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Plan: core, Mark: mark.Mark, MarkSHA256: g.MarkSHA256, MarkSignature: bytes.Clone(mark.Signature)}
		markKey := mark.MarkSigner
		if mark.MarkSignerRef == pin.SignerRef || mark.MarkSignerRef == v.pin.CheckpointSignerRef || bytes.Equal(markKey, pin.Signer) || bytes.Equal(markKey, v.pin.CheckpointSigner) || VerifyBI2XAtomicMarkV1(p, mark.Observation, mark.MarkSignerRef, mark.HostRef, mark.ReaderPolicySHA256, markKey, time.UnixMilli(mark.NowMillis)) != nil {
			return zero, deny
		}
		raw, e := EncodeBI2XAtomicPlanV1(p)
		if e != nil {
			return zero, e
		}
		return NativePlanPreparedV1{core, raw}, nil
	case 5:
		if mark != nil || g.MarkSHA256 != "" || len(terms.Taker) == 0 || len(terms.Taker) > feeMaxTermsBytesV1 || len(terms.Makers) != len(core.Fills) || ownerModeDigestV3(terms.Taker) != g.TakerFeeTermsSHA256 {
			return zero, deny
		}
		tr := terms.Taker
		taker, e := DecodeOwnerFeeTermsV1(tr)
		if e != nil {
			return zero, e
		}
		currentRecipients := func(t OwnerFeeTermsV1) bool {
			match := func(r OwnerFeeRecipientV1) bool {
				x, ok := v.feeRecipients[i.Symbol+"\x00"+r.RecipientID]
				if !ok {
					return false
				}
				actual := x.head().Recipient
				if !current {
					return actual == r
				}
				// Only mutable head advance is admitted on this explicit unsigned
				// proposal path; immutable identity and original terms never change.
				return sameFeeRecipientIdentityV1(r, actual) && actual.CustodyVersion >= r.CustodyVersion && (actual.CustodyVersion != r.CustodyVersion || actual.CustodySHA256 == r.CustodySHA256)
			}
			return match(t.Treasury) && (t.Referral == nil || match(*t.Referral))
		}
		if !currentRecipients(taker) {
			return zero, deny
		}
		raw, e := EncodeOwnerModePlanV3(core)
		if e != nil {
			return zero, e
		}
		p := OwnerFeePlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerPlan: raw, InnerPlanSHA256: ownerModeDigestV3(raw), TakerTerms: tr, TakerTermsSHA256: g.TakerFeeTermsSHA256, Fills: []OwnerFeeFillV1{}}
		if core.Reserve != nil {
			p.OpeningFeeReserveRaw, ok = taker.OpeningFeeReserve(i.QtyRaw, i.MaxPriceRaw)
			if !ok {
				return zero, deny
			}
		}
		for j, f := range core.Fills {
			mr := terms.Makers[j]
			a := g.Fills[j]
			if len(mr) == 0 || len(mr) > feeMaxTermsBytesV1 || ownerModeDigestV3(mr) != a.MakerFeeTermsSHA256 {
				return zero, deny
			}

			maker, e := DecodeOwnerFeeTermsV1(mr)
			if e != nil || !currentRecipients(maker) {
				return zero, deny
			}
			// Actual resting maker's immutable original fee terms are retained in
			// the V5 Book. Neither current taker nor a newer rate can substitute.
			matched := false
			for _, r := range v.feeRows {
				if r.ID == f.MakerOrderID && r.OpeningFeeTermsSHA256 == a.MakerFeeTermsSHA256 {
					matched = true
					break
				}
			}
			if !matched {
				return zero, deny
			}
			ma, mok := maker.Allocation("MAKER", f.QtyRaw, f.PriceRaw)
			ta, tok := taker.Allocation("TAKER", f.QtyRaw, f.PriceRaw)
			if !mok || !tok {
				return zero, deny
			}
			p.Fills = append(p.Fills, OwnerFeeFillV1{EffectID: f.Effect.EffectID, MakerTerms: mr, MakerTermsSHA256: a.MakerFeeTermsSHA256, MakerAllocation: ma, TakerAllocation: ta})
		}
		var out []byte
		if current {
			out, e = EncodeOwnerFeeCurrentRecipientPlanProposalV1(p)
		} else {
			out, e = EncodeOwnerFeePlanV1(p)
		}
		if e != nil {
			return zero, e
		}
		return NativePlanPreparedV1{core, out}, nil
	}
	return zero, deny
}

// A separately signed current posting-recipient proof for the exact
// unsigned proposal must additionally match the actual signed native
// prestate read, not just a consistent roster of claimed recipient rows.
// This remains proof only; native final owner/maker/policy authorization
// and same-transaction current source/receipt guards independently apply.
func VerifyOwnerFeeCurrentRecipientsAgainstPrestateV1(v NativePlanVerifiedPrestateV1, planRaw, proofRaw, signature []byte, signer OwnerFeeSignerPinV1, nowUnix int64) (VerifiedOwnerFeeCurrentRecipientsV1, error) {
	if v.cumulativeFee {
		return VerifiedOwnerFeeCurrentRecipientsV1{}, ErrOwnerModeInvalidV3
	}
	return verifyOwnerFeeRecipientsAgainstPrestateModeV1(v, planRaw, proofRaw, signature, signer, nowUnix)
}
func VerifyOwnerFeeRecipientsAgainstCumulativePrestateV1(v NativePlanVerifiedPrestateV1, planRaw, proofRaw, signature []byte, signer OwnerFeeSignerPinV1, nowUnix int64) (VerifiedOwnerFeeCurrentRecipientsV1, error) {
	if !v.cumulativeFee {
		return VerifiedOwnerFeeCurrentRecipientsV1{}, ErrOwnerModeInvalidV3
	}
	return verifyOwnerFeeRecipientsAgainstPrestateModeV1(v, planRaw, proofRaw, signature, signer, nowUnix)
}
func verifyOwnerFeeRecipientsAgainstPrestateModeV1(v NativePlanVerifiedPrestateV1, planRaw, proofRaw, signature []byte, signer OwnerFeeSignerPinV1, nowUnix int64) (VerifiedOwnerFeeCurrentRecipientsV1, error) {
	var zero VerifiedOwnerFeeCurrentRecipientsV1
	if !v.valid || v.pin.Version != 5 || v.pin.Lane != OwnerFeeLaneV1 || nowUnix < v.checkpoint.ObservedUnix || nowUnix >= v.checkpoint.ExpiresUnix || nowUnix >= v.pin.ExpiresUnix || len(signer.Key) != 32 {
		return zero, ErrOwnerModeInvalidV3
	}
	signer.Key = bytes.Clone(signer.Key)
	if signer.Ref == v.pin.CheckpointSignerRef || bytes.Equal(signer.Key, v.pin.CheckpointSigner) {
		return zero, ErrOwnerModeInvalidV3
	}
	proof, e := VerifyOwnerFeeCurrentRecipientProofV1(planRaw, proofRaw, signature, signer, v.pin.LeaseSHA256, nowUnix)
	if e != nil || proof.proof.ReleaseRef != v.pin.ReleaseRef || proof.proof.ReleaseEpoch != v.pin.ReleaseEpoch || proof.proof.Symbol != v.pin.Symbol || proof.proof.WriterID != v.pin.WriterID || proof.proof.WriterGeneration != v.pin.WriterGeneration || proof.proof.CheckpointRef != v.pin.CheckpointRef || proof.proof.SourceSequence != v.pin.SourceSequence || proof.proof.BookSequence != v.pin.BookSequence || proof.proof.SourceSHA256 != v.pin.SourceSHA256 || proof.proof.BookSHA256 != v.pin.BookSHA256 || proof.proof.ExpiresUnix > min(v.checkpoint.ExpiresUnix, v.pin.ExpiresUnix) {
		return zero, ErrOwnerModeInvalidV3
	}
	for id, h := range proof.heads {
		actual, ok := v.feeRecipients[v.pin.Symbol+"\x00"+id]
		if !ok || actual.head() != h {
			return zero, ErrOwnerModeInvalidV3
		}
	}
	return proof, nil
}
