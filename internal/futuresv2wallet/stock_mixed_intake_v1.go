package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math"
)

const (
	StockMixedExecutionPlanKindV1     = "STOCK_MIXED_V3_EXECUTION_PLAN"
	StockMixedOpenerConsentKindV1     = "STOCK_MIXED_V3_OPENER_CONSENT"
	StockMixedOrdinaryPoolKindV1      = "STOCK_MIXED_V3_ORDINARY_POOL_PROOF"
	StockMixedPublicationKindV1       = "STOCK_MIXED_V3_PUBLICATION_APPROVAL"
	StockMixedExecutionPlanDomainV1   = "BITDX_FUTURES_STOCK_MIXED_V3_EXECUTION_PLAN_V1\n"
	StockMixedOpenerConsentDomainV1   = "BITDX_FUTURES_STOCK_MIXED_V3_OPENER_CONSENT_V1\n"
	StockMixedOrdinaryPoolDomainV1    = "BITDX_FUTURES_STOCK_MIXED_V3_ORDINARY_POOL_PROOF_V1\n"
	StockMixedPublicationDomainV1     = "BITDX_FUTURES_STOCK_MIXED_V3_PUBLICATION_APPROVAL_V1\n"
	StockMixedPublicationReaderRoleV1 = "bitdx_futures_v3_mixed_publication_reader"
)

var stockMixedSymbolsV1 = [...]string{
	"ADA-BI2XUSD", "AVAX-BI2XUSD", "BTC-BI2XUSD", "DOGE-BI2XUSD", "ETH-BI2XUSD",
	"LINK-BI2XUSD", "SOL-BI2XUSD", "TAO-BI2XUSD", "XRP-BI2XUSD",
}

// StockMixedScopePreheadV1 is the signed plan's exact SQL scopePreheads row.
// The dispatch ordinal is the length of the complete verified native source
// projection. The executor must additionally recheck the physical prefix.
type StockMixedScopePreheadV1 struct {
	Symbol                    string `json:"symbol"`
	ReleaseRef                string `json:"releaseRef"`
	ReleaseEpoch              int64  `json:"releaseEpoch"`
	WriterID                  string `json:"writerId"`
	WriterGeneration          int64  `json:"writerGeneration"`
	LeaseSHA256               string `json:"leaseSha256"`
	CheckpointRef             string `json:"checkpointRef"`
	CheckpointSignerRef       string `json:"checkpointSignerRef"`
	CheckpointKeySHA256       string `json:"checkpointKeySha256"`
	CheckpointManifestSHA256  string `json:"checkpointManifestSha256"`
	CheckpointSignatureSHA256 string `json:"checkpointSignatureSha256"`
	SourceSequence            int64  `json:"sourceSequence"`
	BookSequence              int64  `json:"bookSequence"`
	SourceSHA256              string `json:"sourceSha256"`
	BookSHA256                string `json:"bookSha256"`
	DispatchSequence          int64  `json:"dispatchSequence"`
}

type StockMixedExecutionPlanV1 struct {
	Version                int                         `json:"version"`
	Kind                   string                      `json:"kind"`
	ActionRef              string                      `json:"actionRef"`
	EffectID               string                      `json:"effectId"`
	TradeID                string                      `json:"tradeId"`
	Head                   ConditionalProtectionHeadV1 `json:"head"`
	SignerRef              string                      `json:"signerRef"`
	ObservationSHA256      string                      `json:"observationSha256"`
	MakerConsentSHA256     string                      `json:"makerConsentSha256"`
	PoolProofSHA256        string                      `json:"poolProofSha256"`
	MixedPublicationSHA256 string                      `json:"mixedPublicationSha256"`
	ScopePreheads          []StockMixedScopePreheadV1  `json:"scopePreheads"`
	ObservedUnix           int64                       `json:"observedUnix"`
	ExpiresUnix            int64                       `json:"expiresUnix"`
}

type StockMixedOpenerConsentV1 struct {
	Version           int                         `json:"version"`
	Kind              string                      `json:"kind"`
	ActionRef         string                      `json:"actionRef"`
	EffectID          string                      `json:"effectId"`
	Head              ConditionalProtectionHeadV1 `json:"head"`
	ObservationSHA256 string                      `json:"observationSha256"`
	OwnerID           string                      `json:"ownerId"`
	OrderID           string                      `json:"orderId"`
	OrderVersion      int64                       `json:"orderVersion"`
	SignerRef         string                      `json:"signerRef"`
	ObservedUnix      int64                       `json:"observedUnix"`
	ExpiresUnix       int64                       `json:"expiresUnix"`
}

type StockMixedOrdinaryPoolProofV1 struct {
	Version           int                         `json:"version"`
	Kind              string                      `json:"kind"`
	ActionRef         string                      `json:"actionRef"`
	EffectID          string                      `json:"effectId"`
	Head              ConditionalProtectionHeadV1 `json:"head"`
	ObservationSHA256 string                      `json:"observationSha256"`
	PoolOwnerID       string                      `json:"poolOwnerId"`
	PoolCustodyRef    string                      `json:"poolCustodyRef"`
	PoolVersion       int64                       `json:"poolVersion"`
	PoolBeforeSHA256  string                      `json:"poolBeforeSha256"`
	FundingRef        string                      `json:"fundingRef"`
	ApprovalRef       string                      `json:"approvalRef"`
	SignerRef         string                      `json:"signerRef"`
	ObservedUnix      int64                       `json:"observedUnix"`
	ExpiresUnix       int64                       `json:"expiresUnix"`
}

type StockMixedPublicationApprovalV1 struct {
	Version           int                         `json:"version"`
	Kind              string                      `json:"kind"`
	ActionRef         string                      `json:"actionRef"`
	EffectID          string                      `json:"effectId"`
	Head              ConditionalProtectionHeadV1 `json:"head"`
	ObservationSHA256 string                      `json:"observationSha256"`
	GrantSHA256       string                      `json:"grantSha256"`
	GrantEpoch        int64                       `json:"grantEpoch"`
	Destination       string                      `json:"destination"`
	Role              string                      `json:"role"`
	SignerRef         string                      `json:"signerRef"`
	ObservedUnix      int64                       `json:"observedUnix"`
	ExpiresUnix       int64                       `json:"expiresUnix"`
}

// All pins come from independently admitted protected configuration. An
// authenticated request may supply raw proofs, never any key or provenance
// override from its bytes. One pin is valid for one exact plan, not a mint.
type StockMixedIntakePinsV1 struct {
	Book                                                             StockMixedBookPinsV1
	ScopeCheckpoints                                                 []NativePlanPrestatePinV1
	ActionRef, PlanSHA256, MakerOwnerID, PoolOwnerID, PoolCustodyRef string
	FundingRef, PoolApprovalRef, Destination, OriginalGrantSHA256    string
	OriginalGrantEpoch, ApprovedUntilUnix                            int64
	Maker, Plan, OrdinaryPool, Publication                           OwnerFeeSignerPinV1
}

type StockMixedSignedRawV1 struct {
	Original, Signature []byte
}
type StockMixedScopeRawV1 struct {
	ReaderOriginal, CheckpointOriginal, CheckpointSignature []byte
}

type StockMixedIntakeRawV1 struct {
	Observation, Inventory         []byte
	Close, Absence                 StockMixedSignedRawV1
	Maker, Pool, Publication, Plan StockMixedSignedRawV1
	Scopes                         []StockMixedScopeRawV1
}

type stockMixedProofEvidenceV1 struct {
	Purpose         string `json:"purpose"`
	SignerRef       string `json:"signerRef"`
	KeySHA256       string `json:"keySha256"`
	OriginalSHA256  string `json:"originalSha256"`
	SignatureSHA256 string `json:"signatureSha256"`
}

type stockMixedProofRosterV1 struct {
	Version             int                         `json:"version"`
	Kind                string                      `json:"kind"`
	ActionRef           string                      `json:"actionRef"`
	EffectID            string                      `json:"effectId"`
	Head                ConditionalProtectionHeadV1 `json:"head"`
	ObservationSHA256   string                      `json:"observationSha256"`
	InventorySHA256     string                      `json:"inventorySha256"`
	ApprovedUntilUnix   int64                       `json:"approvedUntilUnix"`
	Proofs              []stockMixedProofEvidenceV1 `json:"proofs"`
	ScopePreheadsSHA256 string                      `json:"scopePreheadsSha256"`
}

// StockMixedNativeInvocationV1 maps directly onto the named inputs of the
// stopped SQL native entry point. This struct alone is not an authorization
// handle; a private caller must require the opaque verified value below.
type StockMixedNativeInvocationV1 struct {
	Head                                                                                 ConditionalProtectionHeadV1
	ActionRef, EffectID, TradeID                                                         string
	ApprovedUntilUnix                                                                    int64
	PlanOriginal, ObservationOriginal, ProofRosterOriginal                               []byte
	LeaseDigest, CloseSignatureDigest, AbsenceSignatureDigest, ProofRosterDigest         [32]byte
	MakerKeyDigest, MakerSignatureDigest, PlanKeyDigest, PlanSignatureDigest             [32]byte
	PoolKeyDigest, PoolSignatureDigest, PublicationKeyDigest, PublicationSignatureDigest [32]byte
}

type VerifiedStockMixedIntakeV1 struct {
	valid        bool
	observedUnix int64
	native       StockMixedNativeInvocationV1
}

func (v VerifiedStockMixedIntakeV1) NativeInvocation(now int64) (StockMixedNativeInvocationV1, bool) {
	if !v.valid || now < v.observedUnix || now >= v.native.ApprovedUntilUnix {
		return StockMixedNativeInvocationV1{}, false
	}
	r := v.native
	r.PlanOriginal, r.ObservationOriginal, r.ProofRosterOriginal = bytes.Clone(r.PlanOriginal), bytes.Clone(r.ObservationOriginal), bytes.Clone(r.ProofRosterOriginal)
	return r, true
}

type stockMixedProofIdentityV1 struct {
	ref string
	key string
}

func stockMixedProofIdentityForV1(p OwnerFeeSignerPinV1) stockMixedProofIdentityV1 {
	return stockMixedProofIdentityV1{p.Ref, ownerModeDigestV3(p.Key)}
}

func stockMixedProofAliasV1(a, b stockMixedProofIdentityV1) bool {
	return a.ref == b.ref || a.key == b.key
}

func stockMixedProofEvidenceForV1(purpose string, p OwnerFeeSignerPinV1, raw StockMixedSignedRawV1) stockMixedProofEvidenceV1 {
	return stockMixedProofEvidenceV1{purpose, p.Ref, ownerModeDigestV3(p.Key), ownerModeDigestV3(raw.Original), ownerModeDigestV3(raw.Signature)}
}

func stockMixedOwnSignedV1(raw StockMixedSignedRawV1, max int) (StockMixedSignedRawV1, bool) {
	if len(raw.Original) < 1 || len(raw.Original) > max || len(raw.Signature) != ed25519.SignatureSize {
		return StockMixedSignedRawV1{}, false
	}
	return StockMixedSignedRawV1{bytes.Clone(raw.Original), bytes.Clone(raw.Signature)}, true
}

func stockMixedNativeDispatchV1(reader []byte) (int64, bool) {
	var r nativePlanPrestateReadV1
	if !ownerModeReadObjectV3(reader, &r, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "sourceSha256", "bookSha256", "sourceBytes", "bookBytes") {
		return 0, false
	}
	raw, ok := ownerModeRecoveryB64V3(r.SourceBytes, ownerModeMaxRecoverySourceV3)
	if !ok || ownerModeDigestV3(raw) != r.SourceSHA256 {
		return 0, false
	}
	var s ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(raw, &s, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") || s.Outbox == nil || len(s.Outbox) > 2048 {
		return 0, false
	}
	return int64(len(s.Outbox)), true
}

func stockMixedCheckpointSetV1(p StockMixedIntakePinsV1, raws []StockMixedScopeRawV1, identities []stockMixedProofIdentityV1, now int64) (NativePlanVerifiedPrestateV1, []StockMixedScopePreheadV1, int64, int64, bool) {
	var target NativePlanVerifiedPrestateV1
	if len(p.ScopeCheckpoints) != len(stockMixedSymbolsV1) || len(raws) != len(stockMixedSymbolsV1) {
		return target, nil, 0, 0, false
	}
	p.ScopeCheckpoints = append([]NativePlanPrestatePinV1(nil), p.ScopeCheckpoints...)
	raws = append([]StockMixedScopeRawV1(nil), raws...)
	writers := make(map[string]bool, len(stockMixedSymbolsV1))
	for _, cp := range p.ScopeCheckpoints {
		writers[cp.WriterID] = true
	}
	for _, signer := range identities {
		if writers[signer.ref] {
			return target, nil, 0, 0, false
		}
	}
	out := make([]StockMixedScopePreheadV1, len(stockMixedSymbolsV1))
	var releaseCustody map[string]ownerModeRecoveryCustodyV3
	checkpointRefs := make(map[string]bool, len(stockMixedSymbolsV1))
	checkpointKeys := make(map[string]string, len(stockMixedSymbolsV1))
	checkpointNames := make(map[string]string, len(stockMixedSymbolsV1))
	var observed, expiry int64 = 0, 999999999999
	for i, symbol := range stockMixedSymbolsV1 {
		cp, raw := p.ScopeCheckpoints[i], raws[i]
		cp.CheckpointSigner = bytes.Clone(cp.CheckpointSigner)
		k := stockMixedProofIdentityForV1(OwnerFeeSignerPinV1{cp.CheckpointSignerRef, cp.CheckpointSigner})
		if cp.Version != 3 || cp.Lane != NativeStockPlanLaneV1 || cp.Symbol != symbol || cp.ReleaseRef != p.Book.Head.ReleaseRef ||
			cp.ReleaseEpoch != p.Book.Head.ReleaseEpoch || cp.SourceSequence == math.MaxInt64 || cp.BookSequence == math.MaxInt64 || writers[k.ref] || checkpointRefs[cp.CheckpointRef] ||
			(checkpointKeys[k.key] != "" && checkpointKeys[k.key] != k.ref) || (checkpointNames[k.ref] != "" && checkpointNames[k.ref] != k.key) ||
			len(raw.ReaderOriginal) < 1 || len(raw.ReaderOriginal) > 4<<20 || len(raw.CheckpointOriginal) < 1 || len(raw.CheckpointOriginal) > 8192 || len(raw.CheckpointSignature) != ed25519.SignatureSize {
			return target, nil, 0, 0, false
		}
		for _, identity := range identities {
			if stockMixedProofAliasV1(k, identity) {
				return target, nil, 0, 0, false
			}
		}
		raw.ReaderOriginal, raw.CheckpointOriginal, raw.CheckpointSignature = bytes.Clone(raw.ReaderOriginal), bytes.Clone(raw.CheckpointOriginal), bytes.Clone(raw.CheckpointSignature)
		v, err := VerifyNativePlanPrestateV1(cp, raw.ReaderOriginal, raw.CheckpointOriginal, raw.CheckpointSignature, now)
		dispatch, present := stockMixedNativeDispatchV1(raw.ReaderOriginal)
		if err != nil || !present || !conditionalStockCurrentV1(v, now) || (symbol == p.Book.Head.Symbol && (p.Book.Head != conditionalHeadV1(v) || dispatch >= 2048)) {
			return target, nil, 0, 0, false
		}
		if i == 0 {
			releaseCustody = v.custody
		} else if !maps.Equal(releaseCustody, v.custody) {
			// Stock's custody projection covers the complete release. Do
			// not combine independently signed but different snapshots.
			return target, nil, 0, 0, false
		}
		checkpointRefs[cp.CheckpointRef], checkpointKeys[k.key], checkpointNames[k.ref] = true, k.ref, k.key
		observed, expiry = max(observed, v.checkpoint.ObservedUnix), min(expiry, v.checkpoint.ExpiresUnix, cp.ExpiresUnix)
		out[i] = StockMixedScopePreheadV1{symbol, cp.ReleaseRef, cp.ReleaseEpoch, cp.WriterID, cp.WriterGeneration, cp.LeaseSHA256,
			cp.CheckpointRef, cp.CheckpointSignerRef, k.key, ownerModeDigestV3(raw.CheckpointOriginal), ownerModeDigestV3(raw.CheckpointSignature),
			cp.SourceSequence, cp.BookSequence, cp.SourceSHA256, cp.BookSHA256, dispatch}
		if symbol == p.Book.Head.Symbol {
			target = v
		}
	}
	return target, out, observed, expiry, target.valid
}

// VerifyStockMixedIntakeV1 admits exact original evidence for a private
// caller, but does not write intake, claim an effect or enable a native
// execution route. In particular, a signed pool head does not demonstrate
// sufficient spendable cash: the stopped physical executor checks it again.
func VerifyStockMixedIntakeV1(p StockMixedIntakePinsV1, raw StockMixedIntakeRawV1, now int64) (VerifiedStockMixedIntakeV1, error) {
	var zero VerifiedStockMixedIntakeV1
	fail := ErrOwnerModeInvalidV3
	if now < 1 || now >= p.ApprovedUntilUnix || p.ApprovedUntilUnix > 999999999999 || p.OriginalGrantEpoch < 1 ||
		!ownerModeIDsV3(p.ActionRef, p.MakerOwnerID, p.PoolOwnerID, p.PoolCustodyRef, p.FundingRef, p.PoolApprovalRef, p.Destination) ||
		!ownerModeDigestsV3(p.PlanSHA256, p.OriginalGrantSHA256) || p.PoolOwnerID == p.MakerOwnerID || p.PoolOwnerID == p.Book.CloseOwnerID ||
		len(raw.Observation) < 1 || len(raw.Observation) > 16384 || len(raw.Inventory) < 1 || len(raw.Inventory) > 8192 {
		return zero, fail
	}
	keys := []*OwnerFeeSignerPinV1{&p.Book.CloseOwner, &p.Book.ProtectionAbsenceSigner, &p.Maker, &p.OrdinaryPool, &p.Publication, &p.Plan}
	ids := make([]stockMixedProofIdentityV1, len(keys))
	for i, key := range keys {
		key.Key = bytes.Clone(key.Key)
		if !feeSignerPinGoodV1(*key) {
			return zero, fail
		}
		ids[i] = stockMixedProofIdentityForV1(*key)
		for j := 0; j < i; j++ {
			if stockMixedProofAliasV1(ids[i], ids[j]) {
				return zero, fail
			}
		}
	}
	raw.Observation, raw.Inventory = bytes.Clone(raw.Observation), bytes.Clone(raw.Inventory)
	for i, doc := range []*StockMixedSignedRawV1{&raw.Close, &raw.Absence, &raw.Maker, &raw.Pool, &raw.Publication, &raw.Plan} {
		limit := 8192
		if i == 5 {
			limit = 16384
		}
		own, ok := stockMixedOwnSignedV1(*doc, limit)
		if !ok {
			return zero, fail
		}
		*doc = own
	}
	v, preheads, cpObserved, cpExpires, ok := stockMixedCheckpointSetV1(p, raw.Scopes, ids, now)
	if !ok {
		return zero, fail
	}
	expectedObs, err := PrepareStockMixedBookObservationV1(v, p.Book, raw.Close.Original, raw.Close.Signature, raw.Absence.Original, raw.Absence.Signature, raw.Inventory, now)
	var obs StockMixedBookObservationV1
	if err != nil || !bytes.Equal(expectedObs, raw.Observation) || !ownerModeDecodeV3(raw.Observation, &obs, 16384) ||
		obs.ActionRef != p.ActionRef || obs.Opener.Account != p.MakerOwnerID || obs.Opener.CustodyRef == p.PoolCustodyRef || obs.Closer.CustodyRef == p.PoolCustodyRef {
		return zero, fail
	}
	var maker StockMixedOpenerConsentV1
	var pool StockMixedOrdinaryPoolProofV1
	var pub StockMixedPublicationApprovalV1
	var plan StockMixedExecutionPlanV1
	obsSHA := ownerModeDigestV3(raw.Observation)
	pooled, there := v.custody[p.PoolOwnerID]
	if !there || pooled.CustodyRef != p.PoolCustodyRef || pooled.Version < 1 ||
		!ownerModeDecodeV3(raw.Maker.Original, &maker, 8192) || !ownerModeDecodeV3(raw.Pool.Original, &pool, 8192) ||
		!ownerModeDecodeV3(raw.Publication.Original, &pub, 8192) || !ownerModeDecodeV3(raw.Plan.Original, &plan, 16384) ||
		!feeVerifyV1(p.Maker, StockMixedOpenerConsentDomainV1, raw.Maker.Original, raw.Maker.Signature) ||
		!feeVerifyV1(p.OrdinaryPool, StockMixedOrdinaryPoolDomainV1, raw.Pool.Original, raw.Pool.Signature) ||
		!feeVerifyV1(p.Publication, StockMixedPublicationDomainV1, raw.Publication.Original, raw.Publication.Signature) ||
		!feeVerifyV1(p.Plan, StockMixedExecutionPlanDomainV1, raw.Plan.Original, raw.Plan.Signature) ||
		ownerModeDigestV3(raw.Plan.Original) != p.PlanSHA256 {
		return zero, fail
	}
	match := func(version int, kind, want, action, effect string, head ConditionalProtectionHeadV1, signer, actualSigner, observation string) bool {
		return version == 1 && kind == want && action == obs.ActionRef && effect == obs.EffectID && head == obs.Head && signer == actualSigner && observation == obsSHA
	}
	if !match(maker.Version, maker.Kind, StockMixedOpenerConsentKindV1, maker.ActionRef, maker.EffectID, maker.Head, maker.SignerRef, p.Maker.Ref, maker.ObservationSHA256) ||
		maker.OwnerID != p.MakerOwnerID || maker.OrderID != obs.Opener.ID || maker.OrderVersion != obs.Opener.Version ||
		!match(pool.Version, pool.Kind, StockMixedOrdinaryPoolKindV1, pool.ActionRef, pool.EffectID, pool.Head, pool.SignerRef, p.OrdinaryPool.Ref, pool.ObservationSHA256) ||
		pool.PoolOwnerID != p.PoolOwnerID || pool.PoolCustodyRef != p.PoolCustodyRef || pool.PoolVersion != pooled.Version || pool.PoolBeforeSHA256 != pooled.CustodySHA256 ||
		pool.FundingRef != p.FundingRef || pool.ApprovalRef != p.PoolApprovalRef ||
		!match(pub.Version, pub.Kind, StockMixedPublicationKindV1, pub.ActionRef, pub.EffectID, pub.Head, pub.SignerRef, p.Publication.Ref, pub.ObservationSHA256) ||
		pub.GrantEpoch != p.OriginalGrantEpoch || pub.GrantSHA256 != p.OriginalGrantSHA256 || pub.Destination != p.Destination || pub.Role != StockMixedPublicationReaderRoleV1 ||
		!match(plan.Version, plan.Kind, StockMixedExecutionPlanKindV1, plan.ActionRef, plan.EffectID, plan.Head, plan.SignerRef, p.Plan.Ref, plan.ObservationSHA256) ||
		plan.TradeID != "mixed-trade-"+ownerModeDigestV3([]byte("BITDX_FUTURES_STOCK_MIXED_TRADE_V1\n"+obs.EffectID)) ||
		plan.MakerConsentSHA256 != ownerModeDigestV3(raw.Maker.Original) || plan.PoolProofSHA256 != ownerModeDigestV3(raw.Pool.Original) ||
		plan.MixedPublicationSHA256 != ownerModeDigestV3(raw.Publication.Original) || len(plan.ScopePreheads) != len(preheads) {
		return zero, fail
	}
	for i, old := range preheads {
		if old != plan.ScopePreheads[i] {
			return zero, fail
		}
	}
	for _, window := range [][2]int64{{maker.ObservedUnix, maker.ExpiresUnix}, {pool.ObservedUnix, pool.ExpiresUnix}, {pub.ObservedUnix, pub.ExpiresUnix}, {plan.ObservedUnix, plan.ExpiresUnix}} {
		if window[0] < max(obs.ObservedUnix, v.checkpoint.ObservedUnix) || !stockMixedWindowV1(window[0], window[1], now, min(obs.ExpiresUnix, v.checkpoint.ExpiresUnix, v.pin.ExpiresUnix)) ||
			window[1] < p.ApprovedUntilUnix {
			return zero, fail
		}
	}
	if plan.ObservedUnix < max(maker.ObservedUnix, pool.ObservedUnix, pub.ObservedUnix, cpObserved) || plan.ExpiresUnix > min(maker.ExpiresUnix, pool.ExpiresUnix, pub.ExpiresUnix, cpExpires) {
		return zero, fail
	}
	// The plan retains the exact nine rows. Commit their canonical
	// bytes by digest in the proof roster rather than exceeding the
	// native 8192-byte proof aperture with duplicated replay data.
	preheadBytes, err := json.Marshal(preheads)
	if err != nil {
		return zero, fail
	}
	roster := stockMixedProofRosterV1{1, "STOCK_MIXED_V3_EXECUTION_PROOF_ROSTER", obs.ActionRef, obs.EffectID, obs.Head, obsSHA, p.Book.InventorySHA256, p.ApprovedUntilUnix,
		[]stockMixedProofEvidenceV1{
			stockMixedProofEvidenceForV1("CLOSE_OWNER", p.Book.CloseOwner, raw.Close),
			stockMixedProofEvidenceForV1("PROTECTION_ABSENCE", p.Book.ProtectionAbsenceSigner, raw.Absence),
			stockMixedProofEvidenceForV1("OPEN_MAKER", p.Maker, raw.Maker),
			stockMixedProofEvidenceForV1("ORDINARY_CLEARING_POOL", p.OrdinaryPool, raw.Pool),
			stockMixedProofEvidenceForV1("MIXED_PUBLICATION", p.Publication, raw.Publication),
			stockMixedProofEvidenceForV1("EXECUTION_PLAN", p.Plan, raw.Plan),
		}, ownerModeDigestV3(preheadBytes)}
	rosterBytes, err := json.Marshal(roster)
	if err != nil || len(rosterBytes) > 8192 {
		return zero, fail
	}
	var lease [32]byte
	if _, err := hex.Decode(lease[:], []byte(obs.Head.LeaseSHA256)); err != nil {
		return zero, fail
	}
	return VerifiedStockMixedIntakeV1{true, plan.ObservedUnix, StockMixedNativeInvocationV1{
		Head: obs.Head, ActionRef: obs.ActionRef, EffectID: obs.EffectID, TradeID: plan.TradeID, ApprovedUntilUnix: p.ApprovedUntilUnix,
		PlanOriginal: raw.Plan.Original, ObservationOriginal: raw.Observation, ProofRosterOriginal: rosterBytes,
		LeaseDigest: lease, CloseSignatureDigest: sha256.Sum256(raw.Close.Signature), AbsenceSignatureDigest: sha256.Sum256(raw.Absence.Signature), ProofRosterDigest: sha256.Sum256(rosterBytes),
		MakerKeyDigest: sha256.Sum256(p.Maker.Key), MakerSignatureDigest: sha256.Sum256(raw.Maker.Signature), PlanKeyDigest: sha256.Sum256(p.Plan.Key), PlanSignatureDigest: sha256.Sum256(raw.Plan.Signature),
		PoolKeyDigest: sha256.Sum256(p.OrdinaryPool.Key), PoolSignatureDigest: sha256.Sum256(raw.Pool.Signature), PublicationKeyDigest: sha256.Sum256(p.Publication.Key), PublicationSignatureDigest: sha256.Sum256(raw.Publication.Signature),
	}}, nil
}
