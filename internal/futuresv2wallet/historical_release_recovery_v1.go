package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
)

const HistoricalReleaseRecoveryDomainV1 = "BITDX_FUTURES_HISTORICAL_RELEASE_RECOVERY_V1\n"

// Explicit independent current release-only authority, not any expired
// trading scope or previous cancellation lease. Actual provisioning of this
// pin and signer is an external prerequisite; the raw reader asserts no
// authority itself. Exact original signer/approval pins are separate.
type HistoricalReleaseRecoveryPinV1 struct {
	Lane, ReleaseRef, Symbol, OwnerID, OrderID, ActionRef                                                                             string
	ReleaseEpoch                                                                                                                      int64
	AuthorityRef, CancelWriterID, CancelLeaseSHA256, CurrentCheckpointRef                                                             string
	CancelWriterGeneration, CurrentSourceSequence, CurrentBookSequence                                                                int64
	CurrentSourceSHA256, CurrentBookSHA256                                                                                            string
	RecoverySignerRef, CurrentCheckpointSignerRef, CurrentCheckpointSignerSHA256, CurrentReleaseSignerRef, CurrentReleaseSignerSHA256 string
	RecoverySigner                                                                                                                    ed25519.PublicKey
	ExpiresUnix                                                                                                                       int64
}
type HistoricalReleaseRecoveryManifestV1 struct {
	Version                        int    `json:"version"`
	Lane                           string `json:"lane"`
	SignerRef                      string `json:"signerRef"`
	ReleaseRef                     string `json:"releaseRef"`
	ReleaseEpoch                   int64  `json:"releaseEpoch"`
	Symbol                         string `json:"symbol"`
	OwnerID                        string `json:"ownerId"`
	OrderID                        string `json:"orderId"`
	ActionRef                      string `json:"actionRef"`
	EffectID                       string `json:"effectId"`
	OriginalAuthorityRef           string `json:"originalAuthorityRef"`
	OriginalCancelWriterID         string `json:"originalCancelWriterId"`
	OriginalCancelWriterGeneration int64  `json:"originalCancelWriterGeneration"`
	OriginalWriterID               string `json:"originalWriterId"`
	OriginalWriterGeneration       int64  `json:"originalWriterGeneration"`
	AuthorityRef                   string `json:"authorityRef"`
	CancelWriterID                 string `json:"cancelWriterId"`
	CancelWriterGeneration         int64  `json:"cancelWriterGeneration"`
	CancelLeaseSHA256              string `json:"cancelLeaseSha256"`
	CurrentCheckpointRef           string `json:"currentCheckpointRef"`
	PlanSHA256                     string `json:"planSha256"`
	ReceiptSHA256                  string `json:"receiptSha256"`
	ReaderSHA256                   string `json:"readerSha256"`
	PreSourceSequence              int64  `json:"preSourceSequence"`
	PreBookSequence                int64  `json:"preBookSequence"`
	PreSourceSHA256                string `json:"preSourceSha256"`
	PreBookSHA256                  string `json:"preBookSha256"`
	PostSourceSequence             int64  `json:"postSourceSequence"`
	PostBookSequence               int64  `json:"postBookSequence"`
	PostSourceSHA256               string `json:"postSourceSha256"`
	PostBookSHA256                 string `json:"postBookSha256"`
	CurrentSourceSequence          int64  `json:"currentSourceSequence"`
	CurrentBookSequence            int64  `json:"currentBookSequence"`
	CurrentSourceSHA256            string `json:"currentSourceSha256"`
	CurrentBookSHA256              string `json:"currentBookSha256"`
	ObservedUnix                   int64  `json:"observedUnix"`
	ExpiresUnix                    int64  `json:"expiresUnix"`
}
type historicalReleaseReadV1 struct {
	Version                int    `json:"version"`
	Lane                   string `json:"lane"`
	ReleaseRef             string `json:"releaseRef"`
	ReleaseEpoch           int64  `json:"releaseEpoch"`
	Symbol                 string `json:"symbol"`
	AuthorityRef           string `json:"authorityRef"`
	CancelWriterID         string `json:"cancelWriterId"`
	CancelWriterGeneration int64  `json:"cancelWriterGeneration"`
	ActionRef              string `json:"actionRef"`
	EffectID               string `json:"effectId"`
	PlanSHA256             string `json:"planSha256"`
	ReceiptSHA256          string `json:"receiptSha256"`
	ReceiptBytes           string `json:"receiptBytes"`
	PreSourceSequence      int64  `json:"preSourceSequence"`
	PreBookSequence        int64  `json:"preBookSequence"`
	PreSourceSHA256        string `json:"preSourceSha256"`
	PreBookSHA256          string `json:"preBookSha256"`
	PostSourceSequence     int64  `json:"postSourceSequence"`
	PostBookSequence       int64  `json:"postBookSequence"`
	PostSourceSHA256       string `json:"postSourceSha256"`
	PostBookSHA256         string `json:"postBookSha256"`
	PostSourceBytes        string `json:"postSourceBytes"`
	PostBookBytes          string `json:"postBookBytes"`
	CurrentSourceSequence  int64  `json:"currentSourceSequence"`
	CurrentBookSequence    int64  `json:"currentBookSequence"`
	CurrentSourceSHA256    string `json:"currentSourceSha256"`
	CurrentBookSHA256      string `json:"currentBookSha256"`
}
type HistoricalReleaseVerifiedRecoveryV1 struct {
	manifest  HistoricalReleaseRecoveryManifestV1
	original  []byte
	book      []OwnerModeRecoveryBookRowV3
	immediate bool
}

func (v HistoricalReleaseVerifiedRecoveryV1) OriginalReceipt() ([]byte, bool) {
	if len(v.original) == 0 {
		return nil, false
	}
	return bytes.Clone(v.original), true
}
func (v HistoricalReleaseVerifiedRecoveryV1) ObservationExpiresUnix() (int64, bool) {
	if len(v.original) == 0 {
		return 0, false
	}
	return v.manifest.ExpiresUnix, true
}

// Exact current immediate-post RELEASE CLEANUP view, not a trading mirror.
func (v HistoricalReleaseVerifiedRecoveryV1) CurrentReleaseBook() (HistoricalReleaseRecoveryManifestV1, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.immediate || len(v.original) == 0 {
		return HistoricalReleaseRecoveryManifestV1{}, nil, false
	}
	return v.manifest, append([]OwnerModeRecoveryBookRowV3{}, v.book...), true
}
func validHistoricalRecoveryPinV1(p HistoricalReleaseRecoveryPinV1) bool {
	scopeOK := false
	switch p.Lane {
	case NativeStockPlanLaneV1, OwnerFeeLaneV1:
		scopeOK = ownerModeStockV3(p.Symbol)
	case BI2XAtomicCustodyLaneV1:
		scopeOK = p.Symbol == bi2xAtomicSymbol
	}
	return scopeOK && ownerModeIDsV3(p.ReleaseRef, p.OwnerID, p.OrderID, p.ActionRef, p.AuthorityRef, p.CancelWriterID, p.CurrentCheckpointRef, p.RecoverySignerRef, p.CurrentCheckpointSignerRef, p.CurrentReleaseSignerRef) && p.ReleaseEpoch > 0 && p.CancelWriterGeneration > 0 && p.CurrentSourceSequence > 0 && p.CurrentBookSequence > 0 && p.ExpiresUnix > 0 && ownerModeDigestsV3(p.CancelLeaseSHA256, p.CurrentSourceSHA256, p.CurrentBookSHA256, p.CurrentCheckpointSignerSHA256, p.CurrentReleaseSignerSHA256) && len(p.RecoverySigner) == 32 && !bytes.Equal(p.RecoverySigner, make([]byte, 32)) && p.RecoverySignerRef != p.CurrentCheckpointSignerRef && p.RecoverySignerRef != p.CurrentReleaseSignerRef && p.CurrentCheckpointSignerRef != p.CurrentReleaseSignerRef && p.CurrentCheckpointSignerSHA256 != p.CurrentReleaseSignerSHA256 && ownerModeDigestV3(p.RecoverySigner) != p.CurrentCheckpointSignerSHA256 && ownerModeDigestV3(p.RecoverySigner) != p.CurrentReleaseSignerSHA256
}
func VerifyHistoricalReleaseRecoveryV1(pin HistoricalReleaseRecoveryPinV1, originalPin HistoricalReleasePinV1, originalProof HistoricalReleaseProofV1, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (HistoricalReleaseVerifiedRecoveryV1, error) {
	return verifyHistoricalReleaseRecoveryModeV1(pin, originalPin, originalProof, planRaw, readerRaw, manifestRaw, signature, nowUnix, false)
}

// Separately selected fee-only cumulative source after an ordinary fee exit.
// All original release-only authority/receipt/current-head proof remains
// identical; the old historical parser never implicitly widens.
func VerifyHistoricalReleaseFeeCumulativeRecoveryV1(pin HistoricalReleaseRecoveryPinV1, originalPin HistoricalReleasePinV1, originalProof HistoricalReleaseProofV1, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (HistoricalReleaseVerifiedRecoveryV1, error) {
	if pin.Lane != OwnerFeeLaneV1 || originalPin.Lane != OwnerFeeLaneV1 {
		return HistoricalReleaseVerifiedRecoveryV1{}, ErrHistoricalReleaseV1
	}
	return verifyHistoricalReleaseRecoveryModeV1(pin, originalPin, originalProof, planRaw, readerRaw, manifestRaw, signature, nowUnix, true)
}
func verifyHistoricalReleaseRecoveryModeV1(pin HistoricalReleaseRecoveryPinV1, originalPin HistoricalReleasePinV1, originalProof HistoricalReleaseProofV1, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64, cumulative bool) (HistoricalReleaseVerifiedRecoveryV1, error) {
	var zero HistoricalReleaseVerifiedRecoveryV1
	deny := ErrHistoricalReleaseV1
	if len(pin.RecoverySigner) != 32 || len(originalPin.Owner) != 32 || len(originalPin.Release) != 32 || len(originalPin.Checkpoint) != 32 || len(originalProof.OwnerSignature) != 64 || len(originalProof.ReleaseSignature) != 64 || len(originalProof.CheckpointSignature) != 64 || len(planRaw) == 0 || len(planRaw) > 16384 || len(readerRaw) == 0 || len(readerRaw) > 4<<20 || len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != 64 || nowUnix < 1 || nowUnix >= pin.ExpiresUnix {
		return zero, deny
	}
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	originalPin.Owner, originalPin.Release, originalPin.Checkpoint = bytes.Clone(originalPin.Owner), bytes.Clone(originalPin.Release), bytes.Clone(originalPin.Checkpoint)
	originalProof.OwnerSignature, originalProof.ReleaseSignature, originalProof.CheckpointSignature = bytes.Clone(originalProof.OwnerSignature), bytes.Clone(originalProof.ReleaseSignature), bytes.Clone(originalProof.CheckpointSignature)
	if !validHistoricalRecoveryPinV1(pin) {
		return zero, deny
	}
	for j, k := range []ed25519.PublicKey{originalPin.Owner, originalPin.Release, originalPin.Checkpoint} {
		ref := []string{originalPin.OwnerSignerRef, originalPin.ReleaseSignerRef, originalPin.CheckpointSignerRef}[j]
		if pin.RecoverySignerRef == ref || bytes.Equal(pin.RecoverySigner, k) {
			return zero, deny
		}
	}
	p, e := DecodeHistoricalReleasePlanV1(planRaw)
	if e != nil {
		return zero, deny
	}
	// Original signatures are reverified at their signed observation time
	// for historical authenticity ONLY. The receipt has no DecisionUnix;
	// do not infer commit time or reauthorize an expired release lease.
	if _, e = VerifyHistoricalReleasePlanV1(planRaw, originalProof, originalPin, p.ObservedUnix); e != nil || p.ObservedUnix > nowUnix || p.Lane != pin.Lane || p.ReleaseRef != pin.ReleaseRef || p.ReleaseEpoch != pin.ReleaseEpoch || p.Symbol != pin.Symbol || p.OwnerID != pin.OwnerID || p.OrderID != pin.OrderID || p.ActionRef != pin.ActionRef {
		return zero, deny
	}
	var m HistoricalReleaseRecoveryManifestV1
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) || !ed25519.Verify(pin.RecoverySigner, append([]byte(HistoricalReleaseRecoveryDomainV1), manifestRaw...), signature) || m.Version != 1 || m.Lane != pin.Lane || m.SignerRef != pin.RecoverySignerRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.OwnerID != p.OwnerID || m.OrderID != p.OrderID || m.ActionRef != p.ActionRef || m.EffectID != p.EffectID || m.OriginalAuthorityRef != p.ReleaseAuthorityRef || m.OriginalCancelWriterID != p.CancelWriterID || m.OriginalCancelWriterGeneration != p.CancelWriterGeneration || m.OriginalWriterID != p.OriginalWriterID || m.OriginalWriterGeneration != p.OriginalWriterGeneration || m.AuthorityRef != pin.AuthorityRef || m.CancelWriterID != pin.CancelWriterID || m.CancelWriterGeneration != pin.CancelWriterGeneration || m.CancelLeaseSHA256 != pin.CancelLeaseSHA256 || m.CurrentCheckpointRef != pin.CurrentCheckpointRef || m.CurrentCheckpointRef == p.CheckpointRef || m.PlanSHA256 != ownerModeDigestV3(planRaw) || m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence || m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 || m.ObservedUnix < p.ObservedUnix || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > pin.ExpiresUnix || m.ObservedUnix >= m.ExpiresUnix {
		return zero, deny
	}
	// A newer current independently authorized release-only lease may read an
	// old exact original; never move backwards to an earlier authority generation.
	if m.CancelWriterGeneration < p.CancelWriterGeneration || (m.CancelWriterGeneration == p.CancelWriterGeneration && (m.AuthorityRef != p.ReleaseAuthorityRef || m.CancelWriterID != p.CancelWriterID || m.CancelLeaseSHA256 != p.CancelLeaseSHA256)) {
		return zero, deny
	}
	var r historicalReleaseReadV1
	if !ownerModeReadObjectV3(readerRaw, &r, "version", "lane", "releaseRef", "releaseEpoch", "symbol", "authorityRef", "cancelWriterId", "cancelWriterGeneration", "actionRef", "effectId", "planSha256", "receiptSha256", "receiptBytes", "preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256", "postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") || r.Version != m.Version || r.Lane != m.Lane || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.AuthorityRef != m.AuthorityRef || r.CancelWriterID != m.CancelWriterID || r.CancelWriterGeneration != m.CancelWriterGeneration || r.ActionRef != m.ActionRef || r.EffectID != m.EffectID || r.PlanSHA256 != m.PlanSHA256 || r.ReceiptSHA256 != m.ReceiptSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence || r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence || r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence || r.CurrentBookSequence != m.CurrentBookSequence || r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 || r.PreSourceSequence != p.SourceSequence || r.PreBookSequence != p.BookSequence || r.PreSourceSHA256 != p.SourceSHA256 || r.PreBookSHA256 != p.BookSHA256 || r.PostSourceSequence != r.PreSourceSequence+1 || r.PostBookSequence != r.PreBookSequence+1 || r.PostSourceSHA256 == r.PreSourceSHA256 || r.PostBookSHA256 == r.PreBookSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence || r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence || (r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentSourceSHA256 != r.PostSourceSHA256) || (r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) || !ownerModeDigestsV3(r.ReceiptSHA256, r.PostSourceSHA256, r.PostBookSHA256) {
		return zero, deny
	}
	original, ok := ownerModeRecoveryB64V3(r.ReceiptBytes, 8192)
	if !ok || ownerModeDigestV3(original) != r.ReceiptSHA256 {
		return zero, deny
	}
	receipt, e := VerifyHistoricalReleaseReceiptV1(planRaw, original)
	if e != nil {
		return zero, e
	}
	book, ok := ownerModeRecoveryB64V3(r.PostBookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(book) != r.PostBookSHA256 {
		return zero, deny
	}
	maxSource := ownerModeMaxRecoverySourceV3
	if p.Lane == OwnerFeeLaneV1 {
		maxSource = ownerFeeRecoverySourceMaxV5
	}
	src, ok := ownerModeRecoveryB64V3(r.PostSourceBytes, maxSource)
	if !ok || ownerModeDigestV3(src) != r.PostSourceSHA256 {
		return zero, deny
	}
	var rows []OwnerModeRecoveryBookRowV3
	if p.Lane == OwnerFeeLaneV1 {
		contextOnly := OwnerModePlanV3{Intent: OwnerModeIntentV3{ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol}, WriterID: p.OriginalWriterID, WriterGeneration: p.OriginalWriterGeneration}
		v, ok := readOwnerFeeNativeImagesModeV5(contextOnly, ownerFeeRecoveryReadV5{OuterPlanSHA256: r.PlanSHA256, OutcomeSHA256: r.ReceiptSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}, book, src, true, cumulative)
		if !ok || v.orders[p.OrderID].ID != "" || !v.matchEffect(p.EffectID, "cancel", "", r.PlanSHA256, r.ReceiptSHA256) || v.effectCount != 1 || v.postingCount != 0 || !v.events[r.PlanSHA256] || v.custody[p.OwnerID] != (ownerModeRecoveryCustodyV3{p.OwnerID, p.CustodyRef, receipt.CustodyVersionAfter, receipt.CustodySHA256After}) {
			return zero, deny
		}
		rows = make([]OwnerModeRecoveryBookRowV3, 0, len(v.book))
		for _, row := range v.book {
			rows = append(rows, row.OwnerModeRecoveryBookRowV3)
		}
	} else {
		scope := ownerModeStockScopeV3
		if p.Lane == BI2XAtomicCustodyLaneV1 {
			scope = ownerModeBI2XScopeV1
		}
		v, ok := readOwnerModeRecoveryImagesInScopeV3(p.ReleaseRef, p.Symbol, p.OriginalWriterID, p.ReleaseEpoch, p.OriginalWriterGeneration, ownerModeRecoveryReadV3{PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.ReceiptSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostBookSHA256: r.PostBookSHA256}, book, src, scope)
		if !ok || v.orders[p.OrderID].ID != "" || v.actualCount != 1 || !v.events[r.PlanSHA256] || v.effects[p.EffectID] != (ownerModeRecoveryEffectV3{p.EffectID, r.PlanSHA256, r.ReceiptSHA256}) || v.cust[p.OwnerID] != (ownerModeRecoveryCustodyV3{p.OwnerID, p.CustodyRef, receipt.CustodyVersionAfter, receipt.CustodySHA256After}) {
			return zero, deny
		}
		rows = v.book
	}
	// The native original transaction preserves unrelated holdings and lots;
	// this verifier checks authenticated actual postimage, canceled order
	// absence and exact original receipt/revision. It does not reconstruct a
	// missing pre-image or claim a current trading authorization.
	current := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence && r.CurrentSourceSHA256 == r.PostSourceSHA256 && r.CurrentBookSHA256 == r.PostBookSHA256
	if !current {
		rows = nil
	}
	return HistoricalReleaseVerifiedRecoveryV1{m, original, rows, current}, nil
}
