package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"math"
)

// Exact signed BI2X native original decision and independently approved current
// checkpoint; version4/BI2X_ONLY is never stock authority.
const BI2XAtomicRecoveryDomainV1 = "BITDX_FUTURES_BI2X_ATOMIC_RECOVERY_V1\n"

type BI2XAtomicRecoveryManifestV1 struct {
	Version               int    `json:"version"`
	CustodyLane           string `json:"custodyLane"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	OrderID               string `json:"orderId"`
	PlanSHA256            string `json:"planSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	ReaderSHA256          string `json:"readerSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}

// Independently protected current scope and historical original mark signer and
// policy. The original standing lease bytes are not present in this read: no
// reconstructed lease proof, current mark or inferred authority from replay.
type BI2XAtomicRecoveryPinV1 struct {
	OwnerModeRecoveryPinV3
	OriginalMarkSignerRef, OriginalMarkHostRef, OriginalReaderPolicySHA256 string
	OriginalMarkSigner                                                     ed25519.PublicKey
}

func bi2xAtomicRecoveryPinValidV1(p BI2XAtomicRecoveryPinV1) bool {
	return ownerModeRecoveryPinValidInScopeV3(p.OwnerModeRecoveryPinV3, ownerModeBI2XScopeV1) && ownerModeIDsV3(p.OriginalMarkSignerRef, p.OriginalMarkHostRef) && ownerModeValidDigestV3(p.OriginalReaderPolicySHA256) && len(p.OriginalMarkSigner) == ed25519.PublicKeySize && !bytes.Equal(p.OriginalMarkSigner, make([]byte, ed25519.PublicKeySize)) && p.OriginalMarkSignerRef != p.RecoverySignerRef && p.OriginalMarkSignerRef != p.CheckpointSignerRef && !bytes.Equal(p.OriginalMarkSigner, p.RecoverySigner) && ownerModeDigestV3(p.OriginalMarkSigner) != p.CheckpointSignerSHA256
}

// Opaque original result; historical replay never yields a current Book.
type BI2XAtomicVerifiedRecoveryV1 struct {
	manifest  BI2XAtomicRecoveryManifestV1
	outcome   []byte
	book      []OwnerModeRecoveryBookRowV3
	immediate bool
}

func (v BI2XAtomicVerifiedRecoveryV1) OriginalOutcome() ([]byte, bool) {
	if len(v.outcome) == 0 {
		return nil, false
	}
	return bytes.Clone(v.outcome), true
}
func (v BI2XAtomicVerifiedRecoveryV1) ObservationExpiresUnix() (int64, bool) {
	if len(v.outcome) == 0 {
		return 0, false
	}
	return v.manifest.ExpiresUnix, true
}
func (v BI2XAtomicVerifiedRecoveryV1) CurrentBook() (BI2XAtomicRecoveryManifestV1, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.immediate || len(v.outcome) == 0 {
		return BI2XAtomicRecoveryManifestV1{}, nil, false
	}
	return v.manifest, append([]OwnerModeRecoveryBookRowV3{}, v.book...), true
}

// Verify the exact dedicated native read and original mark signature, together
// with the separately pinned current checkpoint. No current-mark requirement
// for historical replay; no new order submission. Distinct keys alone cannot
// establish deployed independent custody.
func VerifyBI2XAtomicRecoveryV1(pin BI2XAtomicRecoveryPinV1, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (BI2XAtomicVerifiedRecoveryV1, error) {
	var zero BI2XAtomicVerifiedRecoveryV1
	deny := ErrOwnerModeInvalidV3
	if !bi2xAtomicRecoveryPinValidV1(pin) || nowUnix < 1 || nowUnix >= pin.ExpiresUnix ||
		len(planRaw) == 0 || len(planRaw) > ownerModeMaxPlanBytesV3 || len(readerRaw) == 0 || len(readerRaw) > ownerModeMaxRecoveryReadV3 ||
		len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != ed25519.SignatureSize {
		return zero, deny
	}
	// Snapshot only bounded inputs. No caller-owned slice may be concurrently
	// mutated during capture, including the independently approved key.
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	pin.OriginalMarkSigner = bytes.Clone(pin.OriginalMarkSigner)
	marked, e := DecodeBI2XAtomicPlanV1(planRaw)
	plan := marked.Plan
	markBytes, markErr := BI2XAtomicMarkSignBytesV1(marked.Mark)
	if e != nil || markErr != nil || plan.Intent.ReduceOnly || !bi2xAtomicRecoveryPinValidV1(pin) || marked.Mark.MarkSignerRef != pin.OriginalMarkSignerRef || marked.Mark.HostRef != pin.OriginalMarkHostRef || marked.Mark.ReaderPolicySHA256 != pin.OriginalReaderPolicySHA256 || !ed25519.Verify(pin.OriginalMarkSigner, markBytes, marked.MarkSignature) {
		return zero, deny
	}
	var m BI2XAtomicRecoveryManifestV1
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) ||
		!ed25519.Verify(pin.RecoverySigner, append([]byte(BI2XAtomicRecoveryDomainV1), manifestRaw...), signature) ||
		m.Version != 4 || m.CustodyLane != BI2XAtomicCustodyLaneV1 || m.SignerRef != pin.RecoverySignerRef || m.CurrentCheckpointRef != pin.CurrentCheckpointRef ||
		m.CurrentCheckpointRef == plan.CheckpointRef || m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.WriterID != pin.WriterID ||
		m.WriterGeneration != pin.WriterGeneration || m.OrderID != plan.Intent.OrderID || m.PlanSHA256 != ownerModeDigestV3(planRaw) ||
		m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence ||
		m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 ||
		m.ObservedUnix < 1 || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > pin.ExpiresUnix ||
		m.ObservedUnix >= m.ExpiresUnix || plan.Intent.ReleaseRef != pin.ReleaseRef || plan.Intent.ReleaseEpoch != pin.ReleaseEpoch ||
		plan.Intent.Symbol != pin.Symbol || plan.WriterGeneration > m.WriterGeneration ||
		(plan.WriterGeneration == m.WriterGeneration && plan.WriterID != m.WriterID) {
		return zero, deny
	}
	var rr struct {
		ownerModeRecoveryReadV3
		CustodyLane string `json:"custodyLane"`
	}
	if !ownerModeReadObjectV3(readerRaw, &rr, "custodyLane", "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "planSha256", "outcomeSha256", "outcomeBytes",
		"preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256",
		"postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") || rr.CustodyLane != BI2XAtomicCustodyLaneV1 {
		return zero, deny
	}
	r := rr.ownerModeRecoveryReadV3
	if r.Version != m.Version || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.WriterID != m.WriterID || r.WriterGeneration != m.WriterGeneration ||
		r.PlanSHA256 != m.PlanSHA256 || r.OutcomeSHA256 != m.OutcomeSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence ||
		r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence ||
		r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence ||
		r.CurrentBookSequence != m.CurrentBookSequence || r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 ||
		r.PreSourceSequence != plan.CheckpointSequence || r.PreBookSequence != plan.BookSequence || r.PreSourceSHA256 != plan.SourceHeadSHA256 || r.PreBookSHA256 != plan.BookHeadSHA256 ||
		r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 ||
		(r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) ||
		(r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) ||
		r.PostSourceSHA256 == r.PreSourceSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence ||
		r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence ||
		(r.CurrentSourceSequence == r.PostSourceSequence && r.WriterGeneration == plan.WriterGeneration && r.CurrentSourceSHA256 != r.PostSourceSHA256) ||
		(r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) ||
		!ownerModeDigestsV3(r.OutcomeSHA256, r.PostBookSHA256, r.PostSourceSHA256) {
		return zero, deny
	}
	outRaw, ok := ownerModeRecoveryB64V3(r.OutcomeBytes, ownerModeMaxOutcomeBytesV3)
	if !ok || ownerModeDigestV3(outRaw) != r.OutcomeSHA256 {
		return zero, deny
	}
	wrapped, e := DecodeBI2XAtomicOutcomeV1(outRaw, marked)
	out := wrapped.Outcome
	if e != nil || out.DecisionUnix > m.ObservedUnix || (out.Outcome == "REFUSED" && r.PostBookSequence != r.PreBookSequence) || (out.Outcome == "COMMITTED" && out.AtomicCommitRef != "atomic-"+r.PlanSHA256) {
		return zero, deny
	}
	bookRaw, ok := ownerModeRecoveryB64V3(r.PostBookBytes, ownerModeMaxRecoveryBookV3)
	if !ok || ownerModeDigestV3(bookRaw) != r.PostBookSHA256 {
		return zero, deny
	}
	sourceRaw, ok := ownerModeRecoveryB64V3(r.PostSourceBytes, ownerModeMaxRecoverySourceV3)
	if !ok || ownerModeDigestV3(sourceRaw) != r.PostSourceSHA256 {
		return zero, deny
	}
	book, ok := ownerModeVerifyRecoveryImagesInScopeV3(plan, out, r, bookRaw, sourceRaw, ownerModeBI2XScopeV1)
	if !ok {
		return zero, deny
	}
	immediate := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence && r.CurrentSourceSHA256 == r.PostSourceSHA256 &&
		r.CurrentBookSHA256 == r.PostBookSHA256 && r.WriterID == plan.WriterID && r.WriterGeneration == plan.WriterGeneration && m.CurrentCheckpointRef != plan.CheckpointRef
	if !immediate {
		book = nil
	}
	return BI2XAtomicVerifiedRecoveryV1{manifest: m, outcome: outRaw, book: book, immediate: immediate}, nil
}
