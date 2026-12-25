package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"math"
	"math/big"
)

const BI2XAtomicExitRecoveryDomainV1 = "BITDX_FUTURES_BI2X_ATOMIC_EXIT_RECOVERY_V1\n"

// Separate exact canonical signed manifest for an original native CANCEL,
// WHOLE_PAIRED_CLOSE or PARTIAL_PAIRED_CLOSE action. It cannot be verified
// under the opening recovery domain or an opening order ID.
type BI2XAtomicExitRecoveryManifestV1 struct {
	Version               int    `json:"version"`
	CustodyLane           string `json:"custodyLane"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	ActionRef             string `json:"actionRef"`
	EffectID              string `json:"effectId"`
	Kind                  string `json:"kind"`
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

type BI2XAtomicVerifiedExitRecoveryV1 struct {
	manifest  BI2XAtomicExitRecoveryManifestV1
	receipt   []byte
	book      []OwnerModeRecoveryBookRowV3
	immediate bool
}

func (v BI2XAtomicVerifiedExitRecoveryV1) OriginalReceipt() ([]byte, bool) {
	if len(v.receipt) == 0 {
		return nil, false
	}
	return bytes.Clone(v.receipt), true
}
func (v BI2XAtomicVerifiedExitRecoveryV1) ObservationExpiresUnix() (int64, bool) {
	if len(v.receipt) == 0 {
		return 0, false
	}
	return v.manifest.ExpiresUnix, true
}
func (v BI2XAtomicVerifiedExitRecoveryV1) CurrentBook() (BI2XAtomicExitRecoveryManifestV1, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.immediate || len(v.receipt) == 0 {
		return BI2XAtomicExitRecoveryManifestV1{}, nil, false
	}
	return v.manifest, append([]OwnerModeRecoveryBookRowV3{}, v.book...), true
}

// Verify the exact committed read_bi2x_atomic_v4_exit_v1 original bytes and
// independent recovery manifest after native role-bound execution. The
// independently approved recovery pin is shared with opening recovery but
// its actual separate recovery authority must also be independent of the
// relevant exit owner/policy/clearing/match roles. No signer, grant, source of
// funds or actual authority is created by this parser.
func VerifyBI2XAtomicExitRecoveryV1(pin BI2XAtomicRecoveryPinV1, planRaw, readerRaw, manifestRaw, signature []byte, nowUnix int64) (BI2XAtomicVerifiedExitRecoveryV1, error) {
	var zero BI2XAtomicVerifiedExitRecoveryV1
	deny := ErrOwnerModeInvalidV3
	if !ownerModeRecoveryPinValidInScopeV3(pin.OwnerModeRecoveryPinV3, ownerModeBI2XScopeV1) || nowUnix < 1 || nowUnix >= pin.ExpiresUnix ||
		len(planRaw) == 0 || len(planRaw) > bi2xExitMaxPlanV1 || len(readerRaw) == 0 || len(readerRaw) > ownerModeMaxRecoveryReadV3 ||
		len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != ed25519.SignatureSize ||
		(len(pin.OriginalMarkSigner) != 0 && len(pin.OriginalMarkSigner) != ed25519.PublicKeySize) {
		return zero, deny
	}
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	pin.RecoverySigner = bytes.Clone(pin.RecoverySigner)
	pin.OriginalMarkSigner = bytes.Clone(pin.OriginalMarkSigner)
	marked, e := DecodeBI2XAtomicExitPlanV1(planRaw)
	if e != nil || !ownerModeRecoveryPinValidInScopeV3(pin.OwnerModeRecoveryPinV3, ownerModeBI2XScopeV1) {
		return zero, deny
	}
	p := marked.Plan
	if p.Kind != "CANCEL" {
		if marked.Mark == nil || !bi2xAtomicRecoveryPinValidV1(pin) {
			return zero, deny
		}
		markBytes, markErr := BI2XAtomicMarkSignBytesV1(*marked.Mark)
		if markErr != nil || marked.Mark.MarkSignerRef != pin.OriginalMarkSignerRef || marked.Mark.HostRef != pin.OriginalMarkHostRef ||
			marked.Mark.ReaderPolicySHA256 != pin.OriginalReaderPolicySHA256 || !ed25519.Verify(pin.OriginalMarkSigner, markBytes, marked.MarkSignature) {
			return zero, deny
		}
	}
	// Historical replay and genuine release-only cancellation do not require
	// a new live mark/reader. The original native receipt and independent
	// current-head signature remain mandatory. No recreated reader lease.
	var m BI2XAtomicExitRecoveryManifestV1
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) ||
		!ed25519.Verify(pin.RecoverySigner, append([]byte(BI2XAtomicExitRecoveryDomainV1), manifestRaw...), signature) ||
		m.Version != 4 || m.CustodyLane != BI2XAtomicCustodyLaneV1 || m.SignerRef != pin.RecoverySignerRef || m.CurrentCheckpointRef != pin.CurrentCheckpointRef || m.CurrentCheckpointRef == p.CheckpointRef ||
		m.ReleaseRef != pin.ReleaseRef || m.ReleaseEpoch != pin.ReleaseEpoch || m.Symbol != pin.Symbol || m.WriterID != pin.WriterID || m.WriterGeneration != pin.WriterGeneration ||
		m.ActionRef != p.ActionRef || m.EffectID != p.EffectID || m.Kind != p.Kind || m.PlanSHA256 != ownerModeDigestV3(planRaw) || m.ReaderSHA256 != ownerModeDigestV3(readerRaw) ||
		m.CurrentSourceSequence != pin.CurrentSourceSequence || m.CurrentBookSequence != pin.CurrentBookSequence ||
		m.CurrentSourceSHA256 != pin.CurrentSourceSHA256 || m.CurrentBookSHA256 != pin.CurrentBookSHA256 ||
		m.ObservedUnix < 1 || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > pin.ExpiresUnix || m.ObservedUnix >= m.ExpiresUnix ||
		p.ReleaseRef != pin.ReleaseRef || p.ReleaseEpoch != pin.ReleaseEpoch || p.Symbol != pin.Symbol || p.WriterGeneration > m.WriterGeneration ||
		(p.WriterGeneration == m.WriterGeneration && p.WriterID != m.WriterID) {
		return zero, deny
	}
	var rr struct {
		ownerModeRecoveryReadV3
		CustodyLane string `json:"custodyLane"`
	}
	if !ownerModeReadObjectV3(readerRaw, &rr, "custodyLane", "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "planSha256", "outcomeSha256", "outcomeBytes",
		"preSourceSequence", "preBookSequence", "preSourceSha256", "preBookSha256", "postSourceSequence", "postBookSequence", "postSourceSha256", "postBookSha256",
		"postSourceBytes", "postBookBytes", "currentSourceSequence", "currentBookSequence", "currentSourceSha256", "currentBookSha256") ||
		rr.CustodyLane != BI2XAtomicCustodyLaneV1 {
		return zero, deny
	}
	r := rr.ownerModeRecoveryReadV3
	if r.Version != m.Version || r.ReleaseRef != m.ReleaseRef || r.ReleaseEpoch != m.ReleaseEpoch || r.Symbol != m.Symbol || r.WriterID != m.WriterID || r.WriterGeneration != m.WriterGeneration ||
		r.PlanSHA256 != m.PlanSHA256 || r.OutcomeSHA256 != m.OutcomeSHA256 || r.PreSourceSequence != m.PreSourceSequence || r.PreBookSequence != m.PreBookSequence ||
		r.PreSourceSHA256 != m.PreSourceSHA256 || r.PreBookSHA256 != m.PreBookSHA256 || r.PostSourceSequence != m.PostSourceSequence || r.PostBookSequence != m.PostBookSequence ||
		r.PostSourceSHA256 != m.PostSourceSHA256 || r.PostBookSHA256 != m.PostBookSHA256 || r.CurrentSourceSequence != m.CurrentSourceSequence || r.CurrentBookSequence != m.CurrentBookSequence ||
		r.CurrentSourceSHA256 != m.CurrentSourceSHA256 || r.CurrentBookSHA256 != m.CurrentBookSHA256 ||
		r.PreSourceSequence != p.SourceSequence || r.PreBookSequence != p.BookSequence || r.PreSourceSHA256 != p.SourceSHA256 || r.PreBookSHA256 != p.BookSHA256 ||
		r.PreSourceSequence == math.MaxInt64 || r.PostSourceSequence != r.PreSourceSequence+1 ||
		(r.PostBookSequence != r.PreBookSequence && (r.PreBookSequence == math.MaxInt64 || r.PostBookSequence != r.PreBookSequence+1)) ||
		(r.PostBookSequence == r.PreBookSequence) != (r.PostBookSHA256 == r.PreBookSHA256) ||
		(p.Kind == "CANCEL" && r.PostBookSequence == r.PreBookSequence) ||
		r.PostSourceSHA256 == r.PreSourceSHA256 || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence ||
		r.CurrentBookSequence-r.PostBookSequence > r.CurrentSourceSequence-r.PostSourceSequence ||
		(r.CurrentSourceSequence == r.PostSourceSequence && r.WriterGeneration == p.WriterGeneration && r.CurrentSourceSHA256 != r.PostSourceSHA256) ||
		(r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) ||
		!ownerModeDigestsV3(r.PreSourceSHA256, r.PreBookSHA256, r.PostSourceSHA256, r.PostBookSHA256, r.OutcomeSHA256) {
		return zero, deny
	}
	raw, ok := ownerModeRecoveryB64V3(r.OutcomeBytes, 8192)
	if !ok || ownerModeDigestV3(raw) != r.OutcomeSHA256 {
		return zero, deny
	}
	receipt, e := DecodeBI2XAtomicExitReceiptV1(raw, planRaw)
	if e != nil || receipt.DecisionUnix > m.ObservedUnix {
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
	v, ok := readOwnerModeRecoveryImagesInScopeV3(p.ReleaseRef, p.Symbol, p.WriterID, p.ReleaseEpoch, p.WriterGeneration, r, bookRaw, sourceRaw, ownerModeBI2XScopeV1)
	if !ok || !matchBI2XAtomicExitImageV1(p, receipt, r, v) {
		return zero, deny
	}
	immediate := r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentBookSequence == r.PostBookSequence &&
		r.CurrentSourceSHA256 == r.PostSourceSHA256 && r.CurrentBookSHA256 == r.PostBookSHA256 && r.WriterID == p.WriterID && r.WriterGeneration == p.WriterGeneration && m.CurrentCheckpointRef != p.CheckpointRef
	book := v.book
	if !immediate {
		book = nil
	}
	return BI2XAtomicVerifiedExitRecoveryV1{manifest: m, receipt: raw, book: book, immediate: immediate}, nil
}

func matchBI2XAtomicExitImageV1(p AtomicBI2XExitCoreV4, receipt BI2XAtomicExitReceiptV1, r ownerModeRecoveryReadV3, v *ownerModeRecoveryImagesV3) bool {
	if v == nil || v.actualCount != 1 || !v.events[r.PlanSHA256] {
		return false
	}
	effect, ok := v.effects[p.EffectID]
	if !ok || effect.PlanSHA256 != r.PlanSHA256 || effect.ReceiptSHA256 != r.OutcomeSHA256 {
		return false
	}
	changedCustody := func(owner, ref, digest string, version int64) bool {
		c, ok := v.cust[owner]
		return ok && c.CustodyRef == ref && version < math.MaxInt64 && c.Version == version+1 && c.CustodySHA256 != digest
	}
	if !changedCustody(p.First.OwnerID, p.First.CustodyRef, p.First.CustodySHA256, p.First.CustodyVersion) {
		return false
	}
	if p.Kind == "CANCEL" {
		// Verify original target absence and custody. The authenticated current
		// source and native same-transaction witness must preserve preexisting
		// lots. A pre-image digest alone cannot enumerate untouched prior lots.
		_, exists := v.orders[p.First.OrderID]
		return !exists
	}
	if p.Second == nil || p.Clearing == nil || !changedCustody(p.Second.OwnerID, p.Second.CustodyRef, p.Second.CustodySHA256, p.Second.CustodyVersion) ||
		!changedCustody(p.Clearing.OwnerID, p.Clearing.CustodyRef, p.Clearing.CustodySHA256, p.Clearing.Version) {
		return false
	}
	if p.Kind == "WHOLE_PAIRED_CLOSE" {
		_, longExists := v.lots[p.First.LotID]
		_, shortExists := v.lots[p.Second.LotID]
		return !longExists && !shortExists
	}
	if p.Kind != "PARTIAL_PAIRED_CLOSE" || receipt.Slice == nil {
		return false
	}
	sameResidual := func(leg AtomicV3ExitLeg, s AtomicV3PartialLegReceipt) bool {
		l, ok := v.lots[leg.LotID]
		if !ok || l.Account != leg.OwnerID || l.OriginOrderID != leg.OrderID || l.Side != leg.Side ||
			l.Version != s.LotVersionAfter || l.QtyRaw != s.QuantityAfter || l.RiskRaw != s.RiskAfter || l.FeeRaw != s.FeeAfter {
			return false
		}
		basis, ok := ownerModeRecoveryIntegerV3(l.EntryNotionalRaw)
		// Do not recompute residual entry basis using price*quantity. The
		// native original slice carries the exact stored residual atoms.
		return ok && basis.Cmp(big.NewInt(s.BasisAfter)) == 0
	}
	return sameResidual(p.First, receipt.Slice.Long) && sameResidual(*p.Second, receipt.Slice.Short)
}
