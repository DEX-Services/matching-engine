package futuresv2wallet

import (
	"bytes"
	"math"
)

const BI2XFeeNativeReaderMaxV8 = BI2XFeeNativeReadMaxV8

// Current pins are obtained independently of the raw native original reader.
// OriginalAuthenticationMillis is an independently retained verification
// timestamp, NOT inferred from the native integer decisionUnix. It is used
// solely to reverify the original credential transcript, never as a current mark.
type BI2XFeeRecoveryPinV8 struct {
	Current                      OwnerModeRecoveryPinV3
	CurrentCheckpointSigner      OwnerFeeSignerPinV1
	OriginalPins                 BI2XFeeNativePinsV8
	OriginalLeaseSHA256          string
	OriginalAuthenticationMillis int64
	OuterPlanSHA256              string
	Kind                         string
}
type BI2XFeeRecoveryManifestV8 struct {
	Version               int    `json:"version"`
	Lane                  string `json:"lane"`
	CustodyLane           string `json:"custodyLane"`
	SignerRef             string `json:"signerRef"`
	ReleaseRef            string `json:"releaseRef"`
	ReleaseEpoch          int64  `json:"releaseEpoch"`
	Symbol                string `json:"symbol"`
	WriterID              string `json:"writerId"`
	WriterGeneration      int64  `json:"writerGeneration"`
	LeaseSHA256           string `json:"leaseSha256"`
	Kind                  string `json:"kind"`
	PlanRef               string `json:"planRef"`
	OuterPlanSHA256       string `json:"outerPlanSha256"`
	InnerPlanSHA256       string `json:"innerPlanSha256"`
	ReaderSHA256          string `json:"readerSha256"`
	ProofSHA256           string `json:"proofSha256"`
	OutcomeSHA256         string `json:"outcomeSha256"`
	EventSHA256           string `json:"eventSha256"`
	PreSourceSequence     int64  `json:"preSourceSequence"`
	PreBookSequence       int64  `json:"preBookSequence"`
	PreSourceSHA256       string `json:"preSourceSha256"`
	PreBookSHA256         string `json:"preBookSha256"`
	PostSourceSequence    int64  `json:"postSourceSequence"`
	PostBookSequence      int64  `json:"postBookSequence"`
	PostSourceSHA256      string `json:"postSourceSha256"`
	PostBookSHA256        string `json:"postBookSha256"`
	CurrentCheckpointRef  string `json:"currentCheckpointRef"`
	CurrentSourceSequence int64  `json:"currentSourceSequence"`
	CurrentBookSequence   int64  `json:"currentBookSequence"`
	CurrentSourceSHA256   string `json:"currentSourceSha256"`
	CurrentBookSHA256     string `json:"currentBookSha256"`
	ObservedUnix          int64  `json:"observedUnix"`
	ExpiresUnix           int64  `json:"expiresUnix"`
}
type bi2xFeeRecoveryEnvelopeV8 struct {
	signed             BI2XFeeRecoveryManifestV8
	read               BI2XFeeNativeReadV8
	nativeContext      bi2xFeePlanContextV1
	originalCheckpoint BI2XFeeCheckpointV8
	currentCheckpoint  BI2XFeeCheckpointV8
	pre, post          bi2xFeeImagesV8
	event              BI2XFeeNativeEventV8
	originalAuthMillis int64
}

func ownBI2XFeeRecoveryPinsV8(pin BI2XFeeRecoveryPinV8) (BI2XFeeRecoveryPinV8, bool) {
	fail := BI2XFeeRecoveryPinV8{}
	if len(pin.Current.RecoverySigner) != 32 || len(pin.OriginalPins.Owners) > 65 || len(pin.OriginalPins.Clearing) > 1 || !bi2xMillisV1(pin.OriginalAuthenticationMillis) || !ownerModeDigestsV3(pin.OriginalLeaseSHA256, pin.OuterPlanSHA256) || (pin.Kind != "OPEN" && pin.Kind != "CANCEL" && pin.Kind != "CLOSE") {
		return fail, false
	}
	pin.Current.RecoverySigner = bytes.Clone(pin.Current.RecoverySigner)
	if !ownerModeRecoveryPinValidInScopeV3(pin.Current, ownerModeBI2XScopeV1) {
		return fail, false
	}
	var ok bool
	pin.CurrentCheckpointSigner, ok = ownBI2XFeeSignerV1(pin.CurrentCheckpointSigner)
	if !ok || pin.CurrentCheckpointSigner.Ref != pin.Current.CheckpointSignerRef || ownerModeDigestV3(pin.CurrentCheckpointSigner.Key) != pin.Current.CheckpointSignerSHA256 {
		return fail, false
	}
	own := func(v OwnerFeeSignerPinV1, checkpoint bool) (OwnerFeeSignerPinV1, bool) {
		// Optional nonparticipating pins may be absent, but never partially supplied.
		if v.Ref == "" && len(v.Key) == 0 {
			return OwnerFeeSignerPinV1{}, true
		}
		p, good := ownBI2XFeeSignerV1(v)
		if !good || p.Ref == pin.Current.RecoverySignerRef || bytes.Equal(p.Key, pin.Current.RecoverySigner) {
			return OwnerFeeSignerPinV1{}, false
		}
		sameRef := p.Ref == pin.CurrentCheckpointSigner.Ref
		sameKey := bytes.Equal(p.Key, pin.CurrentCheckpointSigner.Key)
		if (sameRef || sameKey) && !(checkpoint && sameRef && sameKey) {
			return OwnerFeeSignerPinV1{}, false
		}
		return p, true
	}
	for _, p := range []*OwnerFeeSignerPinV1{&pin.OriginalPins.Policy, &pin.OriginalPins.Mark, &pin.OriginalPins.ReaderIssuer, &pin.OriginalPins.Recipients, &pin.OriginalPins.Match} {
		*p, ok = own(*p, false)
		if !ok {
			return fail, false
		}
	}
	pin.OriginalPins.Checkpoint, ok = own(pin.OriginalPins.Checkpoint, true)
	if !ok {
		return fail, false
	}
	for _, m := range [](*map[string]OwnerFeeSignerPinV1){&pin.OriginalPins.Owners, &pin.OriginalPins.Clearing} {
		owned := make(map[string]OwnerFeeSignerPinV1, len(*m))
		for id, v := range *m {
			p, good := own(v, false)
			if !good || !feeSignerPinGoodV1(p) || !ownerModeIDsV3(id) {
				return fail, false
			}
			owned[id] = p
		}
		*m = owned
	}
	return pin, true
}
func bi2xFeeRecoveryPlanContextV8(raw []byte, kind string) (bi2xFeePlanContextV1, string, bool) {
	if kind == "OPEN" {
		c, ok := bi2xFeeContextV1(raw, kind)
		if !ok {
			return c, "", false
		}
		p, e := DecodeBI2XFeeOpeningPlanV1(raw)
		if e != nil {
			return c, "", false
		}
		inner, e := DecodeBI2XAtomicPlanV1(p.InnerPlan)
		if e != nil {
			return c, "", false
		}
		return c, inner.Plan.PlanRef, true
	}
	p, e := DecodeBI2XFeeExitPlanV1(raw)
	if e != nil {
		return bi2xFeePlanContextV1{}, "", false
	}
	inner, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
	if e != nil {
		return bi2xFeePlanContextV1{}, "", false
	}
	d := inner.Plan
	if kind == "CANCEL" && d.Kind == "CANCEL" {
		return bi2xFeePlanContextV1{purpose: "CANCEL", innerSHA: p.InnerExitPlanSHA256, release: d.ReleaseRef, symbol: d.Symbol, writer: d.WriterID, checkpoint: d.CheckpointRef, sourceHash: d.SourceSHA256, bookHash: d.BookSHA256, epoch: d.ReleaseEpoch, generation: d.WriterGeneration, sourceSeq: d.SourceSequence, bookSeq: d.BookSequence, observed: d.ObservedUnix, expires: d.ExpiresUnix}, d.ActionRef, true
	}
	if kind == "CLOSE" && d.Kind != "CANCEL" {
		c, ok := bi2xFeeContextV1(raw, kind)
		return c, d.ActionRef, ok
	}
	return bi2xFeePlanContextV1{}, "", false
}
func bi2xFeeCurrentCheckpointV8(raw, sig []byte, p BI2XFeeRecoveryPinV8, now int64) (BI2XFeeCheckpointV8, bool) {
	var v BI2XFeeCheckpointV8
	w := p.Current
	ok := ownerModeDecodeV3(raw, &v, 8192) && v.Version == 8 && v.Lane == BI2XFeeLaneV1 && v.CustodyLane == BI2XAtomicCustodyLaneV1 && v.CheckpointRef == w.CurrentCheckpointRef && v.ReleaseRef == w.ReleaseRef && v.ReleaseEpoch == w.ReleaseEpoch && v.Symbol == w.Symbol && v.WriterID == w.WriterID && v.WriterGeneration == w.WriterGeneration && v.SourceSequence == w.CurrentSourceSequence && v.BookSequence == w.CurrentBookSequence && v.SourceSHA256 == w.CurrentSourceSHA256 && v.BookSHA256 == w.CurrentBookSHA256 && v.ObservedUnix > 0 && v.ObservedUnix <= now && v.ExpiresUnix > now && v.ExpiresUnix <= 999999999999 && feeVerifyV1(p.CurrentCheckpointSigner, BI2XFeeCheckpointDomainV8, raw, sig)
	return v, ok
}
func bi2xFeeCheckpointForImageV8(c bi2xFeePlanContextV1, seq, bookSeq int64, source, book string) BI2XFeeCheckpointV8 {
	return BI2XFeeCheckpointV8{Version: 8, Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, SourceSequence: seq, BookSequence: bookSeq, SourceSHA256: source, BookSHA256: book}
}
func bi2xFeeReadMatchesManifestV8(r BI2XFeeNativeReadV8, m BI2XFeeRecoveryManifestV8) bool {
	return r.Version == m.Version && r.Lane == m.Lane && r.CustodyLane == m.CustodyLane && r.ReleaseRef == m.ReleaseRef && r.ReleaseEpoch == m.ReleaseEpoch && r.Symbol == m.Symbol && r.WriterID == m.WriterID && r.WriterGeneration == m.WriterGeneration && r.Kind == m.Kind && r.PlanRef == m.PlanRef && r.OuterPlanSHA256 == m.OuterPlanSHA256 && r.InnerPlanSHA256 == m.InnerPlanSHA256 && r.ProofSHA256 == m.ProofSHA256 && r.OutcomeSHA256 == m.OutcomeSHA256 && r.EventSHA256 == m.EventSHA256 && r.PreSourceSequence == m.PreSourceSequence && r.PreBookSequence == m.PreBookSequence && r.PreSourceSHA256 == m.PreSourceSHA256 && r.PreBookSHA256 == m.PreBookSHA256 && r.PostSourceSequence == m.PostSourceSequence && r.PostBookSequence == m.PostBookSequence && r.PostSourceSHA256 == m.PostSourceSHA256 && r.PostBookSHA256 == m.PostBookSHA256 && r.CurrentSourceSequence == m.CurrentSourceSequence && r.CurrentBookSequence == m.CurrentBookSequence && r.CurrentSourceSHA256 == m.CurrentSourceSHA256 && r.CurrentBookSHA256 == m.CurrentBookSHA256
}
func bi2xFeeOriginalRecipientPreimageV8(raw []byte, pre bi2xFeeNativeSourceV8) bool {
	var p BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(raw, &p, ownerFeeCurrentRecipientMaxV1) {
		return false
	}
	old := map[string]bi2xFeeNativeRecipientV8{}
	for _, r := range pre.FeeRecipients {
		old[r.RecipientID] = r
	}
	for _, x := range p.Recipients {
		v, ok := old[x.RecipientID]
		if !ok || v.CustodyRef != x.CustodyRef || v.ApprovalRef != x.ApprovalRef || v.ApprovalSHA256 != x.ApprovalSHA256 || v.Revision != x.CustodyVersion || v.CustodySHA256 != x.CustodySHA256 || v.CreditedRaw != x.CreditedRaw {
			return false
		}
	}
	return true
}
func verifyBI2XFeeRecoveryEnvelopeV8(pin BI2XFeeRecoveryPinV8, proof BI2XFeeNativeProofV8, planRaw, readerRaw, manifestRaw, signature, currentCheckpointRaw, currentCheckpointSignature []byte, nowUnix int64) (bi2xFeeRecoveryEnvelopeV8, error) {
	var z bi2xFeeRecoveryEnvelopeV8
	fail := ErrOwnerModeInvalidV3
	if len(planRaw) == 0 || len(planRaw) > feeMaxPlanBytesV1 || len(readerRaw) == 0 || len(readerRaw) > BI2XFeeNativeReaderMaxV8 || len(manifestRaw) == 0 || len(manifestRaw) > 8192 || len(signature) != 64 || len(currentCheckpointRaw) == 0 || len(currentCheckpointRaw) > 8192 || len(currentCheckpointSignature) != 64 ||
		len(proof.CheckpointBytes) == 0 || len(proof.CheckpointBytes) > 8192 || len(proof.CheckpointSignature) != 64 || len(proof.ReaderLeaseBytes) > 8192 || len(proof.RecipientBytes) > ownerFeeCurrentRecipientMaxV1 || (len(proof.RecipientSignature) != 0 && len(proof.RecipientSignature) != 64) {
		return z, fail
	}
	pin, ok := ownBI2XFeeRecoveryPinsV8(pin)
	if !ok {
		return z, fail
	}
	planRaw, readerRaw, manifestRaw, signature = bytes.Clone(planRaw), bytes.Clone(readerRaw), bytes.Clone(manifestRaw), bytes.Clone(signature)
	currentCheckpointRaw, currentCheckpointSignature = bytes.Clone(currentCheckpointRaw), bytes.Clone(currentCheckpointSignature)
	proof.CheckpointBytes, proof.CheckpointSignature = bytes.Clone(proof.CheckpointBytes), bytes.Clone(proof.CheckpointSignature)
	proof.ReaderLeaseBytes, proof.RecipientBytes, proof.RecipientSignature = bytes.Clone(proof.ReaderLeaseBytes), bytes.Clone(proof.RecipientBytes), bytes.Clone(proof.RecipientSignature)
	cp, ok := bi2xFeeCurrentCheckpointV8(currentCheckpointRaw, currentCheckpointSignature, pin, nowUnix)
	if !ok {
		return z, fail
	}
	c, planRef, ok := bi2xFeeRecoveryPlanContextV8(planRaw, pin.Kind)
	if !ok || c.release != pin.Current.ReleaseRef || c.epoch != pin.Current.ReleaseEpoch || c.symbol != pin.Current.Symbol || c.generation > pin.Current.WriterGeneration || (c.generation == pin.Current.WriterGeneration && c.writer != pin.Current.WriterID) || ownerModeDigestV3(planRaw) != pin.OuterPlanSHA256 || planRef == "" || cp.CheckpointRef == c.checkpoint {
		return z, fail
	}
	var m BI2XFeeRecoveryManifestV8
	p := pin.Current
	if !ownerModeDecodeV3(manifestRaw, &m, 8192) || !feeVerifyV1(OwnerFeeSignerPinV1{Ref: p.RecoverySignerRef, Key: p.RecoverySigner}, BI2XFeeRecoveryDomainV8, manifestRaw, signature) ||
		m.Version != 8 || m.Lane != BI2XFeeLaneV1 || m.CustodyLane != BI2XAtomicCustodyLaneV1 || m.SignerRef != p.RecoverySignerRef || m.ReleaseRef != p.ReleaseRef || m.ReleaseEpoch != p.ReleaseEpoch || m.Symbol != p.Symbol || m.WriterID != p.WriterID || m.WriterGeneration != p.WriterGeneration || m.LeaseSHA256 != p.LeaseSHA256 ||
		m.Kind != pin.Kind || m.PlanRef != planRef || m.OuterPlanSHA256 != pin.OuterPlanSHA256 || m.InnerPlanSHA256 != c.innerSHA || m.ReaderSHA256 != ownerModeDigestV3(readerRaw) || m.CurrentCheckpointRef != p.CurrentCheckpointRef || m.CurrentSourceSequence != p.CurrentSourceSequence || m.CurrentBookSequence != p.CurrentBookSequence || m.CurrentSourceSHA256 != p.CurrentSourceSHA256 || m.CurrentBookSHA256 != p.CurrentBookSHA256 ||
		m.ObservedUnix < cp.ObservedUnix || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > cp.ExpiresUnix || m.ExpiresUnix > p.ExpiresUnix || !ownerModeDigestsV3(m.ProofSHA256, m.OutcomeSHA256, m.EventSHA256, m.PostSourceSHA256, m.PostBookSHA256) {
		return z, fail
	}
	if m.PreSourceSequence != c.sourceSeq || m.PreBookSequence != c.bookSeq || m.PreSourceSHA256 != c.sourceHash || m.PreBookSHA256 != c.bookHash || m.PreSourceSequence == math.MaxInt64 || m.PreBookSequence == math.MaxInt64 || m.PostSourceSequence != m.PreSourceSequence+1 || m.PostBookSequence != m.PreBookSequence+1 || m.PostSourceSHA256 == m.PreSourceSHA256 || m.PostBookSHA256 == m.PreBookSHA256 ||
		m.CurrentSourceSequence < m.PostSourceSequence || m.CurrentBookSequence < m.PostBookSequence || m.CurrentSourceSequence-m.PostSourceSequence != m.CurrentBookSequence-m.PostBookSequence ||
		(m.CurrentSourceSequence == m.PostSourceSequence && m.WriterGeneration == c.generation && m.CurrentSourceSHA256 != m.PostSourceSHA256) || (m.CurrentBookSequence == m.PostBookSequence && m.CurrentBookSHA256 != m.PostBookSHA256) {
		return z, fail
	}
	r, readErr := DecodeBI2XFeeNativeReadV8(readerRaw, planRaw, BI2XFeeNativeReadScopeV8{ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, OuterPlanSHA256: pin.OuterPlanSHA256, Kind: pin.Kind})
	if readErr != nil || !bi2xFeeReadMatchesManifestV8(r, m) {
		return z, fail
	}
	if (pin.Kind == "CANCEL" && (r.CurrentRecipientProofBytes != nil || r.CurrentRecipientSignature != nil)) || !bytes.Equal(r.CurrentRecipientProofBytes, proof.RecipientBytes) || !bytes.Equal(r.CurrentRecipientSignature, proof.RecipientSignature) {
		return z, fail
	}
	transcript, e := VerifyBI2XFeeNativeProofV8(planRaw, proof, pin.OriginalPins, pin.OriginalLeaseSHA256, pin.Kind, pin.OriginalAuthenticationMillis)
	if e != nil || !bytes.Equal(transcript, r.ProofBytes) {
		return z, fail
	}
	var originalCP BI2XFeeCheckpointV8
	if !ownerModeDecodeV3(proof.CheckpointBytes, &originalCP, 8192) {
		return z, fail
	}
	pre, ok := parseBI2XFeeNativeImagesV8(r.PreSourceBytes, r.PreBookBytes, bi2xFeeCheckpointForImageV8(c, m.PreSourceSequence, m.PreBookSequence, m.PreSourceSHA256, m.PreBookSHA256))
	if !ok {
		return z, fail
	}
	post, ok := parseBI2XFeeNativeImagesV8(r.PostSourceBytes, r.PostBookBytes, bi2xFeeCheckpointForImageV8(c, m.PostSourceSequence, m.PostBookSequence, m.PostSourceSHA256, m.PostBookSHA256))
	if !ok {
		return z, fail
	}
	if pin.Kind != "CANCEL" && !bi2xFeeOriginalRecipientPreimageV8(r.CurrentRecipientProofBytes, pre.Source) {
		return z, fail
	}
	var event BI2XFeeNativeEventV8
	if !rnDecodeV1(r.EventBytes, &event, 8192) || event.Version != 8 || event.Lane != BI2XFeeLaneV1 || event.Kind != m.Kind || event.ReleaseRef != m.ReleaseRef || event.ReleaseEpoch != m.ReleaseEpoch || event.Symbol != m.Symbol || event.WriterID != c.writer || event.WriterGeneration != c.generation || event.OuterPlanSHA256 != m.OuterPlanSHA256 || event.OutcomeSHA256 != m.OutcomeSHA256 || event.DispatchNo < 1 {
		return z, fail
	}
	return bi2xFeeRecoveryEnvelopeV8{signed: m, read: r, nativeContext: c, originalCheckpoint: originalCP, currentCheckpoint: cp, pre: pre, post: post, event: event, originalAuthMillis: pin.OriginalAuthenticationMillis}, nil
}

// Opaque independently supplied, immutable original/current evidence. A
// protected role caller can retain it across both native reads without
// retaining mutable caller keys or signature slices.
type BI2XFeeRecoveryInputsV8 struct {
	pin                                                                      BI2XFeeRecoveryPinV8
	original                                                                 BI2XFeeNativeProofV8
	plan, manifest, signature, currentCheckpoint, currentCheckpointSignature []byte
	expiry                                                                   int64
}

func ownBI2XFeeRecoveryOriginalV8(p BI2XFeeNativeProofV8, kind string) (BI2XFeeNativeProofV8, bool) {
	fail := BI2XFeeNativeProofV8{}
	if len(p.CheckpointBytes) == 0 || len(p.CheckpointBytes) > 8192 || len(p.CheckpointSignature) != 64 || len(p.ReaderLeaseBytes) > 8192 || len(p.RecipientBytes) > ownerFeeCurrentRecipientMaxV1 || (len(p.RecipientSignature) != 0 && len(p.RecipientSignature) != 64) || (kind == "OPEN") != (p.Opening != nil) || (kind != "OPEN") != (p.Exit != nil) {
		return fail, false
	}
	p.CheckpointBytes, p.CheckpointSignature, p.ReaderLeaseBytes, p.RecipientBytes, p.RecipientSignature = bytes.Clone(p.CheckpointBytes), bytes.Clone(p.CheckpointSignature), bytes.Clone(p.ReaderLeaseBytes), bytes.Clone(p.RecipientBytes), bytes.Clone(p.RecipientSignature)
	if p.Opening != nil {
		x := *p.Opening
		if len(x.OwnerSignature) != 64 || len(x.PolicySignature) != 64 || len(x.TakerTermsSignature) != 64 || len(x.Makers) > OwnerModeMaxFillsV3 {
			return fail, false
		}
		x.OwnerSignature, x.PolicySignature, x.TakerTermsSignature = bytes.Clone(x.OwnerSignature), bytes.Clone(x.PolicySignature), bytes.Clone(x.TakerTermsSignature)
		makers := make([]OwnerFeeMakerProofV1, len(x.Makers))
		for j, m := range x.Makers {
			if !ownerModeIDsV3(m.EffectID) || len(m.TermsSignature) != 64 || len(m.ConsentSignature) != 64 {
				return fail, false
			}
			makers[j] = OwnerFeeMakerProofV1{EffectID: m.EffectID, TermsSignature: bytes.Clone(m.TermsSignature), ConsentSignature: bytes.Clone(m.ConsentSignature)}
		}
		x.Makers = makers
		p.Opening = &x
	} else {
		x := *p.Exit
		for _, b := range []*[]byte{&x.FirstSignature, &x.SecondSignature, &x.PolicySignature, &x.ClearingSignature, &x.MatchSignature, &x.FirstTermsSignature, &x.SecondTermsSignature} {
			if *b != nil && len(*b) != 64 {
				return fail, false
			}
			*b = bytes.Clone(*b)
		}
		p.Exit = &x
	}
	return p, true
}
func NewBI2XFeeRecoveryInputsV8(pin BI2XFeeRecoveryPinV8, proof BI2XFeeNativeProofV8, plan, manifest, signature, currentCheckpoint, currentCheckpointSignature []byte, nowUnix int64) (BI2XFeeRecoveryInputsV8, error) {
	var z BI2XFeeRecoveryInputsV8
	fail := ErrOwnerModeInvalidV3
	if len(plan) == 0 || len(plan) > feeMaxPlanBytesV1 || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 || len(currentCheckpoint) == 0 || len(currentCheckpoint) > 8192 || len(currentCheckpointSignature) != 64 {
		return z, fail
	}
	pin, ok := ownBI2XFeeRecoveryPinsV8(pin)
	if !ok {
		return z, fail
	}
	proof, ok = ownBI2XFeeRecoveryOriginalV8(proof, pin.Kind)
	if !ok {
		return z, fail
	}
	plan, manifest, signature, currentCheckpoint, currentCheckpointSignature = bytes.Clone(plan), bytes.Clone(manifest), bytes.Clone(signature), bytes.Clone(currentCheckpoint), bytes.Clone(currentCheckpointSignature)
	cp, ok := bi2xFeeCurrentCheckpointV8(currentCheckpoint, currentCheckpointSignature, pin, nowUnix)
	if !ok {
		return z, fail
	}
	c, ref, ok := bi2xFeeRecoveryPlanContextV8(plan, pin.Kind)
	if !ok || c.release != pin.Current.ReleaseRef || c.epoch != pin.Current.ReleaseEpoch || c.symbol != pin.Current.Symbol || c.checkpoint == cp.CheckpointRef || c.generation > pin.Current.WriterGeneration || (c.generation == pin.Current.WriterGeneration && c.writer != pin.Current.WriterID) || pin.OuterPlanSHA256 != ownerModeDigestV3(plan) {
		return z, fail
	}
	transcript, e := VerifyBI2XFeeNativeProofV8(plan, proof, pin.OriginalPins, pin.OriginalLeaseSHA256, pin.Kind, pin.OriginalAuthenticationMillis)
	if e != nil {
		return z, fail
	}
	var m BI2XFeeRecoveryManifestV8
	p := pin.Current
	if !ownerModeDecodeV3(manifest, &m, 8192) || !feeVerifyV1(OwnerFeeSignerPinV1{Ref: p.RecoverySignerRef, Key: p.RecoverySigner}, BI2XFeeRecoveryDomainV8, manifest, signature) ||
		m.Version != 8 || m.Lane != BI2XFeeLaneV1 || m.CustodyLane != BI2XAtomicCustodyLaneV1 || m.SignerRef != p.RecoverySignerRef || m.ReleaseRef != p.ReleaseRef || m.ReleaseEpoch != p.ReleaseEpoch || m.Symbol != p.Symbol || m.WriterID != p.WriterID || m.WriterGeneration != p.WriterGeneration || m.LeaseSHA256 != p.LeaseSHA256 || m.Kind != pin.Kind || m.PlanRef != ref || m.OuterPlanSHA256 != pin.OuterPlanSHA256 || m.InnerPlanSHA256 != c.innerSHA || m.ProofSHA256 != ownerModeDigestV3(transcript) ||
		m.CurrentCheckpointRef != p.CurrentCheckpointRef || m.CurrentSourceSequence != p.CurrentSourceSequence || m.CurrentBookSequence != p.CurrentBookSequence || m.CurrentSourceSHA256 != p.CurrentSourceSHA256 || m.CurrentBookSHA256 != p.CurrentBookSHA256 || m.ObservedUnix < cp.ObservedUnix || m.ObservedUnix > nowUnix || m.ExpiresUnix <= nowUnix || m.ExpiresUnix > cp.ExpiresUnix || m.ExpiresUnix > p.ExpiresUnix ||
		!ownerModeDigestsV3(m.ReaderSHA256, m.OutcomeSHA256, m.EventSHA256, m.PostSourceSHA256, m.PostBookSHA256) ||
		m.PreSourceSequence != c.sourceSeq || m.PreBookSequence != c.bookSeq || m.PreSourceSHA256 != c.sourceHash || m.PreBookSHA256 != c.bookHash || m.PreSourceSequence == math.MaxInt64 || m.PreBookSequence == math.MaxInt64 || m.PostSourceSequence != m.PreSourceSequence+1 || m.PostBookSequence != m.PreBookSequence+1 ||
		m.CurrentSourceSequence < m.PostSourceSequence || m.CurrentBookSequence < m.PostBookSequence {
		return z, fail
	}
	return BI2XFeeRecoveryInputsV8{pin: pin, original: proof, plan: plan, manifest: manifest, signature: signature, currentCheckpoint: currentCheckpoint, currentCheckpointSignature: currentCheckpointSignature, expiry: m.ExpiresUnix}, nil
}
func (v BI2XFeeRecoveryInputsV8) Matches(release, symbol, writer, checkpoint string, releaseEpoch, generation int64, leaseSHA, planSHA string) bool {
	p := v.pin.Current
	return len(v.plan) > 0 && v.expiry > 0 && p.ReleaseRef == release && p.Symbol == symbol && p.WriterID == writer && p.CurrentCheckpointRef == checkpoint && p.ReleaseEpoch == releaseEpoch && p.WriterGeneration == generation && p.LeaseSHA256 == leaseSHA && v.pin.OuterPlanSHA256 == planSHA
}
func (v BI2XFeeRecoveryInputsV8) ExpiryUnix() (int64, bool) {
	return v.expiry, len(v.plan) > 0 && v.expiry > 0
}

// Verified evidence only. Historical original bytes authorize no new plan;
// only exact immediate-current native post image can yield a private Book.
type BI2XFeeVerifiedRecoveryV8 struct {
	manifest       BI2XFeeRecoveryManifestV8
	outcome        []byte
	projection     []OwnerModeRecoveryBookRowV3
	valid, current bool
}

func (v BI2XFeeVerifiedRecoveryV8) ObservationExpiresUnix() (int64, bool) {
	return v.manifest.ExpiresUnix, v.valid
}
func (v BI2XFeeVerifiedRecoveryV8) OriginalOutcome() ([]byte, bool) {
	if !v.valid {
		return nil, false
	}
	return bytes.Clone(v.outcome), true
}
func (v BI2XFeeVerifiedRecoveryV8) CurrentBook() (BI2XFeeRecoveryManifestV8, []OwnerModeRecoveryBookRowV3, bool) {
	if !v.valid || !v.current {
		return BI2XFeeRecoveryManifestV8{}, nil, false
	}
	return v.manifest, append([]OwnerModeRecoveryBookRowV3{}, v.projection...), true
}
func VerifyBI2XFeeRecoveryV8(in BI2XFeeRecoveryInputsV8, readerRaw []byte, nowUnix int64) (BI2XFeeVerifiedRecoveryV8, error) {
	var z BI2XFeeVerifiedRecoveryV8
	if len(in.plan) == 0 || nowUnix >= in.expiry {
		return z, ErrOwnerModeInvalidV3
	}
	envelope, e := verifyBI2XFeeRecoveryEnvelopeV8(in.pin, in.original, in.plan, readerRaw, in.manifest, in.signature, in.currentCheckpoint, in.currentCheckpointSignature, nowUnix)
	if e != nil {
		return z, e
	}
	var result BI2XFeeNativeOutcomeV8
	if envelope.signed.Kind == "CANCEL" {
		result, e = DecodeBI2XFeeNativeOutcomeV8(envelope.read.OutcomeBytes, in.plan, envelope.signed.Kind)
	} else {
		// The original recipient proof is independently authenticated at
		// its retained original clock. Its exact initial live heads, never
		// the immutable terms' older heads, bind native original postings.
		recipients, recipientErr := VerifyBI2XFeeCurrentRecipientsV1(in.plan, envelope.read.CurrentRecipientProofBytes, envelope.read.CurrentRecipientSignature, in.pin.OriginalPins.Recipients, in.pin.OriginalLeaseSHA256, envelope.signed.Kind, in.pin.OriginalAuthenticationMillis/1000)
		if recipientErr != nil {
			return z, ErrOwnerModeInvalidV3
		}
		result, e = DecodeBI2XFeeNativeOutcomeWithRecipientsV8(envelope.read.OutcomeBytes, in.plan, envelope.signed.Kind, recipients)
	}
	if e != nil || !verifyBI2XFeeRecoveryDeltaV8(envelope, result, in.plan) {
		return z, ErrOwnerModeInvalidV3
	}
	m, c := envelope.signed, envelope.nativeContext
	current := m.CurrentSourceSequence == m.PostSourceSequence && m.CurrentBookSequence == m.PostBookSequence && m.CurrentSourceSHA256 == m.PostSourceSHA256 && m.CurrentBookSHA256 == m.PostBookSHA256 && m.WriterGeneration == c.generation && m.WriterID == c.writer
	var projection []OwnerModeRecoveryBookRowV3
	if current {
		projection = append([]OwnerModeRecoveryBookRowV3{}, envelope.post.projection...)
	}
	return BI2XFeeVerifiedRecoveryV8{manifest: m, outcome: bytes.Clone(envelope.read.OutcomeBytes), projection: projection, valid: true, current: current}, nil
}
