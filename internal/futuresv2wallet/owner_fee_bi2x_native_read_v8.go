package futuresv2wallet

import "bytes"

const BI2XFeeNativeReadMaxV8 = 16 << 20

// Raw unsigned native reader ABI. Current scope is a read-bound assertion,
// not independently signed current source or permission to adopt a Book.
type BI2XFeeNativeReadV8 struct {
	Version                    int    `json:"version"`
	Lane                       string `json:"lane"`
	CustodyLane                string `json:"custodyLane"`
	ReleaseRef                 string `json:"releaseRef"`
	ReleaseEpoch               int64  `json:"releaseEpoch"`
	Symbol                     string `json:"symbol"`
	WriterID                   string `json:"writerId"`
	WriterGeneration           int64  `json:"writerGeneration"`
	OuterPlanSHA256            string `json:"outerPlanSha256"`
	InnerPlanSHA256            string `json:"innerPlanSha256"`
	PlanRef                    string `json:"planRef"`
	Kind                       string `json:"kind"`
	OutcomeSHA256              string `json:"outcomeSha256"`
	OutcomeBytes               []byte `json:"outcomeBytes"`
	EventSHA256                string `json:"eventSha256"`
	EventBytes                 []byte `json:"eventBytes"`
	PreSourceSequence          int64  `json:"preSourceSequence"`
	PreBookSequence            int64  `json:"preBookSequence"`
	PostSourceSequence         int64  `json:"postSourceSequence"`
	PostBookSequence           int64  `json:"postBookSequence"`
	PreSourceSHA256            string `json:"preSourceSha256"`
	PreBookSHA256              string `json:"preBookSha256"`
	PreSourceBytes             []byte `json:"preSourceBytes"`
	PreBookBytes               []byte `json:"preBookBytes"`
	ProofSHA256                string `json:"proofSha256"`
	ProofBytes                 []byte `json:"proofBytes"`
	CurrentRecipientProofBytes []byte `json:"currentRecipientProofBytes"`
	CurrentRecipientSignature  []byte `json:"currentRecipientSignature"`
	PostSourceSHA256           string `json:"postSourceSha256"`
	PostBookSHA256             string `json:"postBookSha256"`
	PostSourceBytes            []byte `json:"postSourceBytes"`
	PostBookBytes              []byte `json:"postBookBytes"`
	CurrentSourceSequence      int64  `json:"currentSourceSequence"`
	CurrentBookSequence        int64  `json:"currentBookSequence"`
	CurrentSourceSHA256        string `json:"currentSourceSha256"`
	CurrentBookSHA256          string `json:"currentBookSha256"`
}
type BI2XFeeNativeReadScopeV8 struct {
	ReleaseRef            string
	ReleaseEpoch          int64
	Symbol, WriterID      string
	WriterGeneration      int64
	OuterPlanSHA256, Kind string
}
type BI2XFeeNativeEventV8 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	Kind             string `json:"kind"`
	ReleaseRef       string `json:"releaseRef"`
	ReleaseEpoch     int64  `json:"releaseEpoch"`
	Symbol           string `json:"symbol"`
	DispatchNo       int64  `json:"dispatchNo"`
	OuterPlanSHA256  string `json:"outerPlanSha256"`
	OutcomeSHA256    string `json:"outcomeSha256"`
	WriterID         string `json:"writerId"`
	WriterGeneration int64  `json:"writerGeneration"`
}

func v8RawDigest(raw []byte, digest string, max int) bool {
	return len(raw) > 0 && len(raw) <= max && ownerModeValidDigestV3(digest) && ownerModeDigestV3(raw) == digest
}

// DecodeBI2XFeeNativeReadV8 is a thin closed unsigned native read result
// check. It matches an expected independently configured current role
// scope and exact original plan, validates all raw hashes/size and native
// outcome, but neither verifies an independent current signature nor
// interprets the historical/current source images as authority.
func DecodeBI2XFeeNativeReadV8(raw, outer []byte, scope BI2XFeeNativeReadScopeV8) (BI2XFeeNativeReadV8, error) {
	fail := func() (BI2XFeeNativeReadV8, error) { return BI2XFeeNativeReadV8{}, ErrOwnerModeInvalidV3 }
	if len(raw) == 0 || len(raw) > BI2XFeeNativeReadMaxV8 || len(outer) == 0 || len(outer) > feeMaxPlanBytesV1 || scope.ReleaseEpoch < 1 || scope.WriterGeneration < 1 || scope.Symbol != bi2xAtomicSymbol || !ownerModeIDsV3(scope.ReleaseRef, scope.Symbol, scope.WriterID) || !ownerModeValidDigestV3(scope.OuterPlanSHA256) {
		return fail()
	}
	raw, outer = bytes.Clone(raw), bytes.Clone(outer)
	if ownerModeDigestV3(outer) != scope.OuterPlanSHA256 {
		return fail()
	}
	var r BI2XFeeNativeReadV8
	if !rnDecodeV1(raw, &r, BI2XFeeNativeReadMaxV8) || r.Version != 8 || r.Lane != BI2XFeeLaneV1 || r.CustodyLane != BI2XAtomicCustodyLaneV1 || r.ReleaseRef != scope.ReleaseRef || r.ReleaseEpoch != scope.ReleaseEpoch || r.Symbol != scope.Symbol || r.WriterID != scope.WriterID || r.WriterGeneration != scope.WriterGeneration || r.OuterPlanSHA256 != scope.OuterPlanSHA256 || r.Kind != scope.Kind ||
		!v8RawDigest(r.OutcomeBytes, r.OutcomeSHA256, 2097152) || !v8RawDigest(r.EventBytes, r.EventSHA256, 8192) || !v8RawDigest(r.PreSourceBytes, r.PreSourceSHA256, 4194304) || !v8RawDigest(r.PreBookBytes, r.PreBookSHA256, 524288) || !v8RawDigest(r.PostSourceBytes, r.PostSourceSHA256, 4194304) || !v8RawDigest(r.PostBookBytes, r.PostBookSHA256, 524288) || !v8RawDigest(r.ProofBytes, r.ProofSHA256, 131072) ||
		!v8Next(r.PreSourceSequence, r.PostSourceSequence) || !v8Next(r.PreBookSequence, r.PostBookSequence) || r.CurrentSourceSequence < r.PostSourceSequence || r.CurrentBookSequence < r.PostBookSequence || !ownerModeDigestsV3(r.CurrentSourceSHA256, r.CurrentBookSHA256) {
		return fail()
	}
	outcome, e := DecodeBI2XFeeNativeOutcomeV8(r.OutcomeBytes, outer, scope.Kind)
	if e != nil || outcome.ReleaseRef != r.ReleaseRef || outcome.ReleaseEpoch != r.ReleaseEpoch || outcome.Symbol != r.Symbol || outcome.PlanRef != r.PlanRef || outcome.InnerPlanSHA256 != r.InnerPlanSHA256 || outcome.SourceSequence != r.PostSourceSequence || outcome.BookSequence != r.PostBookSequence {
		return fail()
	}
	if outcome.WriterGeneration > r.WriterGeneration {
		return fail()
	}
	if (outcome.WriterGeneration == r.WriterGeneration && r.CurrentSourceSequence == r.PostSourceSequence && r.CurrentSourceSHA256 != r.PostSourceSHA256) ||
		(r.CurrentBookSequence == r.PostBookSequence && r.CurrentBookSHA256 != r.PostBookSHA256) ||
		(r.CurrentSourceSequence-r.PostSourceSequence != r.CurrentBookSequence-r.PostBookSequence) ||
		(r.CurrentBookSequence > r.PostBookSequence && (r.CurrentBookSHA256 == r.PostBookSHA256 || r.CurrentSourceSHA256 == r.PostSourceSHA256)) {
		return fail()
	}
	if outcome.WriterGeneration == r.WriterGeneration && outcome.WriterID != r.WriterID {
		return fail()
	}
	var event BI2XFeeNativeEventV8
	if !rnDecodeV1(r.EventBytes, &event, 8192) || event.Version != 8 || event.Lane != BI2XFeeLaneV1 || event.Kind != scope.Kind || event.ReleaseRef != r.ReleaseRef || event.ReleaseEpoch != r.ReleaseEpoch || event.Symbol != r.Symbol || event.DispatchNo < 1 || event.OuterPlanSHA256 != r.OuterPlanSHA256 || event.OutcomeSHA256 != r.OutcomeSHA256 || event.WriterID != outcome.WriterID || event.WriterGeneration != outcome.WriterGeneration {
		return fail()
	}
	var c bi2xFeePlanContextV1
	if scope.Kind == "CANCEL" {
		p, e := DecodeBI2XFeeExitPlanV1(outer)
		if e != nil {
			return fail()
		}
		m, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
		if e != nil || m.Plan.Kind != "CANCEL" {
			return fail()
		}
		d := m.Plan
		c = bi2xFeePlanContextV1{innerSHA: p.InnerExitPlanSHA256, sourceSeq: d.SourceSequence, bookSeq: d.BookSequence, sourceHash: d.SourceSHA256, bookHash: d.BookSHA256}
	} else {
		var ok bool
		c, ok = bi2xFeeContextV1(outer, scope.Kind)
		if !ok {
			return fail()
		}
	}
	if r.InnerPlanSHA256 != c.innerSHA || r.PreSourceSequence != c.sourceSeq || r.PreBookSequence != c.bookSeq || r.PreSourceSHA256 != c.sourceHash || r.PreBookSHA256 != c.bookHash {
		return fail()
	}
	var proof bi2xFeeNativeTranscriptV8
	if !rnDecodeV1(r.ProofBytes, &proof, 131072) || proof.Version != 8 || proof.Lane != BI2XFeeLaneV1 || proof.Kind != r.Kind || proof.OuterPlanSHA256 != r.OuterPlanSHA256 || proof.InnerPlanSHA256 != r.InnerPlanSHA256 || proof.Consents == nil || !ownerModeIDsV3(proof.Owner.SignerRef, proof.Policy.SignerRef, proof.Checkpoint.SignerRef) || !ownerModeDigestsV3(proof.Owner.KeySHA256, proof.Owner.SignatureSHA256, proof.Policy.KeySHA256, proof.Policy.SignatureSHA256, proof.Checkpoint.KeySHA256, proof.Checkpoint.SignatureSHA256, proof.Checkpoint.ManifestSHA256) {
		return fail()
	}
	if scope.Kind == "CANCEL" {
		if r.CurrentRecipientProofBytes != nil || r.CurrentRecipientSignature != nil || proof.Mark != nil || proof.Recipient != nil {
			return fail()
		}
	} else {
		if proof.Mark == nil || proof.Recipient == nil || len(r.CurrentRecipientSignature) != 64 || !v8RawDigest(r.CurrentRecipientProofBytes, proof.Recipient.ManifestSHA256, 262144) || proof.Recipient.SignatureSHA256 != ownerModeDigestV3(r.CurrentRecipientSignature) {
			return fail()
		}
	}
	return r, nil
}
