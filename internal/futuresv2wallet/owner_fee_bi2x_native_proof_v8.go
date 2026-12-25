package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
)

// BI2XFeeCheckpointV8 is the separate native fee-lane checkpoint, never
// the stock V5 or ordinary BI2X V4 checkpoint. Exact canonical bytes.
type BI2XFeeCheckpointV8 struct {
	Version          int    `json:"version"`
	Lane             string `json:"lane"`
	CustodyLane      string `json:"custodyLane"`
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
type BI2XFeeNativePinsV8 struct {
	Policy, Checkpoint, Mark, ReaderIssuer, Recipients, Match OwnerFeeSignerPinV1
	Owners, Clearing                                          map[string]OwnerFeeSignerPinV1
	HostRef, ReaderPolicySHA256                               string
}
type BI2XFeeNativeProofV8 struct {
	Opening                                                                                    *OwnerFeePlanProofV1
	Exit                                                                                       *OwnerFeeExitProofV1
	CheckpointBytes, CheckpointSignature, ReaderLeaseBytes, RecipientBytes, RecipientSignature []byte
}
type bi2xFeeNativeSignerTranscriptV8 struct {
	SignerRef       string `json:"signerRef"`
	KeySHA256       string `json:"keySha256"`
	SignatureSHA256 string `json:"signatureSha256"`
}
type bi2xFeeNativeCheckpointTranscriptV8 struct {
	bi2xFeeNativeSignerTranscriptV8
	ManifestSHA256 string `json:"manifestSha256"`
}
type bi2xFeeNativeMarkTranscriptV8 struct {
	bi2xFeeNativeSignerTranscriptV8
	MessageSHA256         string `json:"messageSha256"`
	ReaderIssuerKeySHA256 string `json:"readerIssuerKeySha256"`
	ReaderLeaseSHA256     string `json:"readerLeaseSha256"`
}
type bi2xFeeNativeConsentTranscriptV8 struct {
	Role     string `json:"role"`
	OwnerID  string `json:"ownerId"`
	EffectID string `json:"effectId"`
	bi2xFeeNativeSignerTranscriptV8
	MessageSHA256        string `json:"messageSha256"`
	TermsSignatureSHA256 string `json:"termsSignatureSha256"`
}
type bi2xFeeNativeTranscriptV8 struct {
	Version                    int                                  `json:"version"`
	Lane                       string                               `json:"lane"`
	Kind                       string                               `json:"kind"`
	OuterPlanSHA256            string                               `json:"outerPlanSha256"`
	InnerPlanSHA256            string                               `json:"innerPlanSha256"`
	Owner                      bi2xFeeNativeSignerTranscriptV8      `json:"owner"`
	Policy                     bi2xFeeNativeSignerTranscriptV8      `json:"policy"`
	Checkpoint                 bi2xFeeNativeCheckpointTranscriptV8  `json:"checkpoint"`
	Mark                       *bi2xFeeNativeMarkTranscriptV8       `json:"mark"`
	Recipient                  *bi2xFeeNativeCheckpointTranscriptV8 `json:"recipient"`
	OwnerTermsSignatureSHA256  string                               `json:"ownerTermsSignatureSha256"`
	FirstTermsSignatureSHA256  string                               `json:"firstTermsSignatureSha256"`
	SecondTermsSignatureSHA256 string                               `json:"secondTermsSignatureSha256"`
	Consents                   []bi2xFeeNativeConsentTranscriptV8   `json:"consents"`
}
type bi2xFeeReaderLeaseEnvelopeV8 struct {
	Claims    []byte `json:"claims"`
	Signature []byte `json:"signature"`
}
type bi2xFeeReaderLeaseClaimsV8 struct {
	Version         int    `json:"version"`
	Role            string `json:"role"`
	HostRef         string `json:"hostRef"`
	ReleaseRef      string `json:"releaseRef"`
	PolicySHA256    string `json:"policySha256"`
	Generation      uint64 `json:"generation"`
	NotBeforeUnixMS int64  `json:"notBeforeUnixMs"`
	ExpiresUnixMS   int64  `json:"expiresUnixMs"`
	Status          string `json:"status"`
}

func nativeBI2XFeeSignerTranscriptV8(p OwnerFeeSignerPinV1, s []byte) bi2xFeeNativeSignerTranscriptV8 {
	return bi2xFeeNativeSignerTranscriptV8{p.Ref, ownerModeDigestV3(p.Key), ownerModeDigestV3(s)}
}
func nativeBI2XFeeCheckpointV8(raw, sig []byte, p OwnerFeeSignerPinV1, c bi2xFeePlanContextV1, now int64) bool {
	var v BI2XFeeCheckpointV8
	return ownerModeDecodeV3(raw, &v, 8192) && v.Version == 8 && v.Lane == BI2XFeeLaneV1 && v.CustodyLane == BI2XAtomicCustodyLaneV1 &&
		v.CheckpointRef == c.checkpoint && v.ReleaseRef == c.release && v.ReleaseEpoch == c.epoch && v.Symbol == c.symbol && v.WriterID == c.writer && v.WriterGeneration == c.generation &&
		v.SourceSequence == c.sourceSeq && v.BookSequence == c.bookSeq && v.SourceSHA256 == c.sourceHash && v.BookSHA256 == c.bookHash &&
		v.ObservedUnix > 0 && v.ObservedUnix <= c.observed && v.ExpiresUnix >= c.expires && v.ExpiresUnix <= 999999999999 && now >= v.ObservedUnix && now < v.ExpiresUnix &&
		feeVerifyV1(p, BI2XFeeCheckpointDomainV8, raw, sig)
}
func nativeBI2XFeeMarkV8(m BI2XAtomicNativeMarkV1, markSig, leaseRaw []byte, mark, issuer OwnerFeeSignerPinV1, host, policy string, nowMS int64) (*bi2xFeeNativeMarkTranscriptV8, bool) {
	message, e := BI2XAtomicMarkSignBytesV1(m)
	if e != nil || m.MarkSignerRef != mark.Ref || m.HostRef != host || m.ReaderPolicySHA256 != policy || nowMS < m.ReadAtMillis || nowMS >= m.ExpiresMillis || !ed25519.Verify(mark.Key, message, markSig) {
		return nil, false
	}
	var env bi2xFeeReaderLeaseEnvelopeV8
	var c bi2xFeeReaderLeaseClaimsV8
	if !ownerModeDecodeV3(bytes.TrimSpace(leaseRaw), &env, 8192) || len(env.Signature) != 64 || !ownerModeDecodeV3(env.Claims, &c, 8192) ||
		c.Version != 1 || c.Role != "BI2X_MARK_READER" || c.Status != "active" || c.HostRef != host || c.ReleaseRef != m.ReleaseRef || c.PolicySHA256 != policy || c.Generation != m.ReaderLeaseGeneration ||
		c.NotBeforeUnixMS != m.ReaderLeaseStartMillis || c.ExpiresUnixMS != m.ReaderLeaseEndMillis || nowMS < c.NotBeforeUnixMS || nowMS >= c.ExpiresUnixMS ||
		!feeVerifyV1(issuer, "BITDX_BI2X_STANDING_MARK_LEASE_V1\n", env.Claims, env.Signature) {
		return nil, false
	}
	return &bi2xFeeNativeMarkTranscriptV8{nativeBI2XFeeSignerTranscriptV8(mark, markSig), ownerModeDigestV3(message), ownerModeDigestV3(issuer.Key), ownerModeDigestV3(leaseRaw)}, true
}

// VerifyBI2XFeeNativeProofV8 owns bounded input bytes and participating
// independent signer pins, verifies exact original outer proofs and the
// distinct current checkpoint and standing reader/mark/recipient proof.
// Its returned transcript is only a digest commitment for the native
// protected role and independently admitted identical immutable row.
// It does not grant access, produce a price or sign any evidence.
func VerifyBI2XFeeNativeProofV8(raw []byte, proof BI2XFeeNativeProofV8, pins BI2XFeeNativePinsV8, leaseSHA, kind string, nowMS int64) ([]byte, error) {
	fail := func() ([]byte, error) { return nil, ErrOwnerModeInvalidV3 }
	if len(raw) == 0 || len(raw) > feeMaxPlanBytesV1 || len(proof.CheckpointBytes) == 0 || len(proof.CheckpointBytes) > 8192 || len(proof.CheckpointSignature) != 64 ||
		!ownerModeValidDigestV3(leaseSHA) || !bi2xMillisV1(nowMS) {
		return fail()
	}
	if kind != "OPEN" && kind != "CANCEL" && kind != "CLOSE" {
		return fail()
	}
	if (kind == "OPEN") != (proof.Opening != nil) || (kind != "OPEN") != (proof.Exit != nil) {
		return fail()
	}
	if kind == "CANCEL" {
		if proof.ReaderLeaseBytes != nil || proof.RecipientBytes != nil || proof.RecipientSignature != nil {
			return fail()
		}
	} else if len(proof.ReaderLeaseBytes) == 0 || len(proof.ReaderLeaseBytes) > 8192 || len(proof.RecipientBytes) == 0 || len(proof.RecipientBytes) > ownerFeeCurrentRecipientMaxV1 || len(proof.RecipientSignature) != 64 {
		return fail()
	}
	raw = bytes.Clone(raw)
	cpRaw, cpSig := bytes.Clone(proof.CheckpointBytes), bytes.Clone(proof.CheckpointSignature)
	leaseRaw, recipientRaw, recipientSig := bytes.Clone(proof.ReaderLeaseBytes), bytes.Clone(proof.RecipientBytes), bytes.Clone(proof.RecipientSignature)
	now := nowMS / 1000
	seenRefs, seenKeys := map[string]bool{}, map[string]bool{}
	own := func(v OwnerFeeSignerPinV1) (OwnerFeeSignerPinV1, bool) {
		p, ok := ownBI2XFeeSignerV1(v)
		if !ok || seenRefs[p.Ref] || seenKeys[string(p.Key)] {
			return OwnerFeeSignerPinV1{}, false
		}
		seenRefs[p.Ref] = true
		seenKeys[string(p.Key)] = true
		return p, true
	}
	policy, ok := own(pins.Policy)
	if !ok {
		return fail()
	}
	checkpoint, ok := own(pins.Checkpoint)
	if !ok {
		return fail()
	}
	var mark, issuer, recipient OwnerFeeSignerPinV1
	if kind != "CANCEL" {
		mark, ok = own(pins.Mark)
		if !ok {
			return fail()
		}
		issuer, ok = own(pins.ReaderIssuer)
		if !ok {
			return fail()
		}
		recipient, ok = own(pins.Recipients)
		if !ok {
			return fail()
		}
	}
	owners := map[string]OwnerFeeSignerPinV1{}
	ownOwner := func(id string) (OwnerFeeSignerPinV1, bool) {
		if p, ok := owners[id]; ok {
			return p, true
		}
		p, ok := own(pins.Owners[id])
		if ok {
			owners[id] = p
		}
		return p, ok
	}
	var t bi2xFeeNativeTranscriptV8
	t.Version = 8
	t.Lane = BI2XFeeLaneV1
	t.Kind = kind
	t.OuterPlanSHA256 = ownerModeDigestV3(raw)
	t.Consents = []bi2xFeeNativeConsentTranscriptV8{}
	var c bi2xFeePlanContextV1
	var m BI2XAtomicNativeMarkV1
	var markSig []byte
	if kind == "OPEN" {
		p, e := DecodeBI2XFeeOpeningPlanV1(raw)
		if e != nil {
			return fail()
		}
		inner, e := DecodeBI2XAtomicPlanV1(p.InnerPlan)
		if e != nil {
			return fail()
		}
		c, ok = bi2xFeeContextV1(raw, "OPEN")
		if !ok {
			return fail()
		}
		owner, ok := ownOwner(inner.Plan.Intent.OwnerID)
		if !ok {
			return fail()
		}
		in := proof.Opening
		if len(in.OwnerSignature) != 64 || len(in.PolicySignature) != 64 || len(in.TakerTermsSignature) != 64 || len(in.Makers) != len(inner.Plan.Fills) {
			return fail()
		}
		pr := OwnerFeePlanProofV1{PolicySignature: bytes.Clone(in.PolicySignature), OwnerSignature: bytes.Clone(in.OwnerSignature), TakerTermsSignature: bytes.Clone(in.TakerTermsSignature), Makers: make([]OwnerFeeMakerProofV1, len(in.Makers))}
		for idx, f := range inner.Plan.Fills {
			x := in.Makers[idx]
			if len(x.TermsSignature) != 64 || len(x.ConsentSignature) != 64 {
				return fail()
			}
			maker, ok := ownOwner(f.MakerOwnerID)
			if !ok {
				return fail()
			}
			pr.Makers[idx] = OwnerFeeMakerProofV1{EffectID: x.EffectID, TermsSignature: bytes.Clone(x.TermsSignature), ConsentSignature: bytes.Clone(x.ConsentSignature)}
			msg := append([]byte(BI2XFeeMakerDomainV1+f.Effect.EffectID+"\n"), raw...)
			t.Consents = append(t.Consents, bi2xFeeNativeConsentTranscriptV8{"MAKER", f.MakerOwnerID, f.Effect.EffectID, nativeBI2XFeeSignerTranscriptV8(maker, pr.Makers[idx].ConsentSignature), ownerModeDigestV3(msg), ownerModeDigestV3(pr.Makers[idx].TermsSignature)})
		}
		if !VerifyBI2XFeeOpeningProofV1(raw, pr, policy, owners, now) {
			return fail()
		}
		t.Owner = nativeBI2XFeeSignerTranscriptV8(owner, pr.OwnerSignature)
		t.Policy = nativeBI2XFeeSignerTranscriptV8(policy, pr.PolicySignature)
		t.OwnerTermsSignatureSHA256 = ownerModeDigestV3(pr.TakerTermsSignature)
		m = inner.Mark
		markSig = inner.MarkSignature
	} else {
		p, e := DecodeBI2XFeeExitPlanV1(raw)
		if e != nil {
			return fail()
		}
		inner, e := DecodeBI2XAtomicExitPlanV1(p.InnerExitPlan)
		if e != nil {
			return fail()
		}
		d := AtomicV3ExitPlan(inner.Plan)
		if (kind == "CANCEL") != (d.Kind == "CANCEL") {
			return fail()
		}
		first, ok := ownOwner(d.First.OwnerID)
		if !ok {
			return fail()
		}
		in := proof.Exit
		if len(in.FirstSignature) != 64 || len(in.PolicySignature) != 64 {
			return fail()
		}
		pr := OwnerFeeExitProofV1{FirstSignature: bytes.Clone(in.FirstSignature), PolicySignature: bytes.Clone(in.PolicySignature)}
		expins := OwnerFeeExitPinsV1{Owners: owners, Policy: policy, Clearing: map[string]OwnerFeeSignerPinV1{}}
		if kind == "CANCEL" {
			if in.SecondSignature != nil || in.ClearingSignature != nil || in.MatchSignature != nil || in.FirstTermsSignature != nil || in.SecondTermsSignature != nil {
				return fail()
			}
			c = bi2xFeePlanContextV1{purpose: "CANCEL", innerSHA: p.InnerExitPlanSHA256, release: d.ReleaseRef, symbol: d.Symbol, writer: d.WriterID, checkpoint: d.CheckpointRef, sourceHash: d.SourceSHA256, bookHash: d.BookSHA256, epoch: d.ReleaseEpoch, generation: d.WriterGeneration, sourceSeq: d.SourceSequence, bookSeq: d.BookSequence, observed: d.ObservedUnix, expires: d.ExpiresUnix}
		} else {
			if inner.Mark == nil || d.Second == nil || d.Clearing == nil || len(in.SecondSignature) != 64 || len(in.ClearingSignature) != 64 || len(in.MatchSignature) != 64 || len(in.FirstTermsSignature) != 64 || len(in.SecondTermsSignature) != 64 {
				return fail()
			}
			second, ok := ownOwner(d.Second.OwnerID)
			if !ok {
				return fail()
			}
			clear, ok := own(pins.Clearing[d.Clearing.OwnerID])
			if !ok {
				return fail()
			}
			match, ok := own(pins.Match)
			if !ok {
				return fail()
			}
			expins.Clearing[d.Clearing.OwnerID] = clear
			expins.Match = match
			pr.SecondSignature = bytes.Clone(in.SecondSignature)
			pr.ClearingSignature = bytes.Clone(in.ClearingSignature)
			pr.MatchSignature = bytes.Clone(in.MatchSignature)
			pr.FirstTermsSignature = bytes.Clone(in.FirstTermsSignature)
			pr.SecondTermsSignature = bytes.Clone(in.SecondTermsSignature)
			for _, x := range []struct {
				role, id string
				pin      OwnerFeeSignerPinV1
				sig      []byte
			}{{"second", d.Second.OwnerID, second, pr.SecondSignature}, {"clearing", d.Clearing.OwnerID, clear, pr.ClearingSignature}, {"match", d.MatchEvidenceRef, match, pr.MatchSignature}} {
				msg := append([]byte(BI2XFeeExitDomainV1+x.role+"\n"), raw...)
				t.Consents = append(t.Consents, bi2xFeeNativeConsentTranscriptV8{x.role, x.id, d.EffectID, nativeBI2XFeeSignerTranscriptV8(x.pin, x.sig), ownerModeDigestV3(msg), ""})
			}
			t.FirstTermsSignatureSHA256 = ownerModeDigestV3(pr.FirstTermsSignature)
			t.SecondTermsSignatureSHA256 = ownerModeDigestV3(pr.SecondTermsSignature)
			c, ok = bi2xFeeContextV1(raw, "CLOSE")
			if !ok {
				return fail()
			}
			m = *inner.Mark
			markSig = inner.MarkSignature
		}
		if !VerifyBI2XFeeExitProofV1(raw, pr, expins, now) {
			return fail()
		}
		t.Owner = nativeBI2XFeeSignerTranscriptV8(first, pr.FirstSignature)
		t.Policy = nativeBI2XFeeSignerTranscriptV8(policy, pr.PolicySignature)
	}
	if now < c.observed || now >= c.expires || !nativeBI2XFeeCheckpointV8(cpRaw, cpSig, checkpoint, c, now) {
		return fail()
	}
	t.InnerPlanSHA256 = c.innerSHA
	t.Checkpoint = bi2xFeeNativeCheckpointTranscriptV8{nativeBI2XFeeSignerTranscriptV8(checkpoint, cpSig), ownerModeDigestV3(cpRaw)}
	if kind != "CANCEL" {
		var ok bool
		t.Mark, ok = nativeBI2XFeeMarkV8(m, markSig, leaseRaw, mark, issuer, pins.HostRef, pins.ReaderPolicySHA256, nowMS)
		if !ok {
			return fail()
		}
		if _, err := VerifyBI2XFeeCurrentRecipientsV1(raw, recipientRaw, recipientSig, recipient, leaseSHA, kind, now); err != nil {
			return fail()
		}
		t.Recipient = &bi2xFeeNativeCheckpointTranscriptV8{nativeBI2XFeeSignerTranscriptV8(recipient, recipientSig), ownerModeDigestV3(recipientRaw)}
	}
	out, err := json.Marshal(t)
	if err != nil || len(out) > 131072 {
		return fail()
	}
	return out, nil
}
