package futuresv2wallet

import "bytes"

// Pins are admitted independently of this reader and the original recovery
// verifier. Native raw rows and an arbitrary hash are not an issuer. The
// protected provider must authenticate the exact approval, native intake
// actor (including the actual bot grant if BOT), same-XID original and
// previous cursor evidence. No publication signing domain is inferred.
type StockUnionIndependentReviewPinV1 struct {
	Scope                                                                    StockUnionPublicationReviewPinV1
	RawReviewSHA256, IndependentReadApprovalProofSHA256                      string
	Actor, ItemRef, NativeTxID, PlanSHA256, OutcomeSHA256, EventSHA256       string
	IndependentActorProofSHA256, IndependentSameXIDProofSHA256               string
	PreviousActor, PreviousNativeTxID, IndependentPreviousCursorProofSHA256  string
	OriginalReadSHA256, OriginalRecoverySignerRef, OriginalRecoveryKeySHA256 string
	OriginalRecoveryKey                                                      []byte
}

func OwnStockUnionIndependentReviewPinV1(p StockUnionIndependentReviewPinV1) (StockUnionIndependentReviewPinV1, bool) {
	var z StockUnionIndependentReviewPinV1
	s, ok := OwnStockUnionPublicationReviewPinV1(p.Scope)
	if !ok || !ownerModeIDsV3(p.ItemRef, p.NativeTxID) || !ownerModeDigestsV3(p.RawReviewSHA256, p.IndependentReadApprovalProofSHA256, p.PlanSHA256, p.OutcomeSHA256, p.EventSHA256, p.IndependentActorProofSHA256, p.IndependentSameXIDProofSHA256, p.OriginalReadSHA256) {
		return z, false
	}
	known := func(a string) bool {
		return a == "OPEN_OWNER" || a == "OPEN_BOT" || a == "EXIT_OWNER" || a == "EXIT_BOT_CANCEL" || a == "EXIT_UNEQUAL_PAIRED"
	}
	if !known(p.Actor) {
		return z, false
	}
	if s.PreviousDispatch == 0 {
		if p.PreviousActor != "" || p.PreviousNativeTxID != "" || p.IndependentPreviousCursorProofSHA256 != "" {
			return z, false
		}
	} else if !known(p.PreviousActor) || !ownerModeIDsV3(p.PreviousNativeTxID) || !ownerModeDigestsV3(p.IndependentPreviousCursorProofSHA256) {
		return z, false
	}
	if p.Actor == "EXIT_UNEQUAL_PAIRED" {
		if p.OriginalRecoverySignerRef != "" || p.OriginalRecoveryKeySHA256 != "" || len(p.OriginalRecoveryKey) != 0 {
			return z, false
		}
	} else if len(p.OriginalRecoveryKey) != 32 || !ownerModeIDsV3(p.OriginalRecoverySignerRef) || !ownerModeDigestsV3(p.OriginalRecoveryKeySHA256) || p.OriginalRecoverySignerRef == s.CurrentCheckpointSigner.Ref || p.OriginalRecoverySignerRef == s.ReadApprovalSignerRef || p.OriginalRecoveryKeySHA256 == ownerModeDigestV3(s.CurrentCheckpointSigner.Key) || p.OriginalRecoveryKeySHA256 == s.ReadApprovalKeySHA256 {
		return z, false
	}
	if len(p.OriginalRecoveryKey) != 0 {
		p.OriginalRecoveryKey = bytes.Clone(p.OriginalRecoveryKey)
		if !feeSignerPinGoodV1(OwnerFeeSignerPinV1{Ref: p.OriginalRecoverySignerRef, Key: p.OriginalRecoveryKey}) || ownerModeDigestV3(p.OriginalRecoveryKey) != p.OriginalRecoveryKeySHA256 {
			return z, false
		}
	}
	p.Scope = s
	return p, true
}

// Exactly one existing opaque independently verified original. The union
// reader cannot create one from its unsigned bytes. For BOT, independently
// authenticated actor proof is still necessary; an ordinary wallet original
// does not itself prove bot authority.
type StockUnionVerifiedOriginalEvidenceV1 struct {
	Open    *OwnerModeVerifiedRecoveryV3
	Exit    *AtomicV3VerifiedExitRecovery
	Unequal *StockUnequalVerifiedOriginalV1
}

type StockUnionVerifiedReviewV1 struct {
	event                                []byte
	dispatch                             int64
	actor, planSHA, eventSHA, outcomeSHA string
	observed, expires                    int64
}

// NativeEventForReview returns exact original immutable event bytes solely
// for read-only inspection. It does not confer publication permission:
// no cursor advance, acknowledgment, Kafka send, or Book adoption.
func (v StockUnionVerifiedReviewV1) NativeEventForReview(now int64) (int64, string, []byte, bool) {
	if len(v.event) == 0 || now < v.observed || now >= v.expires {
		return 0, "", nil, false
	}
	return v.dispatch, v.actor, bytes.Clone(v.event), true
}

func unionOriginalHeadMatchesV1(p StockUnionIndependentReviewPinV1, r StockUnionPublicationReviewV1, preS, preB, postS, postB, curS, curB int64, preSH, preBH, postSH, postBH, curSH, curBH string) bool {
	h := p.Scope.Head
	return preS == r.PreSourceSequence && preB == r.PreBookSequence && preSH == r.PreSourceSHA256 && preBH == r.PreBookSHA256 && postS == r.PostSourceSequence && postB == r.PostBookSequence && postSH == r.PostSourceSHA256 && postBH == r.PostBookSHA256 && curS == h.SourceSequence && curB == h.BookSequence && curSH == h.SourceSHA256 && curBH == h.BookSHA256
}

func VerifyStockUnionIndependentReviewV1(raw []byte, p StockUnionIndependentReviewPinV1, current NativePlanVerifiedPrestateV1, original StockUnionVerifiedOriginalEvidenceV1, now int64) (StockUnionVerifiedReviewV1, error) {
	var z StockUnionVerifiedReviewV1
	deny := ErrStockUnionPublicationReviewV1
	p, ok := OwnStockUnionIndependentReviewPinV1(p)
	h := p.Scope.Head
	if !ok || len(raw) == 0 || len(raw) > StockUnionPublicationReviewMaxV1 || !conditionalStockCurrentV1(current, now) || conditionalHeadV1(current) != h || p.Scope.ExpiresUnix > min(current.pin.ExpiresUnix, current.checkpoint.ExpiresUnix) || current.pin.CheckpointSignerRef != p.Scope.CurrentCheckpointSigner.Ref || !bytes.Equal(current.pin.CheckpointSigner, p.Scope.CurrentCheckpointSigner.Key) || ownerModeDigestV3(slCheckpointBytesV1(current)) != p.Scope.CurrentCheckpointManifestSHA256 {
		return z, deny
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.RawReviewSHA256 {
		return z, deny
	}
	r, e := DecodeStockUnionPublicationReviewV1(raw, p.Scope, now)
	if e != nil || r.Actor != p.Actor || r.ItemRef != p.ItemRef || r.NativeTxID != p.NativeTxID || r.PlanSHA256 != p.PlanSHA256 || r.OutcomeSHA256 != p.OutcomeSHA256 || r.EventSHA256 != p.EventSHA256 || r.PreviousActor != p.PreviousActor || r.PreviousNativeTxID != p.PreviousNativeTxID {
		return z, deny
	}
	post, ok := readNativeStockImmutableHistoryV1(r.PostSourceOriginal)
	cur, positive := readNativeStockImmutableHistoryV1(r.CurrentSourceOriginal)
	if !ok || !positive || !stockHistoryRetainsV1(post, cur) || !stockHistoryRetainsV1(cur, current.stockHistory) || !stockHistoryRetainsV1(current.stockHistory, cur) {
		return z, deny
	}
	provenance := func(v ownerModeRecoveryProvenanceV3) bool {
		return v.recoveryRef == p.OriginalRecoverySignerRef && v.recoverySHA256 == p.OriginalRecoveryKeySHA256 && v.checkpointRef == current.pin.CheckpointSignerRef && v.checkpointSHA256 == ownerModeDigestV3(current.pin.CheckpointSigner) && v.leaseSHA256 == h.LeaseSHA256
	}
	common := func(rel, sym, writer, checkpoint, plan, outcome, reader, signer string, epoch, generation, observed, expires int64) bool {
		return rel == h.ReleaseRef && sym == h.Symbol && writer == h.WriterID && checkpoint == h.CheckpointRef && plan == r.PlanSHA256 && outcome == r.OutcomeSHA256 && reader == p.OriginalReadSHA256 && signer == p.OriginalRecoverySignerRef && epoch == h.ReleaseEpoch && generation == h.WriterGeneration && observed <= now && observed >= current.checkpoint.ObservedUnix && now < expires
	}
	expiry := p.Scope.ExpiresUnix
	switch r.Actor {
	case "OPEN_OWNER", "OPEN_BOT":
		if original.Open == nil || original.Exit != nil || original.Unequal != nil {
			return z, deny
		}
		v := *original.Open
		m := v.manifest
		out, ok := v.OriginalOutcome()
		plan, e := DecodeOwnerModePlanV3(r.PlanOriginal)
		if e != nil || m.OrderID != plan.Intent.OrderID || !ok || !bytes.Equal(out, r.OutcomeOriginal) || !provenance(v.provenance) || !common(m.ReleaseRef, m.Symbol, m.WriterID, m.CurrentCheckpointRef, m.PlanSHA256, m.OutcomeSHA256, m.ReaderSHA256, m.SignerRef, m.ReleaseEpoch, m.WriterGeneration, m.ObservedUnix, m.ExpiresUnix) || !unionOriginalHeadMatchesV1(p, r, m.PreSourceSequence, m.PreBookSequence, m.PostSourceSequence, m.PostBookSequence, m.CurrentSourceSequence, m.CurrentBookSequence, m.PreSourceSHA256, m.PreBookSHA256, m.PostSourceSHA256, m.PostBookSHA256, m.CurrentSourceSHA256, m.CurrentBookSHA256) {
			return z, deny
		}
		expiry = min(expiry, m.ExpiresUnix)
	case "EXIT_OWNER", "EXIT_BOT_CANCEL":
		if original.Exit == nil || original.Open != nil || original.Unequal != nil {
			return z, deny
		}
		v := *original.Exit
		m := v.manifest
		out, ok := v.OriginalReceipt()
		plan, e := DecodeAtomicV3ExitPlan(r.PlanOriginal)
		if e != nil || m.ActionRef != r.ItemRef || m.EffectID != plan.EffectID || m.Kind != plan.Kind || !ok || !bytes.Equal(out, r.OutcomeOriginal) || !provenance(v.provenance) || !common(m.ReleaseRef, m.Symbol, m.WriterID, m.CurrentCheckpointRef, m.PlanSHA256, m.OutcomeSHA256, m.ReaderSHA256, m.SignerRef, m.ReleaseEpoch, m.WriterGeneration, m.ObservedUnix, m.ExpiresUnix) || !unionOriginalHeadMatchesV1(p, r, m.PreSourceSequence, m.PreBookSequence, m.PostSourceSequence, m.PostBookSequence, m.CurrentSourceSequence, m.CurrentBookSequence, m.PreSourceSHA256, m.PreBookSHA256, m.PostSourceSHA256, m.PostBookSHA256, m.CurrentSourceSHA256, m.CurrentBookSHA256) {
			return z, deny
		}
		expiry = min(expiry, m.ExpiresUnix)
	case "EXIT_UNEQUAL_PAIRED":
		if original.Unequal == nil || original.Open != nil || original.Exit != nil {
			return z, deny
		}
		v := *original.Unequal
		out, ok := v.OriginalReceipt(now)
		if !ok || !bytes.Equal(out, r.OutcomeOriginal) || v.readSHA != p.OriginalReadSHA256 || v.planSHA != r.PlanSHA256 || v.eventSHA != r.EventSHA256 || v.txID != r.NativeTxID || v.head != h || v.current.pin.CheckpointSignerRef != current.pin.CheckpointSignerRef || !bytes.Equal(v.current.pin.CheckpointSigner, current.pin.CheckpointSigner) || ownerModeDigestV3(slCheckpointBytesV1(v.current)) != p.Scope.CurrentCheckpointManifestSHA256 || !unionOriginalHeadMatchesV1(p, r, v.preHead.SourceSequence, v.preHead.BookSequence, v.postHead.SourceSequence, v.postHead.BookSequence, v.head.SourceSequence, v.head.BookSequence, v.preHead.SourceSHA256, v.preHead.BookSHA256, v.postHead.SourceSHA256, v.postHead.BookSHA256, v.head.SourceSHA256, v.head.BookSHA256) {
			return z, deny
		}
		expiry = min(expiry, v.expires)
	default:
		return z, deny
	}
	return StockUnionVerifiedReviewV1{event: bytes.Clone(r.EventOriginal), dispatch: r.DispatchNo, actor: r.Actor, planSHA: r.PlanSHA256, eventSHA: r.EventSHA256, outcomeSHA: r.OutcomeSHA256, observed: now, expires: expiry}, nil
}
