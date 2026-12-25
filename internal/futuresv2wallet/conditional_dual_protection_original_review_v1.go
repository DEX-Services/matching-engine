package futuresv2wallet

import (
	"bytes"
	"encoding/json"
)

// One separately approved own-group native read and independently
// authenticated retained whole original proof. No counterpart authority
// from a common header or from the other group's actual plan.
type ConditionalDualOwnOriginalReviewPinV1 struct {
	Scope                                             ConditionalDualProtectionOriginalPinV1
	OriginalReadSHA256, IndependentOwnReadProofSHA256 string
}
type VerifiedConditionalDualOwnOriginalV1 struct {
	raw          ConditionalDualProtectionOriginalReadbackV1
	pin          ConditionalDualProtectionOriginalPinV1
	current, pre VerifiedConditionalTPCurrentV1
	armOriginal  VerifiedConditionalTPOriginalV1
	pending      VerifiedConditionalIntentV1
	header       dualNativeHeaderV1
	leg          dualNativeLegV1
	valid        bool
}

func (v VerifiedConditionalDualOwnOriginalV1) OwnReadStatus(now int64) (string, bool) {
	if !v.valid || now >= v.pin.Group.ExpiresUnix {
		return "", false
	}
	if _, ok := v.current.CurrentRows(now); !ok {
		return "", false
	}
	return "OWN_ORIGINAL_ONLY_COUNTERPART_UNVERIFIED", true
}

// Exact old arm already verified by its actual opening and independent
// combined arm original provider. Its expiry is not refreshed or reused
// as current permission. Current combined/base and original action
// prestate are independently verified on their own actual scope.
func VerifyConditionalDualOwnOriginalV1(raw []byte, p ConditionalDualOwnOriginalReviewPinV1, current, pre VerifiedConditionalTPCurrentV1, armOriginal VerifiedConditionalTPOriginalV1, pending VerifiedConditionalIntentV1, now int64) (VerifiedConditionalDualOwnOriginalV1, error) {
	var z VerifiedConditionalDualOwnOriginalV1
	fail := ErrConditionalDualProtectionOriginalV1
	s, ok := OwnConditionalDualProtectionOriginalPinV1(p.Scope)
	g := s.Group
	rows, okCurrent := current.CurrentRows(now)
	a := armOriginal.arm
	ap := armOriginal.scope
	if !ok || !okCurrent || current.scope != g.Current || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentOwnReadProofSHA256) || len(raw) == 0 || len(raw) > ConditionalDualProtectionOriginalMaxV1 || now >= g.ExpiresUnix || !armOriginal.valid || ap.ActionRef != "" || !a.valid || ap.GroupRef != g.GroupRef || ap.OwnerID != g.OwnerID || ap.LotID != g.LotID || ap.ArmSHA256 != g.ArmSHA256 || ap.EntryReferenceSHA256 != g.EntryReferenceSHA256 || !bytes.Equal(a.raw, s.ArmOriginal) || !sameSLSignerV1(ap.OwnerSigner, g.OwnerSigner) || !sameSLSignerV1(ap.PolicySigner, g.PolicySigner) || !sameSLSignerV1(ap.GroupSigner, g.GroupSigner) || !sameSLSignerV1(ap.MarkSigner, g.MarkSigner) || !sameSLSignerV1(ap.OriginalRecoverySigner, g.OriginalRecoverySigner) || !pending.arm.valid || !sameSLArmPinsV1(pending.arm.pins, a.pins) || !bytes.Equal(pending.arm.raw, a.raw) || pending.intent.Role != s.Role || g.CurrentBaseSigner.Ref != current.base.pin.CheckpointSignerRef || !bytes.Equal(g.CurrentBaseSigner.Key, current.base.pin.CheckpointSigner) || ownerModeDigestV3(slCheckpointBytesV1(current.base)) != g.CurrentBaseManifestSHA256 {
		return z, fail
	}
	grant, _ := json.Marshal(a.grant)
	if !bytes.Equal(grant, s.GrantOriginal) {
		return z, fail
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	r, e := DecodeConditionalDualProtectionOriginalReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	var hd dualNativeHeaderV1
	var leg dualNativeLegV1
	state, _ := json.Marshal(pending.state)
	if !rnDecodeV1(r.DualHeaderOriginal, &hd, 16384) || !rnDecodeV1(r.LegOriginal, &leg, 16384) || !bytes.Equal(pending.raw, r.IntentOriginal) || !bytes.Equal(state, r.StateOriginal) || pending.intent.ClosePlanSHA256 != ownerModeDigestV3(r.ClosePlanOriginal) || pending.intent.MarkSHA256 != "" && pending.intent.MarkSHA256 != ownerModeDigestV3(r.MarkOriginal) || !matchesHistoricalTPCurrentV1(pre, leg.PreHead, hd.CombinedCheckpointRef, hd.ConditionalSequenceBefore, r.CombinedPre, r.OriginalCombinedCheckpoint, r.OriginalCombinedKeyDigest, r.OriginalCombinedSignature, r.OriginalCombinedSignerRef, hd.NativeDecisionMS/1000) || pending.originalCheckpointSignerRef != pre.base.pin.CheckpointSignerRef || pending.originalCheckpointSignerSHA256 != ownerModeDigestV3(pre.base.pin.CheckpointSigner) || !slHeadMonotonicV1(a.proposal.Head, leg.PreHead) || !slHeadMonotonicV1(leg.PreHead, g.Current.Head) {
		return z, fail
	}
	if pre.scope.CombinedSignerRef == a.pins.OriginalRecoveryRef || pre.scope.CombinedSignerKeySHA256 == a.pins.OriginalRecoveryKeySHA256 {
		return z, fail
	}
	for _, k := range []OwnerFeeSignerPinV1{a.pins.Owner, a.pins.Policy, a.pins.Group, a.pins.Mark} {
		if pre.scope.CombinedSignerRef == k.Ref || pre.scope.CombinedSignerKeySHA256 == ownerModeDigestV3(k.Key) {
			return z, fail
		}
	}
	plan, e := DecodeAtomicV3ExitPlan(r.ClosePlanOriginal)
	if e != nil || plan.Second == nil || plan.Clearing == nil || !conditionalLotMatchesV1(pre.base, plan.First) || !conditionalLotMatchesV1(pre.base, *plan.Second) {
		return z, fail
	}
	n := armOriginal.nativeArm
	preRows, _ := pre.CurrentRows(hd.NativeDecisionMS / 1000)
	foundOld := false
	for _, x := range preRows {
		if x.GroupRef != g.GroupRef && x.ID != n.TakeProfitOrderID {
			continue
		}
		if foundOld || x.Kind != "REDUCE_ONLY_PROTECTION" || x.GroupRef != g.GroupRef || x.ID != n.TakeProfitOrderID || x.OwnerID != g.OwnerID || x.LotID != g.LotID || x.Side != a.proposal.ReduceSide || x.PriceRaw != a.grant.TakeProfitRaw || x.CreatedNS != n.CreatedNS || x.OrderVersion != pending.state.GroupVersion || x.LotVersion != pending.state.PositionVersion || x.RemainingRaw != pending.state.ProtectedRemainingRaw {
			return z, fail
		}
		foundOld = true
	}
	if !foundOld {
		return z, fail
	}
	c, ok := current.base.custody[g.OwnerID]
	l, exists := current.base.lots[g.LotID]
	if !ok || c.CustodyRef != r.CurrentCustodyRef || c.Version != r.CurrentCustodyVersion || !slReadKeyDigestV1(r.CurrentCustodyDigest, c.CustodySHA256) || exists != r.CurrentLotPresent || exists && (r.CurrentActualLotVersion == nil || l.Account != g.OwnerID || l.OriginOrderID != a.grant.ParentOrderID || l.Side != a.grant.PositionSide || l.QtyRaw != r.CurrentActualLotQty || l.Version != *r.CurrentActualLotVersion) {
		return z, fail
	}
	found := false
	for _, x := range rows {
		if x.GroupRef != g.GroupRef && x.ID != n.TakeProfitOrderID {
			continue
		}
		if found || r.CurrentTPState != "RESTING" || x.Kind != "REDUCE_ONLY_PROTECTION" || x.GroupRef != g.GroupRef || x.ID != n.TakeProfitOrderID || x.OwnerID != g.OwnerID || x.LotID != g.LotID || x.Side != a.proposal.ReduceSide || x.PriceRaw != a.grant.TakeProfitRaw || x.CreatedNS != n.CreatedNS || x.OrderVersion != r.CurrentGroupVersion || x.LotVersion != r.CurrentGroupLotVersion || x.RemainingRaw != r.CurrentProtectedRemaining {
			return z, fail
		}
		found = true
	}
	if found != (r.CurrentTPState == "RESTING") {
		return z, fail
	}
	return VerifiedConditionalDualOwnOriginalV1{r, s, current, pre, armOriginal, pending, hd, leg, true}, nil
}

// Two separately independently authorized native own-group reads. Match
// proof is an externally authenticated digest/key/ref of ACTUAL retained
// original bytes; no invented signature protocol. The existing five
// actual independent close roles are cryptographically verified.
type ConditionalDualPairReviewPinV1 struct {
	Long, Short, Policy, Clearing, Match                                                                                                                                             OwnerFeeSignerPinV1
	HeaderSHA256, SLOriginalSHA256, TPOriginalSHA256, CloseProofsSHA256, MatchOriginalSHA256, MatchSignatureSHA256, IndependentMatchProofSHA256, IndependentCommonSameXIDProofSHA256 string
}

func ownConditionalDualPairReviewPinV1(p ConditionalDualPairReviewPinV1) (ConditionalDualPairReviewPinV1, bool) {
	if !ownerModeDigestsV3(p.HeaderSHA256, p.SLOriginalSHA256, p.TPOriginalSHA256, p.CloseProofsSHA256, p.MatchOriginalSHA256, p.MatchSignatureSHA256, p.IndependentMatchProofSHA256, p.IndependentCommonSameXIDProofSHA256) {
		return ConditionalDualPairReviewPinV1{}, false
	}
	for _, k := range []*OwnerFeeSignerPinV1{&p.Long, &p.Short, &p.Policy, &p.Clearing, &p.Match} {
		if len(k.Key) != 32 {
			return ConditionalDualPairReviewPinV1{}, false
		}
		k.Key = bytes.Clone(k.Key)
		if !feeSignerPinGoodV1(*k) {
			return ConditionalDualPairReviewPinV1{}, false
		}
	}
	return p, true
}

type VerifiedConditionalDualPairV1 struct {
	sl, tp                 VerifiedConditionalDualOwnOriginalV1
	slOriginal, tpOriginal AtomicV3VerifiedExitRecovery
	sameXID                string
	expires                int64
	valid                  bool
}

func (v VerifiedConditionalDualPairV1) OriginalReceipt(now int64) ([]byte, bool) {
	if !v.valid || now >= v.expires || now < max(v.slOriginal.manifest.ObservedUnix, v.tpOriginal.manifest.ObservedUnix) {
		return nil, false
	}
	if _, ok := v.sl.OwnReadStatus(now); !ok {
		return nil, false
	}
	if _, ok := v.tp.OwnReadStatus(now); !ok {
		return nil, false
	}
	return v.slOriginal.OriginalReceipt()
}
func sameDualCommonV1(a, b ConditionalDualProtectionOriginalReadbackV1) bool {
	for _, x := range [][2][]byte{{a.DualHeaderOriginal, b.DualHeaderOriginal}, {a.MatchOriginal, b.MatchOriginal}, {a.MatchKeyDigest, b.MatchKeyDigest}, {a.MatchSignature, b.MatchSignature}, {a.ClosePlanOriginal, b.ClosePlanOriginal}, {a.CloseProofsOriginal, b.CloseProofsOriginal}, {a.CloseReceiptOriginal, b.CloseReceiptOriginal}, {a.ClosePostSourceOriginal, b.ClosePostSourceOriginal}, {a.ClosePostBookOriginal, b.ClosePostBookOriginal}, {a.CloseOutboxOriginal, b.CloseOutboxOriginal}, {a.CombinedPre, b.CombinedPre}, {a.CombinedPost, b.CombinedPost}, {a.OriginalCombinedCheckpoint, b.OriginalCombinedCheckpoint}, {a.OriginalCombinedKeyDigest, b.OriginalCombinedKeyDigest}, {a.OriginalCombinedSignature, b.OriginalCombinedSignature}, {a.CurrentCombinedCheckpoint, b.CurrentCombinedCheckpoint}, {a.CurrentCombinedKeyDigest, b.CurrentCombinedKeyDigest}, {a.CurrentCombinedSignature, b.CurrentCombinedSignature}, {a.CurrentBaseCheckpoint, b.CurrentBaseCheckpoint}, {a.CurrentBaseKeyDigest, b.CurrentBaseKeyDigest}, {a.CurrentBaseSignature, b.CurrentBaseSignature}} {
		if !bytes.Equal(x[0], x[1]) {
			return false
		}
	}
	return a.MatchSignerRef == b.MatchSignerRef && a.OriginalCombinedSignerRef == b.OriginalCombinedSignerRef && a.CurrentCombinedSignerRef == b.CurrentCombinedSignerRef && a.CurrentBaseSignerRef == b.CurrentBaseSignerRef
}
func verifyDualNativeExitV1(v VerifiedConditionalDualOwnOriginalV1, original AtomicV3VerifiedExitRecovery, p ConditionalDualPairReviewPinV1, now int64) bool {
	g, l := v.pin.Group, v.leg
	r := v.raw
	roles := ConditionalSLOriginalReadPinV1{OriginalRecoverySigner: g.OriginalRecoverySigner, CheckpointSigner: g.CurrentBaseSigner, ReadApprovalSignerRef: g.ReadApprovalSignerRef, ReadApprovalKeySHA256: g.ReadApprovalKeySHA256}
	proof := ConditionalSLNativeTerminalPinV1{Long: p.Long, Short: p.Short, Policy: p.Policy, Clearing: p.Clearing, Match: p.Match, CloseProofsSHA256: p.CloseProofsSHA256}
	if !verifySLExitProofsV1(r.CloseProofsOriginal, r.ClosePlanOriginal, roles, proof, v.pending.originalCheckpointSignerRef, v.pending.originalCheckpointSignerSHA256) {
		return false
	}
	m := original.manifest
	receipt, ok := original.OriginalReceipt()
	prov := original.provenance
	h := g.Current.Head
	return ok && bytes.Equal(receipt, r.CloseReceiptOriginal) && prov.recoveryRef == g.OriginalRecoverySigner.Ref && prov.recoverySHA256 == ownerModeDigestV3(g.OriginalRecoverySigner.Key) && prov.checkpointRef == g.CurrentBaseSigner.Ref && prov.checkpointSHA256 == ownerModeDigestV3(g.CurrentBaseSigner.Key) && prov.leaseSHA256 == h.LeaseSHA256 && m.ObservedUnix <= now && m.ExpiresUnix > now && m.ReleaseRef == h.ReleaseRef && m.ReleaseEpoch == h.ReleaseEpoch && m.Symbol == h.Symbol && m.WriterID == h.WriterID && m.WriterGeneration == h.WriterGeneration && m.ActionRef == l.ActionRef && m.EffectID == l.EffectID && m.PlanSHA256 == l.ClosePlanSHA256 && m.OutcomeSHA256 == l.CloseReceiptSHA256 && m.PreSourceSequence == l.PreHead.SourceSequence && m.PreBookSequence == l.PreHead.BookSequence && m.PreSourceSHA256 == l.PreHead.SourceSHA256 && m.PreBookSHA256 == l.PreHead.BookSHA256 && m.PostSourceSequence == l.ActualPostSourceSequence && m.PostBookSequence == l.ActualPostBookSequence && m.PostSourceSHA256 == l.ActualPostSourceSHA256 && m.PostBookSHA256 == l.ActualPostBookSHA256 && m.CurrentCheckpointRef == h.CheckpointRef && m.CurrentSourceSequence == h.SourceSequence && m.CurrentBookSequence == h.BookSequence && m.CurrentSourceSHA256 == h.SourceSHA256 && m.CurrentBookSHA256 == h.BookSHA256
}
func VerifyConditionalDualPairOriginalV1(sl, tp VerifiedConditionalDualOwnOriginalV1, slOriginal, tpOriginal AtomicV3VerifiedExitRecovery, p ConditionalDualPairReviewPinV1, now int64) (VerifiedConditionalDualPairV1, error) {
	var z VerifiedConditionalDualPairV1
	fail := ErrConditionalDualProtectionOriginalV1
	if _, ok := sl.OwnReadStatus(now); !ok {
		return z, fail
	}
	if _, ok := tp.OwnReadStatus(now); !ok {
		return z, fail
	}
	a, b := sl.pin.Group, tp.pin.Group
	hd := sl.header
	r := sl.raw
	if sl.pin.Role != "SL" || tp.pin.Role != "TP" || a.GroupRef == b.GroupRef || a.OwnerID == b.OwnerID || a.LotID == b.LotID || a.ReadApprovalSHA256 == b.ReadApprovalSHA256 || a.Current != b.Current || a.CurrentBaseManifestSHA256 != b.CurrentBaseManifestSHA256 || sl.pre.scope != tp.pre.scope || hd != tp.header || sl.leg.PreHead != tp.leg.PreHead || sl.leg.ActualPostSourceSequence != tp.leg.ActualPostSourceSequence || sl.leg.ActualPostBookSequence != tp.leg.ActualPostBookSequence || hd.SLGroupRef != a.GroupRef || hd.TPGroupRef != b.GroupRef || hd.SLOriginalSHA256 != ownerModeDigestV3(sl.raw.LegOriginal) || hd.TPOriginalSHA256 != ownerModeDigestV3(tp.raw.LegOriginal) || !sameDualCommonV1(sl.raw, tp.raw) || !ownerModeDigestsV3(p.HeaderSHA256, p.SLOriginalSHA256, p.TPOriginalSHA256, p.CloseProofsSHA256, p.MatchOriginalSHA256, p.MatchSignatureSHA256, p.IndependentMatchProofSHA256, p.IndependentCommonSameXIDProofSHA256) || p.HeaderSHA256 != ownerModeDigestV3(r.DualHeaderOriginal) || p.SLOriginalSHA256 != hd.SLOriginalSHA256 || p.TPOriginalSHA256 != hd.TPOriginalSHA256 || p.MatchOriginalSHA256 != ownerModeDigestV3(r.MatchOriginal) || p.MatchSignatureSHA256 != ownerModeDigestV3(r.MatchSignature) {
		return z, fail
	}
	p, owned := ownConditionalDualPairReviewPinV1(p)
	if !owned {
		return z, fail
	}
	if !feeSignerPinGoodV1(p.Match) || p.Match.Ref != r.MatchSignerRef || !slReadKeyV1(r.MatchKeyDigest, p.Match) || !verifyDualNativeExitV1(sl, slOriginal, p, now) || !verifyDualNativeExitV1(tp, tpOriginal, p, now) || slOriginal.manifest.ReaderSHA256 != tpOriginal.manifest.ReaderSHA256 {
		return z, fail
	}
	// Both independently retained original group intent proofs and the
	// independently verified complete combined prestate must agree on the
	// actual absolute first TP maker and exact common SL/TP quantity.
	var m dualNativeMatchV1
	plan, e := DecodeAtomicV3ExitPlan(r.ClosePlanOriginal)
	if e != nil || plan.Second == nil || !rnDecodeV1(r.MatchOriginal, &m, 8192) {
		return z, fail
	}
	slPlan, tpPlan := plan.First, *plan.Second
	if sl.armOriginal.arm.grant.PositionSide == "SHORT" {
		slPlan, tpPlan = tpPlan, slPlan
	}
	rows, ok := sl.pre.CurrentRows(hd.NativeDecisionMS / 1000)
	if !ok {
		return z, fail
	}
	first, q, ok := firstCombinedTPV1(rows, tp.leg.WinningOrderID, slPlan.OwnerID, tpPlan.Side, slPlan.LimitRaw, m.RequestedQtyRaw)
	if !ok || q != hd.ActualQtyRaw || first.GroupRef != b.GroupRef || first.LotID != b.LotID || m.RequestedQtyRaw > sl.pending.state.ProtectedRemainingRaw || q != sl.pending.intent.QtyRaw || q != tp.pending.intent.QtyRaw {
		return z, fail
	}
	if m.RequestedQtyRaw > q {
		for _, x := range rows {
			if x.ID != first.ID && x.Side == slPlan.Side && (slPlan.Side == "LONG" && x.PriceRaw >= slPlan.LimitRaw || slPlan.Side == "SHORT" && x.PriceRaw <= slPlan.LimitRaw) {
				return z, fail
			}
		}
	}
	return VerifiedConditionalDualPairV1{sl, tp, slOriginal, tpOriginal, p.IndependentCommonSameXIDProofSHA256, min(a.ExpiresUnix, b.ExpiresUnix, slOriginal.manifest.ExpiresUnix, tpOriginal.manifest.ExpiresUnix), true}, nil
}

// Both actual independent signed group commit receipts are required at the
// exact immediate common combined post-state. Return neither on failure.
func VerifyConditionalDualCurrentCommitsV1(v VerifiedConditionalDualPairV1, post VerifiedConditionalTPCurrentV1, slRaw, slSig, tpRaw, tpSig []byte, slPin, tpPin ConditionalProtectionCommitPinV1, now int64) ([]byte, []byte, error) {
	fail := ErrConditionalDualProtectionOriginalV1
	if !v.valid || now >= v.expires || post.scope != v.sl.pin.Group.Current || post.scope.ConditionalSequence != v.sl.header.ConditionalSequenceAfter || post.scope.CombinedBookSHA256 != v.sl.header.CombinedPostSHA256 || ownerModeDigestV3(slCheckpointBytesV1(post.base)) != v.sl.pin.Group.CurrentBaseManifestSHA256 || slPin.SameXIDProofSHA256 != v.sameXID || tpPin.SameXIDProofSHA256 != v.sameXID || slPin.SiblingCancelReceiptSHA256 != v.sl.leg.SiblingCancelReceiptSHA256 || tpPin.SiblingCancelReceiptSHA256 != v.tp.leg.SiblingCancelReceiptSHA256 || len(slRaw) == 0 || len(slRaw) > 8192 || len(tpRaw) == 0 || len(tpRaw) > 8192 || len(slSig) != 64 || len(tpSig) != 64 {
		return nil, nil, fail
	}
	if _, ok := post.CurrentRows(now); !ok {
		return nil, nil, fail
	}
	slRaw, slSig, tpRaw, tpSig = bytes.Clone(slRaw), bytes.Clone(slSig), bytes.Clone(tpRaw), bytes.Clone(tpSig)
	var s, t ConditionalProtectionCommitV1
	if !ownerModeDecodeV3(slRaw, &s, 8192) || !ownerModeDecodeV3(tpRaw, &t, 8192) || s.NativeDecisionMS != v.sl.header.NativeDecisionMS || t.NativeDecisionMS != v.sl.header.NativeDecisionMS {
		return nil, nil, fail
	}
	sr, e := VerifyConditionalProtectionCommitV1(v.sl.pending, v.sl.raw.ClosePlanOriginal, v.slOriginal, post.base, slRaw, slSig, slPin, now)
	if e != nil {
		return nil, nil, fail
	}
	tr, e := VerifyConditionalProtectionCommitV1(v.tp.pending, v.tp.raw.ClosePlanOriginal, v.tpOriginal, post.base, tpRaw, tpSig, tpPin, now)
	if e != nil {
		return nil, nil, fail
	}
	return sr, tr, nil
}
