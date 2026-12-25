package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
)

// Exact independently authenticated original native read/approval. This
// retains external proof, not a new signature scheme or role.
type ConditionalTPOriginalReviewPinV1 struct {
	Scope                                          ConditionalTPOriginalPinV1
	OriginalReadSHA256, IndependentReadProofSHA256 string
}
type VerifiedConditionalTPOriginalV1 struct {
	raw       ConditionalTPOriginalReadbackV1
	scope     ConditionalTPOriginalPinV1
	current   VerifiedConditionalTPCurrentV1
	arm       VerifiedConditionalArmV1
	nativeArm tpNativeArmV1
	action    tpNativeActionV1
	valid     bool
}

func (v VerifiedConditionalTPOriginalV1) ReadStatus(now int64) (string, bool) {
	if !v.valid || now >= v.scope.ExpiresUnix {
		return "", false
	}
	if _, ok := v.current.CurrentRows(now); !ok {
		return "", false
	}
	if v.scope.ActionRef == "" {
		return "ARM_ORIGINAL_PENDING_UNKNOWN", true
	}
	return "PAIRED_TP_ORIGINAL_EFFECT_READ", true
}

// Independently authenticated earlier combined CP has already been verified
// with its actual base and expected roster at its original approved time.
func matchesHistoricalTPCurrentV1(v VerifiedConditionalTPCurrentV1, head ConditionalProtectionHeadV1, ref string, seq int64, book, cp, key, sig []byte, signer string, now int64) bool {
	if _, ok := v.CurrentRows(now); !ok {
		return false
	}
	p := v.scope
	return p.Head == head && p.CombinedCheckpointRef == ref && p.ConditionalSequence == seq && ownerModeDigestV3(book) == p.CombinedBookSHA256 && ownerModeDigestV3(cp) == p.CombinedCheckpointSHA256 && signer == p.CombinedSignerRef && len(key) == 32 && hex.EncodeToString(key) == p.CombinedSignerKeySHA256 && len(sig) == 64 && ownerModeDigestV3(sig) == p.CombinedSignatureSHA256
}
func VerifyConditionalTPOriginalV1(raw []byte, p ConditionalTPOriginalReviewPinV1, current, armBefore VerifiedConditionalTPCurrentV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte, now int64) (VerifiedConditionalTPOriginalV1, error) {
	var z VerifiedConditionalTPOriginalV1
	fail := ErrConditionalTPOriginalV1
	s, ok := OwnConditionalTPOriginalPinV1(p.Scope)
	rows, currentOK := current.CurrentRows(now)
	if !ok || !currentOK || current.scope != s.Current || len(raw) == 0 || len(raw) > ConditionalTPOriginalMaxV1 || len(openingPlan) == 0 || len(openingPlan) > ownerModeMaxPlanBytesV3 || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentReadProofSHA256) || !arm.valid || arm.grant.TakeProfitRaw <= 0 || s.OwnerID != arm.grant.OwnerID || s.LotID != arm.grant.LotID || s.GroupRef != arm.proposal.GroupRef || s.EntryReferenceSHA256 != arm.grant.EntryReferenceSHA256 || !sameSLSignerV1(s.OwnerSigner, arm.pins.Owner) || !sameSLSignerV1(s.PolicySigner, arm.pins.Policy) || !sameSLSignerV1(s.GroupSigner, arm.pins.Group) || !sameSLSignerV1(s.MarkSigner, arm.pins.Mark) || s.OriginalRecoverySigner.Ref != arm.pins.OriginalRecoveryRef || ownerModeDigestV3(s.OriginalRecoverySigner.Key) != arm.pins.OriginalRecoveryKeySHA256 || s.CurrentBaseSigner.Ref != current.base.pin.CheckpointSignerRef || !bytes.Equal(s.CurrentBaseSigner.Key, current.base.pin.CheckpointSigner) || ownerModeDigestV3(slCheckpointBytesV1(current.base)) != s.CurrentBaseManifestSHA256 || !slHeadMonotonicV1(arm.proposal.Head, s.Current.Head) {
		return z, fail
	}
	raw, openingPlan = bytes.Clone(raw), bytes.Clone(openingPlan)
	if ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	r, e := DecodeConditionalTPOriginalReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	var native tpNativeArmV1
	if !bytes.Equal(r.ArmOriginal, arm.raw) || !rnDecodeV1(r.GroupArmOriginal, &native, 16384) || !matchesHistoricalTPCurrentV1(armBefore, arm.proposal.Head, native.CombinedCheckpointRef, native.ConditionalSequenceAfter-1, r.ArmCombinedPre, r.ArmCombinedCheckpointOriginal, r.ArmCombinedCheckpointKeyDigest, r.ArmCombinedCheckpointSignature, r.ArmCombinedCheckpointSignerRef, native.CreatedNS/1e9) || !conditionalRecoveryProvenanceV1(opening.provenance, arm.pins, armBefore.base) {
		return z, fail
	}
	g := arm.grant
	grant, _ := json.Marshal(g)
	mraw, _ := json.Marshal(opening.manifest)
	original, ok := opening.OriginalOutcome()
	if !ok || !bytes.Equal(grant, r.GrantOriginal) || !bytes.Equal(mraw, r.OpeningRecoveryOriginal) || ownerModeDigestV3(openingPlan) != g.OpeningPlanSHA256 || ownerModeDigestV3(original) != g.OpeningOutcomeSHA256 {
		return z, fail
	}
	plan, e := DecodeOwnerModePlanV3(openingPlan)
	if e != nil {
		return z, fail
	}
	outcome, e := DecodeOwnerModeOutcomeV3(original, plan)
	if e != nil || outcome.Outcome != "COMMITTED" || len(outcome.Fills) != len(plan.Fills) {
		return z, fail
	}
	found := false
	for j, f := range plan.Fills {
		if f.TradeID == g.TradeID && outcome.Fills[j].ReceiptSHA256 == g.OpeningReceiptSHA256 && f.Effect.EffectID == native.OpeningEffectID && f.QtyRaw == arm.proposal.OpeningQtyRaw {
			found = true
			break
		}
	}
	ac, ok := armBefore.base.custody[g.OwnerID]
	al, lotOK := armBefore.base.lots[g.LotID]
	if !found || !ok || !lotOK || ac.CustodyRef != native.CustodyRef || ac.Version != native.CustodyVersion || ac.CustodySHA256 != native.CustodySHA256 || al.Account != g.OwnerID || al.OriginOrderID != g.ParentOrderID || al.Side != g.PositionSide || al.QtyRaw != native.ProtectedQtyRaw || al.Version != native.PositionVersion {
		return z, fail
	}
	c, ok := current.base.custody[g.OwnerID]
	l, exists := current.base.lots[g.LotID]
	if !ok || c.CustodyRef != r.CurrentCustodyRef || c.Version != r.CurrentCustodyVersion || !slReadKeyDigestV1(r.CurrentCustodyDigest, c.CustodySHA256) || exists != r.CurrentLotPresent || exists && (r.CurrentActualLotVersion == nil || l.Account != g.OwnerID || l.OriginOrderID != g.ParentOrderID || l.Side != g.PositionSide || l.QtyRaw != r.CurrentActualLotQty || l.Version != *r.CurrentActualLotVersion) {
		return z, fail
	}
	found = false
	for _, x := range rows {
		if x.ID != native.TakeProfitOrderID && x.GroupRef != native.GroupRef {
			continue
		}
		if found || r.CurrentTPState != "RESTING" || x.Kind != "REDUCE_ONLY_PROTECTION" || x.ID != native.TakeProfitOrderID || x.GroupRef != native.GroupRef || x.LotID != g.LotID || x.OwnerID != g.OwnerID || x.Side != arm.proposal.ReduceSide || x.PriceRaw != g.TakeProfitRaw || x.CreatedNS != native.CreatedNS || x.OrderVersion != r.CurrentGroupVersion || x.LotVersion != r.CurrentGroupLotVersion || x.RemainingRaw != r.CurrentProtectedRemaining {
			return z, fail
		}
		found = true
	}
	if found != (r.CurrentTPState == "RESTING") {
		return z, fail
	}
	var action tpNativeActionV1
	if s.ActionRef != "" && !rnDecodeV1(r.GroupActionOriginal, &action, 16384) {
		return z, fail
	}
	return VerifiedConditionalTPOriginalV1{r, s, current, arm, native, action, true}, nil
}

// No guessed signature domain for the original MATCH document. Its
// separately admitted original raw signature digest and exact signer
// key/ref are independent external pins. The actual five party exit
// signatures are verified under the existing native exit role domain.
type ConditionalTPActionReviewPinV1 struct {
	Long, Short, Policy, Clearing, Match                                                                                                   OwnerFeeSignerPinV1
	ActionSHA256, CloseProofsSHA256, IndependentSameXIDProofSHA256, MatchOriginalSHA256, MatchSignatureSHA256, IndependentMatchProofSHA256 string
}
type VerifiedConditionalTPActionV1 struct {
	read     VerifiedConditionalTPOriginalV1
	pending  VerifiedConditionalIntentV1
	original AtomicV3VerifiedExitRecovery
	sameXID  string
	expires  int64
	valid    bool
}

func (v VerifiedConditionalTPActionV1) OriginalReceipt(now int64) ([]byte, bool) {
	if !v.valid || now < v.original.manifest.ObservedUnix || now >= v.expires {
		return nil, false
	}
	if _, ok := v.read.ReadStatus(now); !ok {
		return nil, false
	}
	return v.original.OriginalReceipt()
}
func VerifyConditionalTPActionOriginalV1(v VerifiedConditionalTPOriginalV1, actionBefore VerifiedConditionalTPCurrentV1, pending VerifiedConditionalIntentV1, taker ConditionalTPUnencumberedTakerPinV1, original AtomicV3VerifiedExitRecovery, p ConditionalTPActionReviewPinV1, now int64) (VerifiedConditionalTPActionV1, error) {
	var z VerifiedConditionalTPActionV1
	fail := ErrConditionalTPOriginalV1
	status, ok := v.ReadStatus(now)
	r, s, a := v.raw, v.scope, v.action
	if !ok || status != "PAIRED_TP_ORIGINAL_EFFECT_READ" || !ownerModeDigestsV3(p.ActionSHA256, p.CloseProofsSHA256, p.IndependentSameXIDProofSHA256, p.MatchOriginalSHA256, p.MatchSignatureSHA256, p.IndependentMatchProofSHA256) || ownerModeDigestV3(r.GroupActionOriginal) != p.ActionSHA256 || ownerModeDigestV3(r.MatchOriginal) != p.MatchOriginalSHA256 || ownerModeDigestV3(r.MatchSignature) != p.MatchSignatureSHA256 || r.MatchSignerRef == nil || len(p.Match.Key) != 32 || r.ActionCombinedCheckpointSignerRef == nil || !pending.arm.valid || !sameSLArmPinsV1(pending.arm.pins, v.arm.pins) || !bytes.Equal(pending.arm.raw, v.arm.raw) || !bytes.Equal(pending.raw, r.IntentOriginal) || !matchesHistoricalTPCurrentV1(actionBefore, a.PreHead, a.CombinedCheckpointRef, a.ConditionalSequenceBefore, r.ActionCombinedPre, r.ActionCombinedCheckpointOriginal, r.ActionCombinedCheckpointKeyDigest, r.ActionCombinedCheckpointSignature, *r.ActionCombinedCheckpointSignerRef, a.NativeDecisionMS/1000) {
		return z, fail
	}
	p.Match.Key = bytes.Clone(p.Match.Key)
	if !feeSignerPinGoodV1(p.Match) || p.Match.Ref != *r.MatchSignerRef || !slReadKeyV1(r.MatchKeyDigest, p.Match) {
		return z, fail
	}
	state, _ := json.Marshal(pending.state)
	if !bytes.Equal(state, r.StateOriginal) {
		return z, fail
	}
	// Only an actual independently approved original no-protection proof
	// for the voluntary taker and the complete historical Book can explain
	// the original first FIFO match. Do not reconstruct approval bytes.
	expected, e := PrepareConditionalTPMatchV1(actionBefore, pending, r.ClosePlanOriginal, taker, a.NativeDecisionMS)
	if e != nil || !bytes.Equal(expected, r.MatchOriginal) {
		return z, fail
	}
	// Reuse the existing actual five-role proof verifier solely for its
	// independent signer exclusions and original exit signature domain.
	// No SL admission or scope constructed or claimed here.
	slRoles := ConditionalSLOriginalReadPinV1{OriginalRecoverySigner: s.OriginalRecoverySigner, CheckpointSigner: s.CurrentBaseSigner, ReadApprovalSignerRef: s.ReadApprovalSignerRef, ReadApprovalKeySHA256: s.ReadApprovalKeySHA256}
	roles := ConditionalSLNativeTerminalPinV1{Long: p.Long, Short: p.Short, Policy: p.Policy, Clearing: p.Clearing, Match: p.Match, CloseProofsSHA256: p.CloseProofsSHA256}
	if !verifySLExitProofsV1(r.CloseProofsOriginal, r.ClosePlanOriginal, slRoles, roles, pending.originalCheckpointSignerRef, pending.originalCheckpointSignerSHA256) || p.Match.Ref == actionBefore.scope.CombinedSignerRef || ownerModeDigestV3(p.Match.Key) == actionBefore.scope.CombinedSignerKeySHA256 {
		return z, fail
	}
	m := original.manifest
	receipt, ok := original.OriginalReceipt()
	prov := original.provenance
	h := s.Current.Head
	if !ok || !bytes.Equal(receipt, r.CloseReceiptOriginal) || prov.recoveryRef != s.OriginalRecoverySigner.Ref || prov.recoverySHA256 != ownerModeDigestV3(s.OriginalRecoverySigner.Key) || prov.checkpointRef != s.CurrentBaseSigner.Ref || prov.checkpointSHA256 != ownerModeDigestV3(s.CurrentBaseSigner.Key) || prov.leaseSHA256 != h.LeaseSHA256 || m.ObservedUnix > now || m.ExpiresUnix <= now || m.ReleaseRef != h.ReleaseRef || m.ReleaseEpoch != h.ReleaseEpoch || m.Symbol != h.Symbol || m.WriterID != h.WriterID || m.WriterGeneration != h.WriterGeneration || m.ActionRef != a.ActionRef || m.EffectID != a.EffectID || m.PlanSHA256 != a.ClosePlanSHA256 || m.OutcomeSHA256 != a.CloseReceiptSHA256 || m.PreSourceSequence != a.PreHead.SourceSequence || m.PreBookSequence != a.PreHead.BookSequence || m.PreSourceSHA256 != a.PreHead.SourceSHA256 || m.PreBookSHA256 != a.PreHead.BookSHA256 || m.PostSourceSequence != a.ActualPostSourceSequence || m.PostBookSequence != a.ActualPostBookSequence || m.PostSourceSHA256 != a.ActualPostSourceSHA256 || m.PostBookSHA256 != a.ActualPostBookSHA256 || m.CurrentCheckpointRef != h.CheckpointRef || m.CurrentSourceSequence != h.SourceSequence || m.CurrentBookSequence != h.BookSequence || m.CurrentSourceSHA256 != h.SourceSHA256 || m.CurrentBookSHA256 != h.BookSHA256 {
		return z, fail
	}
	return VerifiedConditionalTPActionV1{v, pending, original, p.IndependentSameXIDProofSHA256, min(s.ExpiresUnix, m.ExpiresUnix), true}, nil
}

// Original signed receipt alone does not create a new group state. A
// genuine independent current group signer and exact immediate combined
// post head are mandatory; later/historical original is read-only.
func VerifyConditionalTPCurrentCommitV1(v VerifiedConditionalTPActionV1, post VerifiedConditionalTPCurrentV1, groupRaw, groupSig []byte, p ConditionalProtectionCommitPinV1, now int64) ([]byte, error) {
	a := v.read.action
	if !v.valid || now >= v.expires || len(groupRaw) == 0 || len(groupRaw) > 8192 || len(groupSig) != 64 || p.SameXIDProofSHA256 != v.sameXID || p.SiblingCancelReceiptSHA256 != a.SiblingCancelReceiptSHA256 || post.scope != v.read.scope.Current || post.scope.ConditionalSequence != a.ConditionalSequenceAfter || post.scope.CombinedBookSHA256 != a.CombinedPostSHA256 || ownerModeDigestV3(slCheckpointBytesV1(post.base)) != v.read.scope.CurrentBaseManifestSHA256 {
		return nil, ErrConditionalTPOriginalV1
	}
	if _, ok := post.CurrentRows(now); !ok {
		return nil, ErrConditionalTPOriginalV1
	}
	groupRaw, groupSig = bytes.Clone(groupRaw), bytes.Clone(groupSig)
	var g ConditionalProtectionCommitV1
	if !ownerModeDecodeV3(groupRaw, &g, 8192) || g.NativeDecisionMS != a.NativeDecisionMS {
		return nil, ErrConditionalTPOriginalV1
	}
	return VerifyConditionalProtectionCommitV1(v.pending, v.read.raw.ClosePlanOriginal, v.original, post.base, groupRaw, groupSig, p, now)
}
