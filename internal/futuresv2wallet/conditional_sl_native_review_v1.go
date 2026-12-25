package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
)

// Independently authenticated exact raw native group read, not a signature
// format invented from the existing read approval's opaque signature bytes.
type ConditionalSLNativeReadPinV1 struct {
	Scope                                  ConditionalSLOriginalReadPinV1
	ReadSHA256, IndependentReadProofSHA256 string
}

type ConditionalSLVerifiedNativeReadV1 struct {
	raw                            ConditionalSLOriginalReadbackV1
	scope                          ConditionalSLOriginalReadPinV1
	arm                            VerifiedConditionalArmV1
	terminal                       conditionalSLNativeTerminalV1
	currentObserved, currentExpiry int64
	valid                          bool
}

// A dormant group is not an empty intent roster. This result cannot arm,
// trigger, resend, clear a pending intent, or authorize a new order.
func (v ConditionalSLVerifiedNativeReadV1) ReadStatus(now int64) (string, bool) {
	if !v.valid || now < v.currentObserved || now >= v.currentExpiry {
		return "", false
	}
	if len(v.raw.TerminalNativeOriginal) == 0 {
		return "DORMANT_PENDING_UNKNOWN", true
	}
	return "ORIGINAL_TERMINAL_EFFECT_READ", true
}
func sameSLArmPinsV1(a, b ConditionalProtectionPinsV1) bool {
	return a.OwnerID == b.OwnerID && a.OriginalRecoveryRef == b.OriginalRecoveryRef && a.OriginalRecoveryKeySHA256 == b.OriginalRecoveryKeySHA256 && a.EntryReferenceSHA256 == b.EntryReferenceSHA256 && sameSLSignerV1(a.Owner, b.Owner) && sameSLSignerV1(a.Policy, b.Policy) && sameSLSignerV1(a.Group, b.Group) && sameSLSignerV1(a.Mark, b.Mark)
}
func sameSLSignerV1(a, b OwnerFeeSignerPinV1) bool {
	return a.Ref == b.Ref && bytes.Equal(a.Key, b.Key)
}
func slCheckpointBytesV1(v NativePlanVerifiedPrestateV1) []byte {
	b, _ := json.Marshal(v.checkpoint)
	return b
}
func slHeadMonotonicV1(a, b ConditionalProtectionHeadV1) bool {
	if !slReadHeadSameScopeV1(a, b) {
		return false
	}
	if a.WriterGeneration == b.WriterGeneration {
		return (a.SourceSequence != b.SourceSequence || a.SourceSHA256 == b.SourceSHA256) && (a.BookSequence != b.BookSequence || a.BookSHA256 == b.BookSHA256)
	}
	return true
}

// Correlate the fixed native read to an independently verified current
// stock source and the actual retained historical arm/opening evidence.
// No retrospective time or missing order/lot inference.
func VerifyConditionalSLNativeReadV1(raw []byte, p ConditionalSLNativeReadPinV1, current, armPrestate NativePlanVerifiedPrestateV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte, now int64) (ConditionalSLVerifiedNativeReadV1, error) {
	var z ConditionalSLVerifiedNativeReadV1
	fail := ErrOwnerModeInvalidV3
	s, ok := OwnConditionalSLOriginalReadPinV1(p.Scope)
	if !ok || !ownerModeDigestsV3(p.ReadSHA256, p.IndependentReadProofSHA256) || len(raw) == 0 || len(raw) > ConditionalSLOriginalReadMaxV1 || len(openingPlan) == 0 || len(openingPlan) > ownerModeMaxPlanBytesV3 || !conditionalStockCurrentV1(current, now) || conditionalHeadV1(current) != s.Head || s.ExpiresUnix > min(current.pin.ExpiresUnix, current.checkpoint.ExpiresUnix) || current.pin.CheckpointSignerRef != s.CheckpointSigner.Ref || !bytes.Equal(current.pin.CheckpointSigner, s.CheckpointSigner.Key) || ownerModeDigestV3(slCheckpointBytesV1(current)) != s.CheckpointManifestSHA256 || !arm.valid || arm.grant.TakeProfitRaw != 0 || arm.grant.StopLossRaw <= 0 || !armPrestate.valid || armPrestate.pin.Version != 3 || armPrestate.pin.Lane != NativeStockPlanLaneV1 || conditionalHeadV1(armPrestate) != arm.proposal.Head || !slHeadMonotonicV1(arm.proposal.Head, s.Head) {
		return z, fail
	}
	raw, openingPlan = bytes.Clone(raw), bytes.Clone(openingPlan)
	if ownerModeDigestV3(raw) != p.ReadSHA256 {
		return z, fail
	}
	r, e := DecodeConditionalSLOriginalReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	g := arm.grant
	if s.OwnerID != g.OwnerID || s.LotID != g.LotID || s.EntryReferenceSHA256 != g.EntryReferenceSHA256 || s.GroupRef != arm.proposal.GroupRef || !bytes.Equal(r.ArmOriginal, arm.raw) || !sameSLSignerV1(s.OwnerSigner, arm.pins.Owner) || !sameSLSignerV1(s.PolicySigner, arm.pins.Policy) || !sameSLSignerV1(s.GroupSigner, arm.pins.Group) || !sameSLSignerV1(s.MarkSigner, arm.pins.Mark) || s.OriginalRecoverySigner.Ref != arm.pins.OriginalRecoveryRef || ownerModeDigestV3(s.OriginalRecoverySigner.Key) != arm.pins.OriginalRecoveryKeySHA256 || !conditionalRecoveryProvenanceV1(opening.provenance, arm.pins, armPrestate) {
		return z, fail
	}
	grant, _ := json.Marshal(g)
	mraw, _ := json.Marshal(opening.manifest)
	original, ok := opening.OriginalOutcome()
	if !ok || !bytes.Equal(grant, r.GrantOriginal) || !bytes.Equal(mraw, r.OpeningRecoveryOriginal) || g.OpeningPlanSHA256 != ownerModeDigestV3(openingPlan) || g.OpeningOutcomeSHA256 != ownerModeDigestV3(original) {
		return z, fail
	}
	plan, e := DecodeOwnerModePlanV3(openingPlan)
	if e != nil {
		return z, fail
	}
	out, e := DecodeOwnerModeOutcomeV3(original, plan)
	if e != nil || out.Outcome != "COMMITTED" || len(out.Fills) != len(plan.Fills) {
		return z, fail
	}
	var native conditionalSLNativeArmV1
	if !rnDecodeV1(r.GroupArmNativeOriginal, &native, 16384) {
		return z, fail
	}
	matched := false
	for j, f := range plan.Fills {
		if f.TradeID == g.TradeID && out.Fills[j].ReceiptSHA256 == g.OpeningReceiptSHA256 && f.Effect.EffectID == native.OpeningEffectID && f.QtyRaw == arm.proposal.OpeningQtyRaw {
			matched = true
			break
		}
	}
	ac, ok := armPrestate.custody[g.OwnerID]
	al, lotOK := armPrestate.lots[g.LotID]
	if !matched || !ok || !lotOK || ac.CustodyRef != native.CustodyRef || ac.Version != native.CustodyVersion || ac.CustodySHA256 != native.CustodySHA256 || al.Account != g.OwnerID || al.OriginOrderID != g.ParentOrderID || al.Side != g.PositionSide || al.Version != native.PositionVersion || al.QtyRaw != native.ProtectedQtyRaw {
		return z, fail
	}
	c, ok := current.custody[g.OwnerID]
	l, exists := current.lots[g.LotID]
	if !ok || c.CustodyRef != r.CurrentCustodyRef || c.Version != r.CurrentCustodyVersion || !slReadKeyDigestV1(r.CurrentCustodyDigest, c.CustodySHA256) || exists != (r.CurrentPositionVersion != nil) || exists && (l.Account != g.OwnerID || l.OriginOrderID != g.ParentOrderID || l.Side != g.PositionSide || l.Version != *r.CurrentPositionVersion || l.QtyRaw != r.CurrentPositionQty) {
		return z, fail
	}
	var term conditionalSLNativeTerminalV1
	if len(r.TerminalNativeOriginal) > 0 && !rnDecodeV1(r.TerminalNativeOriginal, &term, 16384) {
		return z, fail
	}
	return ConditionalSLVerifiedNativeReadV1{r, s, arm, term, current.checkpoint.ObservedUnix, s.ExpiresUnix, true}, nil
}
func slReadKeyDigestV1(raw []byte, d string) bool {
	return len(raw) == 32 && ownerModeDigestsV3(d) && hex.EncodeToString(raw) == d
}

// Actual independent ORIGINAL exit-party pins, not keys supplied by the
// native transcript, and independently authenticated native same-XID proof.
type ConditionalSLNativeTerminalPinV1 struct {
	Long, Short, Policy, Clearing, Match                             OwnerFeeSignerPinV1
	TerminalSHA256, CloseProofsSHA256, IndependentSameXIDProofSHA256 string
}

func verifySLExitProofsV1(raw, planRaw []byte, s ConditionalSLOriginalReadPinV1, p ConditionalSLNativeTerminalPinV1, originalCPRef, originalCPKeySHA string) bool {
	if len(raw) == 0 || len(raw) > 8192 || len(planRaw) == 0 || len(planRaw) > 16384 || !ownerModeIDsV3(originalCPRef) || !ownerModeDigestsV3(p.CloseProofsSHA256, originalCPKeySHA) {
		return false
	}
	raw, planRaw = bytes.Clone(raw), bytes.Clone(planRaw)
	if ownerModeDigestV3(raw) != p.CloseProofsSHA256 {
		return false
	}
	plan, e := DecodeAtomicV3ExitPlan(planRaw)
	if e != nil || !conditionalSLExitProofRowsV1(raw, plan) {
		return false
	}
	var rows []conditionalSLExitProofRowV1
	if !ownerModeDecodeV3(raw, &rows, 8192) {
		return false
	}
	refs := map[string]bool{s.OriginalRecoverySigner.Ref: true, s.CheckpointSigner.Ref: true, s.ReadApprovalSignerRef: true}
	keys := map[string]bool{ownerModeDigestV3(s.OriginalRecoverySigner.Key): true, ownerModeDigestV3(s.CheckpointSigner.Key): true, s.ReadApprovalKeySHA256: true}
	refs[originalCPRef], keys[originalCPKeySHA] = true, true
	for j, k := range []OwnerFeeSignerPinV1{p.Long, p.Short, p.Policy, p.Clearing, p.Match} {
		if len(k.Key) != 32 {
			return false
		}
		k.Key = bytes.Clone(k.Key)
		d := ownerModeDigestV3(k.Key)
		r := rows[j]
		if !feeSignerPinGoodV1(k) || refs[k.Ref] || keys[d] || r.SignerRef != k.Ref || r.KeySHA256 != d || !feeVerifyV1(k, "BITDX_FUTURES_V3_EXIT_V1/"+r.Role+"\n", planRaw, r.Signature) {
			return false
		}
		refs[k.Ref], keys[d] = true, true
	}
	return true
}

type ConditionalSLVerifiedTerminalOriginalV1 struct {
	read     ConditionalSLVerifiedNativeReadV1
	pending  VerifiedConditionalIntentV1
	original AtomicV3VerifiedExitRecovery
	sameXID  string
	expires  int64
	valid    bool
}

func (v ConditionalSLVerifiedTerminalOriginalV1) OriginalReceipt(now int64) ([]byte, bool) {
	if !v.valid || now < max(v.read.currentObserved, v.original.manifest.ObservedUnix) || now >= v.expires {
		return nil, false
	}
	return v.original.OriginalReceipt()
}

// Historical read-only original; no current group promotion or new intent.
func VerifyConditionalSLTerminalOriginalV1(v ConditionalSLVerifiedNativeReadV1, pending VerifiedConditionalIntentV1, original AtomicV3VerifiedExitRecovery, p ConditionalSLNativeTerminalPinV1, now int64) (ConditionalSLVerifiedTerminalOriginalV1, error) {
	var z ConditionalSLVerifiedTerminalOriginalV1
	fail := ErrOwnerModeInvalidV3
	status, ok := v.ReadStatus(now)
	r, s, t := v.raw, v.scope, v.terminal
	if !ok || status != "ORIGINAL_TERMINAL_EFFECT_READ" || !ownerModeDigestsV3(p.TerminalSHA256, p.CloseProofsSHA256, p.IndependentSameXIDProofSHA256) || p.TerminalSHA256 != ownerModeDigestV3(r.TerminalNativeOriginal) || !verifySLExitProofsV1(r.CloseProofsOriginal, r.ClosePlanOriginal, s, p, pending.originalCheckpointSignerRef, pending.originalCheckpointSignerSHA256) || !pending.arm.valid || !sameSLArmPinsV1(pending.arm.pins, v.arm.pins) || !bytes.Equal(pending.arm.raw, v.arm.raw) || !bytes.Equal(pending.raw, r.IntentOriginal) || pending.intent.Role != "SL" || pending.intent.MarkSHA256 != ownerModeDigestV3(r.MarkOriginal) {
		return z, fail
	}
	state, _ := json.Marshal(pending.state)
	if !bytes.Equal(state, r.StateOriginal) {
		return z, fail
	}
	m := original.manifest
	receipt, ok := original.OriginalReceipt()
	prov := original.provenance
	h := s.Head
	if !ok || !bytes.Equal(receipt, r.CloseReceiptOriginal) || prov.recoveryRef != s.OriginalRecoverySigner.Ref || prov.recoverySHA256 != ownerModeDigestV3(s.OriginalRecoverySigner.Key) || prov.checkpointRef != s.CheckpointSigner.Ref || prov.checkpointSHA256 != ownerModeDigestV3(s.CheckpointSigner.Key) || prov.leaseSHA256 != h.LeaseSHA256 || m.ObservedUnix > now || m.ExpiresUnix <= now || m.ReleaseRef != h.ReleaseRef || m.ReleaseEpoch != h.ReleaseEpoch || m.Symbol != h.Symbol || m.WriterID != h.WriterID || m.WriterGeneration != h.WriterGeneration || m.ActionRef != t.ActionRef || m.EffectID != t.EffectID || m.PlanSHA256 != t.ClosePlanSHA256 || m.OutcomeSHA256 != t.CloseReceiptSHA256 || m.PreSourceSequence != t.PreHead.SourceSequence || m.PreBookSequence != t.PreHead.BookSequence || m.PreSourceSHA256 != t.PreHead.SourceSHA256 || m.PreBookSHA256 != t.PreHead.BookSHA256 || m.PostSourceSequence != t.ActualPostSourceSequence || m.PostBookSequence != t.ActualPostBookSequence || m.PostSourceSHA256 != t.ActualPostSourceSHA256 || m.PostBookSHA256 != t.ActualPostBookSHA256 || m.CurrentCheckpointRef != h.CheckpointRef || m.CurrentSourceSequence != h.SourceSequence || m.CurrentBookSequence != h.BookSequence || m.CurrentSourceSHA256 != h.SourceSHA256 || m.CurrentBookSHA256 != h.BookSHA256 {
		return z, fail
	}
	// The generic original exit proves an outbox entry exists. This
	// conditional read also retains its exact original bytes; verify the
	// source roster contains their digest rather than merely the plan ID.
	var si ownerModeRecoverySourceImageV3
	if !ownerModeReadObjectV3(r.ClosePostSourceOriginal, &si, "version", "releaseRef", "releaseEpoch", "symbol", "writerId", "writerGeneration", "sourceSequence", "bookSequence", "bookSha256", "custody", "positions", "effects", "outcomes", "outbox") {
		return z, fail
	}
	seen := false
	for _, raw := range si.Outbox {
		var ev ownerModeRecoveryEventV3
		if !ownerModeReadObjectV3(raw, &ev, "planSha256", "eventSha256") {
			return z, fail
		}
		if ev.PlanSHA256 == m.PlanSHA256 {
			if seen || ev.EventSHA256 != t.OutboxSHA256 {
				return z, fail
			}
			seen = true
		}
	}
	if !seen {
		return z, fail
	}
	return ConditionalSLVerifiedTerminalOriginalV1{v, pending, original, p.IndependentSameXIDProofSHA256, min(v.currentExpiry, m.ExpiresUnix), true}, nil
}

// The separate current group signer must actually supply the independently
// authenticated original commit. No signing/reconstruction from native raw.
func VerifyConditionalSLCurrentCommitV1(v ConditionalSLVerifiedTerminalOriginalV1, post NativePlanVerifiedPrestateV1, groupRaw, groupSig []byte, p ConditionalProtectionCommitPinV1, now int64) ([]byte, error) {
	if !v.valid || now < max(v.read.currentObserved, v.original.manifest.ObservedUnix) || now >= v.expires || p.SameXIDProofSHA256 != v.sameXID || !conditionalStockCurrentV1(post, now) || conditionalHeadV1(post) != v.read.scope.Head || ownerModeDigestV3(slCheckpointBytesV1(post)) != v.read.scope.CheckpointManifestSHA256 || len(groupRaw) == 0 || len(groupRaw) > 8192 || len(groupSig) != 64 {
		return nil, ErrOwnerModeInvalidV3
	}
	groupRaw, groupSig = bytes.Clone(groupRaw), bytes.Clone(groupSig)
	var g ConditionalProtectionCommitV1
	if !ownerModeDecodeV3(groupRaw, &g, 8192) || g.NativeDecisionMS != v.read.terminal.NativeDecisionMS {
		return nil, ErrOwnerModeInvalidV3
	}
	return VerifyConditionalProtectionCommitV1(v.pending, v.read.raw.ClosePlanOriginal, v.original, post, groupRaw, groupSig, p, now)
}
