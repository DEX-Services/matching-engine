package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"reflect"
)

// The separately authenticated original group read and independently
// admitted positive roster proof are both required; no signing domain is
// manufactured from the externally controlled approval byte digest.
type ConditionalSLIntentRosterReviewPinV1 struct {
	Scope                                                ConditionalSLIntentRosterPinV1
	Group                                                ConditionalSLNativeReadPinV1
	OriginalReadSHA256, IndependentRosterReadProofSHA256 string
}
type SLIntentReviewEntryV1 struct {
	IntentSHA256, ActionRef, EffectID, ClosePlanSHA256, Status string
	ExpiresMS                                                  int64
}
type SLIntentRosterReviewV1 struct {
	Entries                                             []SLIntentReviewEntryV1
	PositiveOnly, AbsenceProven, StateSigningAuthorized bool
}
type VerifiedConditionalSLIntentRosterV1 struct {
	group   ConditionalSLVerifiedNativeReadV1
	roster  SLIntentNativeRosterV1
	scope   ConditionalSLIntentRosterPinV1
	entries []SLIntentReviewEntryV1
	valid   bool
}

func (v VerifiedConditionalSLIntentRosterV1) Review(now int64) (SLIntentRosterReviewV1, bool) {
	if !v.valid || now >= v.scope.ExpiresUnix {
		return SLIntentRosterReviewV1{}, false
	}
	if _, ok := v.group.ReadStatus(now); !ok {
		return SLIntentRosterReviewV1{}, false
	}
	return SLIntentRosterReviewV1{Entries: append([]SLIntentReviewEntryV1{}, v.entries...), PositiveOnly: true}, true
}

// The nested actual group is independently revalidated against its
// retained exact arm/opening/current state. Inventory summaries are only
// positive evidence. All unresolved rows persist, even after expiry;
// raw consumed history is not a signed group terminal determination.
func VerifyConditionalSLIntentRosterV1(raw []byte, p ConditionalSLIntentRosterReviewPinV1, current, armPrestate NativePlanVerifiedPrestateV1, arm VerifiedConditionalArmV1, opening OwnerModeVerifiedRecoveryV3, openingPlan []byte, now int64) (VerifiedConditionalSLIntentRosterV1, error) {
	var z VerifiedConditionalSLIntentRosterV1
	fail := ErrConditionalSLIntentRosterV1
	s, ok := OwnConditionalSLIntentRosterPinV1(p.Scope)
	gp, gok := OwnConditionalSLOriginalReadPinV1(p.Group.Scope)
	if !ok || !gok || !reflect.DeepEqual(s.Group, gp) || len(raw) == 0 || len(raw) > ConditionalSLIntentRosterMaxV1 || !ownerModeDigestsV3(p.OriginalReadSHA256, p.IndependentRosterReadProofSHA256) || now >= s.ExpiresUnix {
		return z, fail
	}
	raw = bytes.Clone(raw)
	if ownerModeDigestV3(raw) != p.OriginalReadSHA256 {
		return z, fail
	}
	r, v, e := DecodeConditionalSLIntentRosterReadbackV1(raw, s, now)
	if e != nil {
		return z, fail
	}
	p.Group.Scope = gp
	group, e := VerifyConditionalSLNativeReadV1(r.GroupOriginal, p.Group, current, armPrestate, arm, opening, openingPlan, now)
	if e != nil {
		return z, fail
	}
	entries := make([]SLIntentReviewEntryV1, 0, len(v.Intents))
	for _, c := range v.Intents {
		var i ConditionalProtectionIntentV1
		if !ownerModeDecodeV3(c.IntentOriginal, &i, 8192) || !slHeadMonotonicV1(arm.proposal.Head, i.Head) || !slHeadMonotonicV1(i.Head, gp.Head) {
			return z, fail
		}
		status := "ADMITTED_UNRESOLVED_HOLD"
		if c.Consumption != nil {
			status = "CONSUMED_NATIVE_ORIGINAL_READ"
		}
		entries = append(entries, SLIntentReviewEntryV1{c.IntentSHA256, c.ActionRef, c.EffectID, c.ClosePlanSHA256, status, i.ExpiresMS})
	}
	return VerifiedConditionalSLIntentRosterV1{group, v, s, entries, true}, nil
}

// Own every independently configured original exit key before comparing
// aliases or using the same proof for candidate and consumed checks.
func ownSLRosterExitProofsV1(p ConditionalSLNativeTerminalPinV1) (ConditionalSLNativeTerminalPinV1, bool) {
	for _, k := range []*OwnerFeeSignerPinV1{&p.Long, &p.Short, &p.Policy, &p.Clearing, &p.Match} {
		if len(k.Key) != 32 {
			return ConditionalSLNativeTerminalPinV1{}, false
		}
		k.Key = bytes.Clone(k.Key)
	}
	return p, true
}

// An independently retained exact admission and original five exit-party
// keys may correlate one positive historical row. It returns only its
// held/read-only summary; there is no new executable intent or expiry extension.
func VerifyConditionalSLRosterCandidateV1(v VerifiedConditionalSLIntentRosterV1, pending VerifiedConditionalIntentV1, proof ConditionalSLNativeTerminalPinV1, now int64) (SLIntentReviewEntryV1, error) {
	var z SLIntentReviewEntryV1
	proof, owned := ownSLRosterExitProofsV1(proof)
	fail := ErrConditionalSLIntentRosterV1
	if _, ok := v.Review(now); !owned || !ok || !pending.arm.valid || !sameSLArmPinsV1(pending.arm.pins, v.group.arm.pins) || !bytes.Equal(pending.arm.raw, v.group.arm.raw) || len(pending.raw) == 0 || pending.intent.Role != "SL" || !ownerModeDigestsV3(proof.CloseProofsSHA256) {
		return z, fail
	}
	state, _ := json.Marshal(pending.state)
	for j, c := range v.roster.Intents {
		if c.IntentSHA256 != ownerModeDigestV3(pending.raw) {
			continue
		}
		if !bytes.Equal(c.IntentOriginal, pending.raw) || !bytes.Equal(c.StateOriginal, state) || c.ClosePlanSHA256 != pending.intent.ClosePlanSHA256 || ownerModeDigestV3(c.MarkOriginal) != pending.intent.MarkSHA256 || !verifySLExitProofsV1(c.CloseProofsOriginal, c.ClosePlanOriginal, v.scope.Group, proof, pending.originalCheckpointSignerRef, pending.originalCheckpointSignerSHA256) {
			return z, fail
		}
		// Separate roster approval is also independent of actual exit parties.
		for _, k := range []OwnerFeeSignerPinV1{proof.Long, proof.Short, proof.Policy, proof.Clearing, proof.Match} {
			if k.Ref == v.scope.RosterSignerRef || ownerModeDigestV3(k.Key) == v.scope.RosterKeySHA256 {
				return z, fail
			}
		}
		return v.entries[j], nil
	}
	return z, fail
}

// The one actual consumed original is reconciled only through the existing
// original signed receipt/same-XID verifier. No resolution for other
// unresolved rows and never a proof of no pending or authority to re-arm.
func VerifyConditionalSLRosterConsumedOriginalV1(v VerifiedConditionalSLIntentRosterV1, pending VerifiedConditionalIntentV1, original AtomicV3VerifiedExitRecovery, proof ConditionalSLNativeTerminalPinV1, now int64) (ConditionalSLVerifiedTerminalOriginalV1, error) {
	var z ConditionalSLVerifiedTerminalOriginalV1
	proof, owned := ownSLRosterExitProofsV1(proof)
	if !owned {
		return z, ErrConditionalSLIntentRosterV1
	}
	entry, e := VerifyConditionalSLRosterCandidateV1(v, pending, proof, now)
	if e != nil || entry.Status != "CONSUMED_NATIVE_ORIGINAL_READ" {
		return z, ErrConditionalSLIntentRosterV1
	}
	return VerifyConditionalSLTerminalOriginalV1(v.group, pending, original, proof, now)
}
