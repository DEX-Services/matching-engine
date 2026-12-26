package futuresv2wallet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// The native dual MATCH document has no established Go signing domain.
// These exact original/signature/key and independent-proof commitments
// must come from the already separately authenticated MATCH authority,
// not a caller-chosen hash or a locally generated proof. The five actual
// close-plan consent signatures are verified under the existing native
// V3 exit roles. No new signer, owner authority or native role is supplied.
type ConditionalDualPreparationPinV1 struct {
	Current                                                                ConditionalTPCurrentPinV1
	SLGroupRef, TPGroupRef                                                 string
	Long, Short, Policy, Clearing, Match                                   OwnerFeeSignerPinV1
	ClosePlanSHA256, CloseProofsSHA256                                     string
	MatchOriginalSHA256, MatchSignatureSHA256, IndependentMatchProofSHA256 string
	ApprovedUntilUnix                                                      int64
}

type ConditionalDualCurrentMemberV1 struct {
	Original                                                   VerifiedConditionalTPOriginalV1
	StateOriginal, StateSignature, MarkOriginal, MarkSignature []byte
}
type ConditionalDualPreparationInputV1 struct {
	SL, TP                                                                ConditionalDualCurrentMemberV1
	ClosePlanOriginal, CloseProofsOriginal, MatchOriginal, MatchSignature []byte
}

// This is exactly the existing stopped native execute function's nine
// arguments, not a receipt, dispatcher or preadmission authorization.
// LeaseDigest is a commitment only; no bearer credential is included.
type ConditionalDualNativeArgumentsV1 struct {
	SLIntentOriginal, TPIntentOriginal, ClosePlanOriginal, CloseProofsOriginal            []byte
	CheckpointSigner                                                                      string
	CheckpointKeyDigest, CheckpointManifestDigest, CheckpointSignatureDigest, LeaseDigest [32]byte
}
type VerifiedConditionalDualPreparationV1 struct {
	args                   ConditionalDualNativeArgumentsV1
	notBeforeMS, expiresMS int64
	valid                  bool
}

func (VerifiedConditionalDualPreparationV1) String() string {
	return "private scoped dual protective close preparation"
}
func (v VerifiedConditionalDualPreparationV1) GoString() string           { return v.String() }
func (VerifiedConditionalDualPreparationV1) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }

// No caller-selected historical clock can export fresh native arguments.
func (v VerifiedConditionalDualPreparationV1) NativeArguments() (ConditionalDualNativeArgumentsV1, bool) {
	return v.nativeArgumentsAt(time.Now().UTC().UnixMilli())
}
func (v VerifiedConditionalDualPreparationV1) nativeArgumentsAt(nowMS int64) (ConditionalDualNativeArgumentsV1, bool) {
	if !v.valid || nowMS < v.notBeforeMS || nowMS >= v.expiresMS {
		return ConditionalDualNativeArgumentsV1{}, false
	}
	x := v.args
	x.SLIntentOriginal, x.TPIntentOriginal, x.ClosePlanOriginal, x.CloseProofsOriginal = bytes.Clone(x.SLIntentOriginal), bytes.Clone(x.TPIntentOriginal), bytes.Clone(x.ClosePlanOriginal), bytes.Clone(x.CloseProofsOriginal)
	return x, true
}

func ownConditionalDualPreparationPinV1(p ConditionalDualPreparationPinV1, now int64) (ConditionalDualPreparationPinV1, bool) {
	var z ConditionalDualPreparationPinV1
	cp, ok := OwnConditionalTPCurrentPinV1(p.Current)
	if !ok || !ownerModeIDsV3(p.SLGroupRef, p.TPGroupRef) || p.SLGroupRef == p.TPGroupRef ||
		!ownerModeDigestsV3(p.ClosePlanSHA256, p.CloseProofsSHA256, p.MatchOriginalSHA256, p.MatchSignatureSHA256, p.IndependentMatchProofSHA256) ||
		now <= 0 || p.ApprovedUntilUnix <= now || p.ApprovedUntilUnix > cp.ExpiresUnix || p.ApprovedUntilUnix > 999999999999 {
		return z, false
	}
	refs, keys := map[string]bool{cp.Head.WriterID: true, cp.CombinedSignerRef: true}, map[string]bool{cp.CombinedSignerKeySHA256: true}
	for _, r := range []*OwnerFeeSignerPinV1{&p.Long, &p.Short, &p.Policy, &p.Clearing, &p.Match} {
		if len(r.Key) != 32 {
			return z, false
		}
		r.Key = bytes.Clone(r.Key)
		k := ownerModeDigestV3(r.Key)
		if !feeSignerPinGoodV1(*r) || refs[r.Ref] || keys[k] {
			return z, false
		}
		refs[r.Ref], keys[k] = true, true
	}
	p.Current = cp
	return p, true
}

// Every member must have its own actual independently reviewed current
// arm/native group original, at the same complete combined checkpoint.
// A proposed arm or older separately pinned group row is insufficient.
func dualPreparationMemberV1(current VerifiedConditionalTPCurrentV1, m ConditionalDualCurrentMemberV1, plan []byte, role string, match OwnerFeeSignerPinV1, nowMS int64) (VerifiedConditionalIntentV1, bool) {
	var z VerifiedConditionalIntentV1
	g := m.Original
	s, r := g.scope, g.raw
	now := nowMS / 1000
	if _, ok := g.ReadStatus(now); !ok || s.Current != current.scope || g.current.scope != current.scope ||
		g.current.base.pin.CheckpointSignerRef != current.base.pin.CheckpointSignerRef || !bytes.Equal(g.current.base.pin.CheckpointSigner, current.base.pin.CheckpointSigner) ||
		!bytes.Equal(r.CurrentBaseCheckpointOriginal, slCheckpointBytesV1(current.base)) || !r.CurrentLotPresent || r.CurrentActualLotVersion == nil ||
		r.CurrentTPState != "RESTING" || r.CurrentGroupLotVersion != *r.CurrentActualLotVersion || r.CurrentGroupLotRemaining != r.CurrentActualLotQty {
		return z, false
	}
	// Exact native per-member eight-role ref AND key separation: owner,
	// policy, group, mark, opening recovery, base CP, combined CP, MATCH.
	refs, keys := map[string]bool{current.scope.CombinedSignerRef: true}, map[string]bool{current.scope.CombinedSignerKeySHA256: true}
	for _, k := range []OwnerFeeSignerPinV1{s.OwnerSigner, s.PolicySigner, s.GroupSigner, s.MarkSigner, s.OriginalRecoverySigner, s.CurrentBaseSigner, match} {
		d := ownerModeDigestV3(k.Key)
		if !feeSignerPinGoodV1(k) || refs[k.Ref] || keys[d] {
			return z, false
		}
		refs[k.Ref], keys[d] = true, true
	}
	if refs[s.ReadApprovalSignerRef] || keys[s.ReadApprovalKeySHA256] {
		return z, false
	}
	i, e := PrepareConditionalProtectionIntentV1(current.base, g.arm, m.StateOriginal, m.StateSignature, m.MarkOriginal, m.MarkSignature, plan, role, nowMS)
	if e != nil {
		return z, false
	}
	st := i.state
	if st.GroupRef != s.GroupRef || st.TakeProfitOrderID != g.nativeArm.TakeProfitOrderID || st.StopLossOrderID != g.nativeArm.StopLossOrderID ||
		st.GroupVersion != r.CurrentGroupVersion || st.PositionVersion != r.CurrentGroupLotVersion || st.PositionQtyRaw != r.CurrentGroupLotRemaining ||
		st.ProtectedRemainingRaw != r.CurrentProtectedRemaining || st.TakeProfitState != r.CurrentTPState || st.StopLossState != r.CurrentSLState || st.WinnerRole != r.CurrentWinnerRole ||
		st.LotID != r.CurrentLotID || st.CustodyRef != r.CurrentCustodyRef || st.CustodyVersion != r.CurrentCustodyVersion || !slReadKeyDigestV1(r.CurrentCustodyDigest, st.CustodySHA256) {
		return z, false
	}
	return i, true
}

// This is the exact native SQL first-row + IOC remainder rule. No
// ordinary or protective order ahead is skipped, and a partial first
// candidate cannot erase another potentially marketable order.
func dualPreparationFirstMatchV1(rows []StockConditionalBookRowV1, tpID, slOwner, tpSide string, worst, requested int64) (StockConditionalBookRowV1, int64, bool) {
	first, q, ok := firstCombinedTPV1(rows, tpID, slOwner, tpSide, worst, requested)
	if !ok {
		return StockConditionalBookRowV1{}, 0, false
	}
	if requested > q {
		for _, row := range rows {
			if row.ID != first.ID && row.Side != tpSide && ((tpSide == "SHORT" && row.PriceRaw >= worst) || (tpSide == "LONG" && row.PriceRaw <= worst)) {
				return StockConditionalBookRowV1{}, 0, false
			}
		}
	}
	return first, q, true
}

// The combined and MATCH originals are already externally authenticated
// and pinned. Reuse the exact existing current Book and signed arm/state
// contracts; prove native first TP and both original close consents.
func PrepareConditionalDualProtectionV1(current VerifiedConditionalTPCurrentV1, p ConditionalDualPreparationPinV1, in ConditionalDualPreparationInputV1) (VerifiedConditionalDualPreparationV1, error) {
	return prepareConditionalDualProtectionAtV1(current, p, in, time.Now().UTC().UnixMilli())
}
func prepareConditionalDualProtectionAtV1(current VerifiedConditionalTPCurrentV1, p ConditionalDualPreparationPinV1, in ConditionalDualPreparationInputV1, nowMS int64) (VerifiedConditionalDualPreparationV1, error) {
	var z VerifiedConditionalDualPreparationV1
	fail := ErrConditionalDualProtectionOriginalV1
	now := nowMS / 1000
	p, owned := ownConditionalDualPreparationPinV1(p, now)
	rows, ok := current.CurrentRows(now)
	if !owned || !ok || current.scope != p.Current || len(in.ClosePlanOriginal) == 0 || len(in.ClosePlanOriginal) > 16384 || len(in.CloseProofsOriginal) == 0 || len(in.CloseProofsOriginal) > 8192 ||
		len(in.MatchOriginal) == 0 || len(in.MatchOriginal) > 8192 || len(in.MatchSignature) != 64 {
		return z, fail
	}
	in.ClosePlanOriginal, in.CloseProofsOriginal, in.MatchOriginal, in.MatchSignature = bytes.Clone(in.ClosePlanOriginal), bytes.Clone(in.CloseProofsOriginal), bytes.Clone(in.MatchOriginal), bytes.Clone(in.MatchSignature)
	for _, m := range []*ConditionalDualCurrentMemberV1{&in.SL, &in.TP} {
		if len(m.StateOriginal) == 0 || len(m.StateOriginal) > 8192 || len(m.StateSignature) != 64 || len(m.MarkOriginal) > 8192 || len(m.MarkSignature) > 64 {
			return z, fail
		}
		m.StateOriginal, m.StateSignature, m.MarkOriginal, m.MarkSignature = bytes.Clone(m.StateOriginal), bytes.Clone(m.StateSignature), bytes.Clone(m.MarkOriginal), bytes.Clone(m.MarkSignature)
	}
	if ownerModeDigestV3(in.ClosePlanOriginal) != p.ClosePlanSHA256 || ownerModeDigestV3(in.CloseProofsOriginal) != p.CloseProofsSHA256 ||
		ownerModeDigestV3(in.MatchOriginal) != p.MatchOriginalSHA256 || ownerModeDigestV3(in.MatchSignature) != p.MatchSignatureSHA256 {
		return z, fail
	}
	plan, e := DecodeAtomicV3ExitPlan(in.ClosePlanOriginal)
	if e != nil || plan.Second == nil || plan.Clearing == nil || plan.Kind == "CANCEL" || plan.ActionRef == plan.EffectID || p.ApprovedUntilUnix > plan.ExpiresUnix {
		return z, fail
	}
	sl, slOK := dualPreparationMemberV1(current, in.SL, in.ClosePlanOriginal, "SL", p.Match, nowMS)
	tp, tpOK := dualPreparationMemberV1(current, in.TP, in.ClosePlanOriginal, "TP", p.Match, nowMS)
	a, b := in.SL.Original, in.TP.Original
	sg, tg := sl.arm.grant, tp.arm.grant
	if !slOK || !tpOK || sl.intent.GroupRef != p.SLGroupRef || tp.intent.GroupRef != p.TPGroupRef || a.scope.ReadApprovalSHA256 == b.scope.ReadApprovalSHA256 ||
		sg.OwnerID == tg.OwnerID || sg.LotID == tg.LotID || sg.PositionSide == tg.PositionSide || sl.state.PositionQtyRaw != tp.state.PositionQtyRaw ||
		sl.intent.Role != "SL" || tp.intent.Role != "TP" || sl.intent.Head != tp.intent.Head || sl.intent.ActionRef != tp.intent.ActionRef || sl.intent.EffectID != tp.intent.EffectID ||
		sl.intent.ClosePlanSHA256 != p.ClosePlanSHA256 || tp.intent.ClosePlanSHA256 != p.ClosePlanSHA256 || sl.state.WinnerRole != "" || sl.state.StopLossState != "ARMED" ||
		(tp.state.WinnerRole != "" && tp.state.WinnerRole != "TP") || plan.MakerSide != tg.PositionSide || plan.PriceRaw != tg.TakeProfitRaw {
		return z, fail
	}
	// Base native checkpoint originals must be exact, independently signed
	// bytes, not a digest invented by the combined Book.
	ar, br := a.raw, b.raw
	if ar.CurrentBaseCheckpointSignerRef != br.CurrentBaseCheckpointSignerRef ||
		!bytes.Equal(ar.CurrentBaseCheckpointOriginal, br.CurrentBaseCheckpointOriginal) || !bytes.Equal(ar.CurrentBaseCheckpointSignature, br.CurrentBaseCheckpointSignature) ||
		!bytes.Equal(ar.CurrentBaseCheckpointKeyDigest, br.CurrentBaseCheckpointKeyDigest) ||
		!feeVerifyV1(a.scope.CurrentBaseSigner, nativeStockCheckpointDomainV1, ar.CurrentBaseCheckpointOriginal, ar.CurrentBaseCheckpointSignature) {
		return z, fail
	}
	proof := ConditionalSLNativeTerminalPinV1{Long: p.Long, Short: p.Short, Policy: p.Policy, Clearing: p.Clearing, Match: p.Match, CloseProofsSHA256: p.CloseProofsSHA256}
	for _, g := range []VerifiedConditionalTPOriginalV1{a, b} {
		gp := g.scope
		roles := ConditionalSLOriginalReadPinV1{OriginalRecoverySigner: gp.OriginalRecoverySigner, CheckpointSigner: gp.CurrentBaseSigner, ReadApprovalSignerRef: gp.ReadApprovalSignerRef, ReadApprovalKeySHA256: gp.ReadApprovalKeySHA256}
		if !verifySLExitProofsV1(in.CloseProofsOriginal, in.ClosePlanOriginal, roles, proof, current.base.pin.CheckpointSignerRef, ownerModeDigestV3(current.base.pin.CheckpointSigner)) {
			return z, fail
		}
	}
	var m dualNativeMatchV1
	if !rnDecodeV1(in.MatchOriginal, &m, 8192) || m.Version != 1 || m.Type != "ACTUAL_DUAL_PROTECTION_PAIRED_MATCH" ||
		m.CombinedCheckpointRef != current.scope.CombinedCheckpointRef || m.CombinedBookSHA256 != current.scope.CombinedBookSHA256 ||
		m.SLGroupRef != sl.intent.GroupRef || m.SLGroupVersion != sl.intent.GroupVersion || m.SLOrderID != sl.intent.WinningOrderID || m.SLLotID != sl.intent.LotID || m.SLLotVersion != sl.intent.PositionVersion ||
		m.TPGroupRef != tp.intent.GroupRef || m.TPGroupVersion != tp.intent.GroupVersion || m.TPOrderID != tp.intent.WinningOrderID || m.TPLotID != tp.intent.LotID || m.TPLotVersion != tp.intent.PositionVersion ||
		m.ClosePlanSHA256 != p.ClosePlanSHA256 || m.RequestedQtyRaw <= 0 || m.RequestedQtyRaw > sl.state.ProtectedRemainingRaw {
		return z, fail
	}
	first, q, found := dualPreparationFirstMatchV1(rows, tp.intent.WinningOrderID, sg.OwnerID, tg.PositionSide, sg.StopMarketWorstRaw, m.RequestedQtyRaw)
	actual := sl.state.PositionQtyRaw
	if plan.Kind == "PARTIAL_PAIRED_CLOSE" {
		actual = plan.CloseQtyRaw
	}
	if !found || q != actual || q != m.ActualQtyRaw || q != sl.intent.QtyRaw || q != tp.intent.QtyRaw || m.ActualPriceRaw != first.PriceRaw || first.PriceRaw != plan.PriceRaw ||
		first.OwnerID != tg.OwnerID || first.GroupRef != tp.intent.GroupRef || first.ID != tp.intent.WinningOrderID || first.LotID != tp.intent.LotID ||
		first.LotVersion != tp.intent.PositionVersion || first.OrderVersion != tp.intent.GroupVersion || first.RemainingRaw != tp.state.ProtectedRemainingRaw ||
		(plan.Kind == "WHOLE_PAIRED_CLOSE" && q != sl.state.PositionQtyRaw) || (plan.Kind == "PARTIAL_PAIRED_CLOSE" && q >= sl.state.PositionQtyRaw) {
		return z, fail
	}

	expiry := min(sl.intent.ExpiresMS, tp.intent.ExpiresMS, min(p.ApprovedUntilUnix, current.scope.ExpiresUnix, a.scope.ExpiresUnix, b.scope.ExpiresUnix)*1000)
	notBefore := max(sl.intent.NotBeforeMS, tp.intent.NotBeforeMS)
	if nowMS < notBefore || nowMS >= expiry {
		return z, fail
	}
	var lease [32]byte
	if n, e := hex.Decode(lease[:], []byte(current.scope.Head.LeaseSHA256)); e != nil || n != 32 {
		return z, fail
	}
	return VerifiedConditionalDualPreparationV1{ConditionalDualNativeArgumentsV1{bytes.Clone(sl.raw), bytes.Clone(tp.raw), in.ClosePlanOriginal, in.CloseProofsOriginal,
		current.base.pin.CheckpointSignerRef, sha256.Sum256(current.base.pin.CheckpointSigner), sha256.Sum256(ar.CurrentBaseCheckpointOriginal), sha256.Sum256(ar.CurrentBaseCheckpointSignature), lease}, notBefore, expiry, true}, nil
}
