package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

type dualSyntheticOwnArmV1 struct {
	arm                        VerifiedConditionalArmV1
	proof                      VerifiedConditionalTPOriginalV1
	n                          tpNativeArmV1
	row                        StockConditionalBookRowV1
	p                          ConditionalTPOriginalPinV1
	grant, ownerSig, policySig []byte
}

func dualFixtureDigestV1(t *testing.T, d string) []byte {
	t.Helper()
	b, e := hex.DecodeString(d)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func dualSyntheticArmV1(t *testing.T, f recoveryFixtureV3, op OwnerModePlanV3, out OwnerModeOutcomeV3, opening OwnerModeVerifiedRecoveryV3, base NativePlanVerifiedPrestateV1, side string, pre VerifiedConditionalTPCurrentV1, preRaw ConditionalTPCurrentReadbackV1, prior []StockConditionalBookRowV1, ownerKey, groupKey, markKey, readKey byte, at, seq int64, afterRef string) (dualSyntheticOwnArmV1, VerifiedConditionalTPCurrentV1, ConditionalTPCurrentReadbackV1) {
	t.Helper()
	owner, parent, policy, pd := op.Intent.OwnerID, op.Intent.OrderID, op.Intent.PolicyRef, op.Intent.PolicySHA256
	tp, sl, worst := int64(11000000000), int64(9000000000), int64(8000000000)
	if side == "SHORT" {
		owner, parent, policy, pd = op.Fills[0].MakerOwnerID, op.Fills[0].MakerOrderID, "maker-policy", op.Fills[0].MakerPolicySHA256
		tp, sl, worst = 9000000000, 11000000000, 12000000000
	}
	pin := ConditionalProtectionPinsV1{Owner: protectPinV1(ownerKey, "owner-"+side), Policy: protectPinV1(2, "conditional-policy"), Group: protectPinV1(groupKey, "group-"+side), Mark: protectPinV1(markKey, "mark-"+side), OwnerID: owner, OriginalRecoveryRef: f.pin.RecoverySignerRef, OriginalRecoveryKeySHA256: ownerModeDigestV3(f.pin.RecoverySigner), EntryReferenceSHA256: modeFixtureHashV3("c")}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: op.Intent.ReleaseRef, ReleaseEpoch: op.Intent.ReleaseEpoch, Symbol: op.Intent.Symbol, OwnerID: owner, ParentOrderID: parent, TradeID: op.Fills[0].TradeID, LotID: op.Fills[0].TradeID + ":" + side, PositionSide: side, OpeningPlanSHA256: f.r.PlanSHA256, OpeningOutcomeSHA256: f.r.OutcomeSHA256, OpeningReceiptSHA256: out.Fills[0].ReceiptSHA256, EntryReferenceRaw: 10000000000, EntryReferenceSHA256: pin.EntryReferenceSHA256, TakeProfitRaw: tp, StopLossRaw: sl, StopMarketWorstRaw: worst, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: policy, PolicySHA256: pd, ObservedUnix: 110, ExpiresUnix: 125}
	gr, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	os, ps := protectSignV1(ownerKey, ConditionalProtectionArmDomainV1+"owner\n", gr), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", gr)
	arm, e := VerifyConditionalProtectionArmV1(base, opening, f.plan, gr, os, ps, pin, 115)
	if e != nil {
		t.Fatal(e)
	}
	h := conditionalHeadV1(base)
	l, c := base.lots[g.LotID], base.custody[g.OwnerID]
	sha := ownerModeDigestV3(arm.raw)
	n := tpNativeArmV1{Version: 1, Kind: "STOCK_COMBINED_TP_ARM", ArmSHA256: sha, GroupRef: arm.proposal.GroupRef, GroupVersion: 1, TakeProfitOrderID: "native-tp-" + sha, TakeProfitState: "RESTING", StopLossOrderID: "native-sl-" + sha, StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: l.Version, ProtectedQtyRaw: l.QtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, OpeningEffectID: op.Fills[0].Effect.EffectID, OpeningReceiptSHA256: g.OpeningReceiptSHA256, Head: h, CombinedCheckpointRef: pre.scope.CombinedCheckpointRef, CombinedPreSHA256: pre.scope.CombinedBookSHA256, ConditionalSequenceAfter: seq, CreatedNS: at * 1000000000, NativeTxID: strconv.FormatInt(at, 10)}
	row := StockConditionalBookRowV1{Kind: "REDUCE_ONLY_PROTECTION", ID: n.TakeProfitOrderID, OwnerID: g.OwnerID, Side: arm.proposal.ReduceSide, PriceRaw: tp, RemainingRaw: l.QtyRaw, CreatedNS: n.CreatedNS, OrderVersion: 1, GroupRef: n.GroupRef, LotID: g.LotID, LotVersion: l.Version, RiskReducing: true}
	after, afterRaw := tpOriginalCurrentFixtureV1(t, base, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), afterRef, seq, 125, 115, append(append([]StockConditionalBookRowV1{}, prior...), row))
	p := ConditionalTPOriginalPinV1{Current: after.scope, GroupRef: n.GroupRef, OwnerID: g.OwnerID, LotID: g.LotID, ArmSHA256: sha, EntryReferenceSHA256: g.EntryReferenceSHA256, OwnerSigner: pin.Owner, PolicySigner: pin.Policy, GroupSigner: pin.Group, MarkSigner: pin.Mark, OriginalRecoverySigner: OwnerFeeSignerPinV1{Ref: f.pin.RecoverySignerRef, Key: f.pin.RecoverySigner}, CurrentBaseSigner: OwnerFeeSignerPinV1{Ref: base.pin.CheckpointSignerRef, Key: base.pin.CheckpointSigner}, ReadApprovalSignerRef: "read-" + side, ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(readKey, "read").Key), ExpiresUnix: 124}
	dig := func(x string) []byte { return dualFixtureDigestV1(t, x) }
	_, _, om, osig := f.sealed(t, nil)
	version := l.Version
	r := ConditionalTPOriginalReadbackV1{ArmOriginal: arm.raw, GrantOriginal: gr, OwnerSignerRef: pin.Owner.Ref, OwnerKeyDigest: dig(ownerModeDigestV3(pin.Owner.Key)), OwnerSignature: os, PolicySignerRef: pin.Policy.Ref, PolicyKeyDigest: dig(ownerModeDigestV3(pin.Policy.Key)), PolicySignature: ps, GroupSignerRef: pin.Group.Ref, GroupKeyDigest: dig(ownerModeDigestV3(pin.Group.Key)), MarkSignerRef: pin.Mark.Ref, MarkKeyDigest: dig(ownerModeDigestV3(pin.Mark.Key)), OpeningRecoveryOriginal: om, RecoverySignerRef: p.OriginalRecoverySigner.Ref, RecoveryKeyDigest: dig(ownerModeDigestV3(p.OriginalRecoverySigner.Key)), RecoverySignature: osig, EntryReferenceProofDigest: dig(g.EntryReferenceSHA256), GroupArmOriginal: recoveryJSONV3(t, n), ArmCombinedPre: preRaw.CombinedBookOriginal, ArmCombinedPost: afterRaw.CombinedBookOriginal, ArmCombinedCheckpointOriginal: preRaw.CombinedCheckpointOriginal, ArmCombinedCheckpointSignerRef: preRaw.CombinedCheckpointSignerRef, ArmCombinedCheckpointKeyDigest: preRaw.CombinedCheckpointKeyDigest, ArmCombinedCheckpointSignature: preRaw.CombinedCheckpointSignature, CurrentCombinedCheckpointOriginal: afterRaw.CombinedCheckpointOriginal, CurrentCombinedCheckpointSignerRef: afterRaw.CombinedCheckpointSignerRef, CurrentCombinedCheckpointKeyDigest: afterRaw.CombinedCheckpointKeyDigest, CurrentCombinedCheckpointSignature: afterRaw.CombinedCheckpointSignature, CurrentBaseCheckpointOriginal: slCheckpointBytesV1(base), CurrentBaseCheckpointSignerRef: p.CurrentBaseSigner.Ref, CurrentBaseCheckpointKeyDigest: dig(ownerModeDigestV3(p.CurrentBaseSigner.Key)), CurrentBaseCheckpointSignature: protectSignV1(8, nativeStockCheckpointDomainV1, slCheckpointBytesV1(base)), CurrentGroupVersion: 1, CurrentGroupLotVersion: l.Version, CurrentGroupLotRemaining: l.QtyRaw, CurrentProtectedRemaining: l.QtyRaw, CurrentTPState: "RESTING", CurrentSLState: "ARMED", CurrentLotID: g.LotID, CurrentLotPresent: true, CurrentActualLotVersion: &version, CurrentActualLotQty: l.QtyRaw, CurrentCustodyRef: c.CustodyRef, CurrentCustodyVersion: c.Version, CurrentCustodyDigest: dig(c.CustodySHA256)}
	p.CurrentBaseManifestSHA256 = ownerModeDigestV3(r.CurrentBaseCheckpointOriginal)
	ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", p.ExpiresUnix}
	r.CurrentGroupReadApprovalOriginal = recoveryJSONV3(t, ra)
	r.CurrentGroupReadSignerRef = p.ReadApprovalSignerRef
	r.CurrentGroupReadKeyDigest = dig(p.ReadApprovalKeySHA256)
	r.CurrentGroupReadSignature = bytes.Repeat([]byte{readKey}, 64)
	p.ReadApprovalSHA256 = ownerModeDigestV3(r.CurrentGroupReadApprovalOriginal)
	p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.CurrentGroupReadSignature)
	raw, e := EncodeConditionalTPOriginalReadbackV1(r, p, 115)
	if e != nil {
		t.Fatal("native arm raw", side, e)
	}
	proof, e := VerifyConditionalTPOriginalV1(raw, ConditionalTPOriginalReviewPinV1{p, ownerModeDigestV3(raw), rnTestHash("independent arm read " + side)}, after, pre, arm, opening, f.plan, 115)
	if e != nil {
		t.Fatal("native arm independently verified", side, e)
	}
	return dualSyntheticOwnArmV1{arm, proof, n, row, p, gr, os, ps}, after, afterRaw
}

func TestConditionalDualVerifiedOwnPairAndCommitsV1(t *testing.T) {
	f, op, out, source := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	base := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	h := conditionalHeadV1(base)
	book, src := mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	pre, preRaw := tpOriginalCurrentFixtureV1(t, base, book, src, "dual-before-first", 1, 125, 112, []StockConditionalBookRowV1{})
	sl, slAfter, slAfterRaw := dualSyntheticArmV1(t, f, op, out, opening, base, "LONG", pre, preRaw, []StockConditionalBookRowV1{}, 1, 3, 4, 20, 112, 2, "dual-after-sl")
	tp, actionBefore, actionBeforeRaw := dualSyntheticArmV1(t, f, op, out, opening, base, "SHORT", slAfter, slAfterRaw, []StockConditionalBookRowV1{sl.row}, 5, 6, 7, 21, 113, 3, "dual-before-action")
	mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: sl.arm.pins.Mark.Ref, Head: h, FrameSHA256: modeFixtureHashV3("f"), PriceRaw: sl.arm.grant.StopLossRaw, SourceMS: 114000, ObservedMS: 114500, ExpiresMS: 118000}
	mr := recoveryJSONV3(t, mark)
	ms := protectSignV1(4, ConditionalProtectionMarkDomainV1, mr)
	leg := func(g ConditionalProtectionArmGrantV1, limit int64) AtomicV3ExitLeg {
		l := base.lots[g.LotID]
		c := base.custody[g.OwnerID]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: g.PositionSide, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: g.PolicyRef, PolicySHA256: g.PolicySHA256, InstructionRef: "close-" + g.PositionSide, LimitRaw: limit}
	}
	a, b := leg(sl.arm.grant, sl.arm.grant.StopMarketWorstRaw), leg(tp.arm.grant, tp.arm.grant.TakeProfitRaw)
	pool := base.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-dual-native", EffectID: "exit-dual-native-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: tp.arm.grant.TakeProfitRaw, MakerSide: "SHORT", TradeID: "dual-close-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	pr, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	prepare := func(x dualSyntheticOwnArmV1, role string, key byte, markRaw, markSig []byte) (VerifiedConditionalIntentV1, []byte, []byte) {
		g, n := x.arm.grant, x.n
		c := base.custody[g.OwnerID]
		s := ConditionalProtectionStateV1{Version: 1, SignerRef: x.arm.pins.Group.Ref, ArmSHA256: n.ArmSHA256, GroupRef: n.GroupRef, GroupVersion: 1, TakeProfitOrderID: n.TakeProfitOrderID, StopLossOrderID: n.StopLossOrderID, TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: n.PositionVersion, PositionQtyRaw: n.ProtectedQtyRaw, ProtectedRemainingRaw: n.ProtectedQtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, Head: h, ObservedUnix: 114, ExpiresUnix: 125}
		sr := recoveryJSONV3(t, s)
		ss := protectSignV1(key, ConditionalProtectionStateDomainV1, sr)
		pending, e := PrepareConditionalProtectionIntentV1(base, x.arm, sr, ss, markRaw, markSig, pr, role, 115000)
		if e != nil {
			t.Fatal("actual prior intent", role, e)
		}
		return pending, sr, ss
	}
	sp, ssr, sss := prepare(sl, "SL", 3, mr, ms)
	tpp, tsr, tss := prepare(tp, "TP", 6, nil, nil)
	match := dualNativeMatchV1{Version: 1, Type: "ACTUAL_DUAL_PROTECTION_PAIRED_MATCH", CombinedCheckpointRef: actionBefore.scope.CombinedCheckpointRef, CombinedBookSHA256: actionBefore.scope.CombinedBookSHA256, SLGroupRef: sl.n.GroupRef, SLGroupVersion: 1, SLOrderID: sl.n.StopLossOrderID, SLLotID: a.LotID, SLLotVersion: a.Version, TPGroupRef: tp.n.GroupRef, TPGroupVersion: 1, TPOrderID: tp.n.TakeProfitOrderID, TPLotID: b.LotID, TPLotVersion: b.Version, RequestedQtyRaw: 100000000, ActualQtyRaw: 100000000, ActualPriceRaw: plan.PriceRaw, ClosePlanSHA256: ownerModeDigestV3(pr)}
	matchRaw := recoveryJSONV3(t, match)
	aa, bb, slice, ok := atomicV3ExitAllocatedLegs(plan)
	if !ok {
		t.Fatal("allocation")
	}
	lp, shp, principal, surplus, ok := atomicV3WholeCloseMath(plan)
	if !ok {
		t.Fatal("math")
	}
	rec := AtomicV3ExitReceipt{Version: 3, Kind: plan.Kind, ActionRef: plan.ActionRef, EffectID: plan.EffectID, PlanSHA256: ownerModeDigestV3(pr), Status: "COMMITTED", WriterGeneration: h.WriterGeneration, DecisionUnix: 115, QtyRaw: plan.CloseQtyRaw, LongLotID: a.LotID, ShortLotID: b.LotID, TradeID: plan.TradeID, LongPnLRaw: lp, ShortPnLRaw: shp, LongHeldReleased: aa.RiskRaw + aa.FeeRaw, ShortHeldReleased: bb.RiskRaw + bb.FeeRaw, PoolPrincipalAfter: principal, PoolSurplusAfter: surplus, PoolVersionAfter: pool.Version + 1, Slice: slice}
	recRaw := recoveryJSONV3(t, rec)
	recSHA := ownerModeDigestV3(recRaw)
	ev := recoveryJSONV3(t, conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "approved-fixture-destination", PlanSHA256: rec.PlanSHA256, OutcomeSHA256: recSHA, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration})
	for j, x := range source.Positions {
		var l ownerModeRecoveryLotV3
		_ = json.Unmarshal(x, &l)
		s := slice.Long
		if l.Side == "SHORT" {
			s = slice.Short
		}
		l.Version = s.LotVersionAfter
		l.QtyRaw = s.QuantityAfter
		l.EntryNotionalRaw = json.Number(strconv.FormatInt(s.BasisAfter, 10))
		l.RiskRaw = s.RiskAfter
		l.FeeRaw = s.FeeAfter
		source.Positions[j] = recoveryJSONV3(t, l)
	}
	for j, x := range source.Custody {
		var c ownerModeRecoveryCustodyV3
		_ = json.Unmarshal(x, &c)
		c.Version++
		c.CustodySHA256 = ownerModeDigestV3([]byte(c.OwnerID + "after"))
		source.Custody[j] = recoveryJSONV3(t, c)
	}
	source.SourceSequence++
	source.Effects = append(source.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{plan.EffectID, rec.PlanSHA256, recSHA}))
	source.Outcomes = append(source.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{rec.PlanSHA256, recSHA}))
	source.Outbox = append(source.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{rec.PlanSHA256, ownerModeDigestV3(ev)}))
	psr := recoveryJSONV3(t, source)
	sh := ownerModeDigestV3(psr)
	er := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, PlanSHA256: rec.PlanSHA256, OutcomeSHA256: recSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(recRaw), PreSourceSequence: h.SourceSequence, PreBookSequence: h.BookSequence, PreSourceSHA256: h.SourceSHA256, PreBookSHA256: h.BookSHA256, PostSourceSequence: source.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, PostSourceBytes: base64.StdEncoding.EncodeToString(psr), PostBookBytes: base64.StdEncoding.EncodeToString(book), CurrentSourceSequence: source.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256}
	now := time.Now().UTC().Unix()
	np := base.pin
	np.CheckpointRef = "dual-post-checkpoint"
	np.SourceSequence = er.CurrentSourceSequence
	np.BookSequence = er.CurrentBookSequence
	np.SourceSHA256 = er.CurrentSourceSHA256
	np.BookSHA256 = er.CurrentBookSHA256
	np.ExpiresUnix = now + 60
	cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: np.CheckpointRef, ReleaseRef: np.ReleaseRef, ReleaseEpoch: np.ReleaseEpoch, Symbol: np.Symbol, WriterID: np.WriterID, WriterGeneration: np.WriterGeneration, SourceSequence: np.SourceSequence, BookSequence: np.BookSequence, SourceSHA256: np.SourceSHA256, BookSHA256: np.BookSHA256, ObservedUnix: now - 1, ExpiresUnix: now + 60}
	cpRaw := recoveryJSONV3(t, cp)
	currentBaseRaw := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: np.ReleaseRef, ReleaseEpoch: np.ReleaseEpoch, Symbol: np.Symbol, WriterID: np.WriterID, WriterGeneration: np.WriterGeneration, SourceSequence: np.SourceSequence, BookSequence: np.BookSequence, SourceSHA256: np.SourceSHA256, BookSHA256: np.BookSHA256, SourceBytes: er.PostSourceBytes, BookBytes: er.PostBookBytes})
	pb, e := VerifyNativePlanPrestateV1(np, currentBaseRaw, cpRaw, protectSignV1(8, nativeStockCheckpointDomainV1, cpRaw), now)
	if e != nil {
		t.Fatal("fresh independent current base", e)
	}
	postRow := tp.row
	postRow.OrderVersion++
	postRow.LotVersion = slice.Short.LotVersionAfter
	postRow.RemainingRaw = slice.Short.QuantityAfter
	post, postRaw := tpOriginalCurrentFixtureV1(t, pb, book, psr, "dual-post-combined", 4, now+50, now, []StockConditionalBookRowV1{postRow})
	rp := f.pin
	rp.CurrentCheckpointRef = pb.pin.CheckpointRef
	rp.CurrentSourceSequence = er.CurrentSourceSequence
	rp.CurrentBookSequence = er.CurrentBookSequence
	rp.CurrentSourceSHA256 = sh
	rp.CurrentBookSHA256 = h.BookSHA256
	rp.ExpiresUnix = now + 60
	rr := recoveryJSONV3(t, er)
	manifest := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: rp.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: rp.CurrentCheckpointRef, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Kind: plan.Kind, PlanSHA256: er.PlanSHA256, OutcomeSHA256: recSHA, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: er.PreSourceSequence, PreBookSequence: er.PreBookSequence, PreSourceSHA256: er.PreSourceSHA256, PreBookSHA256: er.PreBookSHA256, PostSourceSequence: er.PostSourceSequence, PostBookSequence: er.PostBookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, CurrentSourceSequence: er.CurrentSourceSequence, CurrentBookSequence: er.CurrentBookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256, ObservedUnix: now - 1, ExpiresUnix: now + 50}
	mf := recoveryJSONV3(t, manifest)
	original, e := VerifyAtomicV3ExitRecovery(rp, pr, rr, mf, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mf...)), now)
	if e != nil {
		t.Fatal(e)
	}
	pp := ConditionalDualPairReviewPinV1{Long: protectPinV1(14, "exit-long"), Short: protectPinV1(15, "exit-short"), Policy: protectPinV1(16, "exit-policy"), Clearing: protectPinV1(17, "exit-clearing"), Match: protectPinV1(18, "exit-match"), IndependentCommonSameXIDProofSHA256: rnTestHash("actual independent common same xid"), IndependentMatchProofSHA256: rnTestHash("independent original match signature proof")}
	prRows := []conditionalSLExitProofRowV1{}
	for j, k := range []OwnerFeeSignerPinV1{pp.Long, pp.Short, pp.Policy, pp.Clearing, pp.Match} {
		role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
		owner := []string{a.OwnerID, b.OwnerID, "", pool.OwnerID, ""}[j]
		prRows = append(prRows, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", pr)})
	}
	proofs := recoveryJSONV3(t, prRows)
	matchSig := bytes.Repeat([]byte{42}, 64)
	createLeg := func(x dualSyntheticOwnArmV1, pending VerifiedConditionalIntentV1, role string, remain int64) (dualNativeLegV1, []byte) {
		i := pending.intent
		l := pb.lots[x.n.LotID]
		tpState, slState, otherRole, before, sibling := "RESTING", "CANCELED", "SL", "ARMED", x.n.StopLossOrderID
		if role == "SL" {
			tpState, slState, otherRole, before, sibling = "CANCELED", "TERMINAL", "TP", "RESTING", x.n.TakeProfitOrderID
		}
		sib := recoveryJSONV3(t, dualNativeSiblingV1{1, "ACTUAL_DUAL_PROTECTION_OCO_CANCEL", x.n.GroupRef, 1, 2, sibling, otherRole, before, "CANCELED", recSHA, "58"})
		return dualNativeLegV1{Version: 1, Kind: "STOCK_COMBINED_DUAL_PROTECTION_LEG", ArmSHA256: x.n.ArmSHA256, StateSHA256: i.StateSHA256, IntentSHA256: ownerModeDigestV3(pending.raw), GroupRef: x.n.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: role, WinningOrderID: i.WinningOrderID, CanceledSiblingID: sibling, SiblingCancelReceiptSHA256: ownerModeDigestV3(sib), ClosePlanSHA256: rec.PlanSHA256, CloseReceiptSHA256: recSHA, ActionRef: plan.ActionRef, EffectID: plan.EffectID, NativeDecisionMS: 115000, ClosedQtyRaw: rec.QtyRaw, PositionQtyAfterRaw: l.QtyRaw, ProtectedRemainingRaw: remain, TakeProfitStateAfter: tpState, StopLossStateAfter: slState, PreHead: h, ActualPostSourceSequence: er.PostSourceSequence, ActualPostBookSequence: er.PostBookSequence, ActualPostSourceSHA256: sh, ActualPostBookSHA256: h.BookSHA256, OutboxSHA256: ownerModeDigestV3(ev), NativeTxID: "58"}, sib
	}
	slLeg, slSib := createLeg(sl, sp, "SL", 0)
	tpLeg, tpSib := createLeg(tp, tpp, "TP", slice.Short.QuantityAfter)
	slLegRaw, tpLegRaw := recoveryJSONV3(t, slLeg), recoveryJSONV3(t, tpLeg)
	hd := dualNativeHeaderV1{Version: 1, Kind: "STOCK_COMBINED_DUAL_PROTECTION_PAIRED", ActionRef: plan.ActionRef, EffectID: plan.EffectID, ClosePlanSHA256: rec.PlanSHA256, CloseReceiptSHA256: recSHA, MatchProofSHA256: ownerModeDigestV3(matchRaw), ActualQtyRaw: rec.QtyRaw, NativeDecisionMS: 115000, SLGroupRef: sl.n.GroupRef, TPGroupRef: tp.n.GroupRef, SLOriginalSHA256: ownerModeDigestV3(slLegRaw), TPOriginalSHA256: ownerModeDigestV3(tpLegRaw), CombinedCheckpointRef: actionBefore.scope.CombinedCheckpointRef, ConditionalSequenceBefore: 3, ConditionalSequenceAfter: 4, CombinedPreSHA256: actionBefore.scope.CombinedBookSHA256, CombinedPostSHA256: post.scope.CombinedBookSHA256, ActualPostSourceSHA256: sh, ActualPostBookSHA256: h.BookSHA256, OutboxSHA256: ownerModeDigestV3(ev), NativeTxID: "58"}
	hdRaw := recoveryJSONV3(t, hd)
	build := func(x dualSyntheticOwnArmV1, pending VerifiedConditionalIntentV1, role string, l dualNativeLegV1, legRaw, sibling, sr, ss, markRaw, markSig []byte) (VerifiedConditionalDualOwnOriginalV1, ConditionalDualOwnOriginalReviewPinV1, []byte) {
		p := x.p
		p.Current = post.scope
		p.ActionRef = plan.ActionRef
		p.ExpiresUnix = now + 40
		p.CurrentBaseManifestSHA256 = ownerModeDigestV3(slCheckpointBytesV1(pb))
		ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", p.ExpiresUnix}
		raRaw := recoveryJSONV3(t, ra)
		raSig := bytes.Repeat([]byte{43}, 64)
		p.ReadApprovalSHA256 = ownerModeDigestV3(raRaw)
		p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(raSig)
		dig := func(s string) []byte { return dualFixtureDigestV1(t, s) }
		cl, cc := pb.lots[p.LotID], pb.custody[p.OwnerID]
		version := cl.Version
		r := ConditionalDualProtectionOriginalReadbackV1{DualHeaderOriginal: hdRaw, LegOriginal: legRaw, SiblingCancelOriginal: sibling, IntentOriginal: pending.raw, StateOriginal: sr, StateKeyDigest: dig(ownerModeDigestV3(p.GroupSigner.Key)), StateSignature: ss, MarkOriginal: markRaw, MarkSignature: markSig, MatchOriginal: matchRaw, MatchSignerRef: pp.Match.Ref, MatchKeyDigest: dig(ownerModeDigestV3(pp.Match.Key)), MatchSignature: matchSig, ClosePlanOriginal: pr, CloseProofsOriginal: proofs, CloseReceiptOriginal: recRaw, ClosePostSourceOriginal: psr, ClosePostBookOriginal: book, CloseOutboxOriginal: ev, CombinedPre: actionBeforeRaw.CombinedBookOriginal, CombinedPost: postRaw.CombinedBookOriginal, OriginalCombinedCheckpoint: actionBeforeRaw.CombinedCheckpointOriginal, OriginalCombinedSignerRef: actionBeforeRaw.CombinedCheckpointSignerRef, OriginalCombinedKeyDigest: actionBeforeRaw.CombinedCheckpointKeyDigest, OriginalCombinedSignature: actionBeforeRaw.CombinedCheckpointSignature, CurrentCombinedCheckpoint: postRaw.CombinedCheckpointOriginal, CurrentCombinedSignerRef: postRaw.CombinedCheckpointSignerRef, CurrentCombinedKeyDigest: postRaw.CombinedCheckpointKeyDigest, CurrentCombinedSignature: postRaw.CombinedCheckpointSignature, CurrentBaseCheckpoint: slCheckpointBytesV1(pb), CurrentBaseSignerRef: p.CurrentBaseSigner.Ref, CurrentBaseKeyDigest: dig(ownerModeDigestV3(p.CurrentBaseSigner.Key)), CurrentBaseSignature: protectSignV1(8, nativeStockCheckpointDomainV1, slCheckpointBytesV1(pb)), CurrentReadApproval: raRaw, CurrentReadSignerRef: p.ReadApprovalSignerRef, CurrentReadKeyDigest: dig(p.ReadApprovalKeySHA256), CurrentReadSignature: raSig, CurrentGroupVersion: 2, CurrentGroupLotVersion: cl.Version, CurrentGroupLotRemaining: cl.QtyRaw, CurrentProtectedRemaining: l.ProtectedRemainingRaw, CurrentTPState: l.TakeProfitStateAfter, CurrentSLState: l.StopLossStateAfter, CurrentWinnerRole: role, CurrentLotID: p.LotID, CurrentLotPresent: true, CurrentActualLotVersion: &version, CurrentActualLotQty: cl.QtyRaw, CurrentCustodyRef: cc.CustodyRef, CurrentCustodyVersion: cc.Version, CurrentCustodyDigest: dig(cc.CustodySHA256)}
		if role == "SL" {
			r.MarkKeyDigest = dig(ownerModeDigestV3(p.MarkSigner.Key))
		}
		scope := ConditionalDualProtectionOriginalPinV1{p, role, x.arm.raw, x.grant, x.ownerSig, x.policySig}
		raw, e := EncodeConditionalDualProtectionOriginalReadbackV1(r, scope, now)
		if e != nil {
			t.Fatal("actual native dual raw", role, e)
		}
		pin := ConditionalDualOwnOriginalReviewPinV1{scope, ownerModeDigestV3(raw), rnTestHash("independent own read " + role)}
		own, e := VerifyConditionalDualOwnOriginalV1(raw, pin, post, actionBefore, x.proof, pending, now)
		if e != nil {
			t.Fatal("own independently authenticated original", role, e)
		}
		status, ok := own.OwnReadStatus(now)
		if !ok || status != "OWN_ORIGINAL_ONLY_COUNTERPART_UNVERIFIED" {
			t.Fatal("own read promoted counterpart")
		}
		return own, pin, raw
	}
	swo, slReadPin, slReadRaw := build(sl, sp, "SL", slLeg, slLegRaw, slSib, ssr, sss, mr, ms)
	two, tpReadPin, tpReadRaw := build(tp, tpp, "TP", tpLeg, tpLegRaw, tpSib, tsr, tss, nil, nil)
	pp.HeaderSHA256 = ownerModeDigestV3(hdRaw)
	pp.SLOriginalSHA256 = hd.SLOriginalSHA256
	pp.TPOriginalSHA256 = hd.TPOriginalSHA256
	pp.CloseProofsSHA256 = ownerModeDigestV3(proofs)
	pp.MatchOriginalSHA256 = ownerModeDigestV3(matchRaw)
	pp.MatchSignatureSHA256 = ownerModeDigestV3(matchSig)
	if _, e = VerifyConditionalDualPairOriginalV1(swo, VerifiedConditionalDualOwnOriginalV1{}, original, original, pp, now); e == nil {
		t.Fatal("one group inferred counterpart")
	}
	pair, e := VerifyConditionalDualPairOriginalV1(swo, two, original, original, pp, now)
	if e != nil {
		t.Fatal("actual verified dual same original/first FIFO", e)
	}
	// The genuine fixed current and two own-group client constructors.
	// Only their HTTP transport is replaced with synthetic in-process
	// replies; no listener, TLS network or native store is contacted.
	calls := map[string]int{}
	trace := []string{}
	nativeURI := "spiffe://fixture.local/native/current-writer"
	nativeCert, nativeKey := rnTestHash("synthetic native writer leaf"), rnTestHash("synthetic native writer key")
	roleConfig := func(role, port string, seed byte, serial int64) (Config, string, string, string) {
		c := v8ClientFixtureTLSIdentity(t, "spiffe://fixture.local/conditional/"+role+"-client", seed, serial)
		c.Symbol, c.Writer = post.scope.Head.Symbol, post.scope.Head.WriterID
		c.Origin, c.WalletURI = "https://127.0.0.1:"+port, "spiffe://fixture.local/conditional/"+role+"-server"
		leaf, e := tls.X509KeyPair(c.WriterCertPEM, c.WriterKeyPEM)
		if e != nil || leaf.Leaf == nil {
			t.Fatal("synthetic TLS", e)
		}
		return c, rnTestHash(role + " protected server pin"), ownerModeDigestV3(leaf.Leaf.Raw), ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo)
	}
	makeOriginal := func(v ConditionalDualOwnOriginalReviewPinV1, response []byte, role, port string, seed byte, serial int64) *ConditionalDualProtectionOriginalClientV1 {
		c, server, cert, key := roleConfig(role, port, seed, serial)
		cli, e := NewConditionalDualProtectionOriginalClientV1(ConditionalDualProtectionOriginalClientConfigV1{TLS: c, Scope: v.Scope, ServerSPKISHA256: server, ReaderCertificateSHA256: cert, ReaderSPKISHA256: key, NativeWriterURI: nativeURI, NativeWriterCertificateSHA256: nativeCert, NativeWriterSPKISHA256: nativeKey})
		if e != nil {
			t.Fatal("real original constructor", e)
		}
		t.Cleanup(cli.Close)
		cli.http.Transport = slReadRTV1(func(req *http.Request) (*http.Response, error) {
			gp := v.Scope.Group
			calls[gp.GroupRef]++
			trace = append(trace, role)
			body, _ := io.ReadAll(req.Body)
			want, _ := json.Marshal(ConditionalDualProtectionOriginalRequestV1{gp.Current.Head.Symbol, gp.GroupRef, gp.ActionRef})
			if req.URL.Path != ConditionalDualProtectionOriginalPathV1 || req.Method != "POST" || !bytes.Equal(body, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("fixed own-group raw request")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(response)), ContentLength: int64(len(response))}, nil
		})
		return cli
	}
	scl, tcl := makeOriginal(slReadPin, slReadRaw, "SL", "4111", 110, 11), makeOriginal(tpReadPin, tpReadRaw, "TP", "4112", 111, 12)
	cc, server, cert, key := roleConfig("CURRENT", "4113", 112, 13)
	currentClient, e := NewConditionalTPCurrentClientV1(ConditionalTPCurrentClientConfigV1{TLS: cc, Scope: post.scope, ServerSPKISHA256: server, ReaderCertificateSHA256: cert, ReaderSPKISHA256: key, NativeWriterURI: nativeURI, NativeWriterCertificateSHA256: nativeCert, NativeWriterSPKISHA256: nativeKey})
	if e != nil {
		t.Fatal("real current constructor", e)
	}
	t.Cleanup(currentClient.Close)
	currentOriginal, e := EncodeConditionalTPCurrentReadbackV1(postRaw, post.scope, now)
	if e != nil {
		t.Fatal(e)
	}
	roster := []StockConditionalBookRowV1{postRow}
	currentPin := ConditionalTPCurrentReviewPinV1{post.scope, ownerModeDigestV3(currentOriginal), rnTestHash("independent actual combined proof"), ownerModeDigestV3(recoveryJSONV3(t, roster)), rnTestHash("independent complete current native roster")}
	oldCurrent, e := EncodeConditionalTPCurrentReadbackV1(actionBeforeRaw, actionBefore.scope, 115)
	if e != nil {
		t.Fatal("retained valid older current bytes", e)
	}
	earlyStale, lateStale := false, false
	lateDrift := false
	currentClient.http.Transport = slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls["CURRENT"]++
		trace = append(trace, "CURRENT")
		body, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(ConditionalTPCurrentRequestV1{post.scope.Head.Symbol, post.scope.CombinedCheckpointRef})
		if req.URL.Path != ConditionalTPCurrentPathV1 || req.Method != "POST" || !bytes.Equal(body, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("fixed current combined request")
		}
		response := currentOriginal
		if earlyStale || lateStale && calls["CURRENT"] >= 3 {
			response = oldCurrent
		}
		if lateDrift && calls["CURRENT"] >= 3 {
			response = bytes.Clone(currentOriginal)
			response[0] ^= 1
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(response)), ContentLength: int64(len(response))}, nil
	})
	read := func(c *ConditionalTPCurrentClientV1, l, r *ConditionalDualProtectionOriginalClientV1, p ConditionalTPCurrentReviewPinV1) (VerifiedConditionalDualPairV1, error) {
		return ReadAndVerifyConditionalDualPairV1(context.Background(), c, l, r, p, pb, roster, slReadPin, tpReadPin, actionBefore, sl.proof, tp.proof, sp, tpp, original, original, pp)
	}
	reset := func() { calls = map[string]int{}; trace = []string{} }
	wantOrder := "CURRENT CURRENT SL SL TP TP CURRENT CURRENT"
	actualPair, e := read(currentClient, scl, tcl, currentPin)
	if e != nil || calls[sl.n.GroupRef] != 2 || calls[tp.n.GroupRef] != 2 || calls["CURRENT"] != 4 || strings.Join(trace, " ") != wantOrder {
		t.Fatal("current then separately retained pair then current recheck", e, calls, trace)
	}
	// Replaying original read is read-only again, same exact bytes, no
	// new group intent or permit. Use actual protected pair for OCO checks.
	reset()
	replay, e := read(currentClient, scl, tcl, currentPin)
	x, xok := actualPair.OriginalReceipt(now)
	y, yok := replay.OriginalReceipt(now)
	if e != nil || !xok || !yok || !bytes.Equal(x, y) || strings.Join(trace, " ") != wantOrder {
		t.Fatal("fixed retained replay", e, trace)
	}
	pair = actualPair
	reset()
	if got, e := read(currentClient, scl, scl, currentPin); e == nil || got.valid || len(trace) != 0 {
		t.Fatal("shared listener inferred counterpart")
	}
	// Distinct URI/cert and listener but the same actual leaf key as SL.
	reused := makeOriginal(tpReadPin, tpReadRaw, "TP-reissued", "4114", 110, 14)
	if got, e := read(currentClient, scl, reused, currentPin); e == nil || got.valid || len(trace) != 0 {
		t.Fatal("reissued reader bypassed principal separation")
	}
	badClient := *tcl
	badClient.principal.serverSPKI = currentClient.principal.clientSPKI
	if got, e := read(currentClient, scl, &badClient, currentPin); e == nil || got.valid || len(trace) != 0 {
		t.Fatal("shared current/original key")
	}
	badClient = *tcl
	badClient.principal.writerSPKI = rnTestHash("unrelated native writer")
	if got, e := read(currentClient, scl, &badClient, currentPin); e == nil || got.valid || len(trace) != 0 {
		t.Fatal("mixed protected writer context")
	}
	wrong := currentPin
	wrong.Scope.CombinedBookSHA256 = rnTestHash("different combined book")
	if got, e := read(currentClient, scl, tcl, wrong); e == nil || got.valid || len(trace) != 0 {
		t.Fatal("different current scope reached original")
	}
	lateDrift = true
	if got, e := read(currentClient, scl, tcl, currentPin); e == nil || got.valid || strings.Join(trace, " ") != "CURRENT CURRENT SL SL TP TP CURRENT" {
		t.Fatal("late native current change promoted pair", e, trace)
	}
	lateDrift = false
	reset()
	earlyStale = true
	if got, e := read(currentClient, scl, tcl, currentPin); e == nil || got.valid || strings.Join(trace, " ") != "CURRENT" {
		t.Fatal("retained valid older current promoted original", e, trace)
	}
	earlyStale = false
	reset()
	lateStale = true
	if got, e := read(currentClient, scl, tcl, currentPin); e == nil || got.valid || strings.Join(trace, " ") != "CURRENT CURRENT SL SL TP TP CURRENT" {
		t.Fatal("late retained valid older current promoted pair", e, trace)
	}
	lateStale = false

	actual, ok := pair.OriginalReceipt(now)
	if !ok || !bytes.Equal(actual, recRaw) {
		t.Fatal("exact common original")
	}
	bad := pp
	bad.MatchSignatureSHA256 = rnTestHash("foreign raw match signature")
	if _, e = VerifyConditionalDualPairOriginalV1(swo, two, original, original, bad, now); e == nil {
		t.Fatal("foreign match proof")
	}
	commit := func(x dualSyntheticOwnArmV1, l dualNativeLegV1, key byte) ([]byte, []byte, ConditionalProtectionCommitPinV1) {
		d := ConditionalProtectionCommitV1{Version: 1, SignerRef: x.arm.pins.Group.Ref, ArmSHA256: l.ArmSHA256, StateSHA256: l.StateSHA256, IntentSHA256: l.IntentSHA256, GroupRef: l.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: l.WinnerRole, WinningOrderID: l.WinningOrderID, CanceledSiblingID: l.CanceledSiblingID, SiblingCancelReceiptSHA256: l.SiblingCancelReceiptSHA256, ClosePlanSHA256: l.ClosePlanSHA256, CloseReceiptSHA256: l.CloseReceiptSHA256, ActionRef: l.ActionRef, EffectID: l.EffectID, SameXIDProofSHA256: pp.IndependentCommonSameXIDProofSHA256, NativeDecisionMS: l.NativeDecisionMS, ClosedQtyRaw: l.ClosedQtyRaw, PositionQtyAfterRaw: l.PositionQtyAfterRaw, ProtectedRemainingRaw: l.ProtectedRemainingRaw, TakeProfitStateAfter: l.TakeProfitStateAfter, StopLossStateAfter: l.StopLossStateAfter, PostHead: post.scope.Head, ObservedUnix: now - 1, ExpiresUnix: now + 40}
		raw := recoveryJSONV3(t, d)
		return raw, protectSignV1(key, ConditionalProtectionReceiptDomainV1, raw), ConditionalProtectionCommitPinV1{GroupReceiptSHA256: ownerModeDigestV3(raw), SameXIDProofSHA256: d.SameXIDProofSHA256, SiblingCancelReceiptSHA256: d.SiblingCancelReceiptSHA256}
	}
	sraw, ssig, sip := commit(sl, slLeg, 3)
	traw, tsig, tip := commit(tp, tpLeg, 6)
	sr, tr, e := VerifyConditionalDualCurrentCommitsV1(pair, post, sraw, ssig, traw, tsig, sip, tip, now)
	if e != nil || !bytes.Equal(sr, sraw) || !bytes.Equal(tr, traw) {
		t.Fatal("both independent current signed OCO group commits", e)
	}
	sr, tr, e = VerifyConditionalDualCurrentCommitsV1(pair, post, sraw, ssig, traw, ssig, sip, tip, now)
	if e == nil || sr != nil || tr != nil {
		t.Fatal("one invalid group signed commit cannot partially promote")
	}
}
