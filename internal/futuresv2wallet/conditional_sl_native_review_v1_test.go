package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func slFullReadFixtureV1(t *testing.T) (ConditionalSLNativeReadPinV1, ConditionalSLOriginalReadbackV1, NativePlanVerifiedPrestateV1, NativePlanVerifiedPrestateV1, VerifiedConditionalArmV1, OwnerModeVerifiedRecoveryV3, []byte) {
	t.Helper()
	f, plan, out, _ := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	old := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	pins := ConditionalProtectionPinsV1{Owner: protectPinV1(1, "conditional-owner"), Policy: protectPinV1(2, "conditional-policy"), Group: protectPinV1(3, "conditional-group"), Mark: protectPinV1(4, "conditional-mark"), OwnerID: plan.Intent.OwnerID, OriginalRecoveryRef: f.pin.RecoverySignerRef, OriginalRecoveryKeySHA256: ownerModeDigestV3(f.pin.RecoverySigner), EntryReferenceSHA256: modeFixtureHashV3("c")}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: plan.Intent.ReleaseRef, ReleaseEpoch: plan.Intent.ReleaseEpoch, Symbol: plan.Intent.Symbol, OwnerID: plan.Intent.OwnerID, ParentOrderID: plan.Intent.OrderID, TradeID: plan.Fills[0].TradeID, LotID: plan.Fills[0].TradeID + ":LONG", PositionSide: "LONG", OpeningPlanSHA256: f.r.PlanSHA256, OpeningOutcomeSHA256: f.r.OutcomeSHA256, OpeningReceiptSHA256: out.Fills[0].ReceiptSHA256, EntryReferenceRaw: 10000000000, EntryReferenceSHA256: pins.EntryReferenceSHA256, StopLossRaw: 9000000000, StopMarketWorstRaw: 8000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: plan.Intent.PolicyRef, PolicySHA256: plan.Intent.PolicySHA256, ObservedUnix: 110, ExpiresUnix: 125}
	grant, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	os, ps := protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant)
	arm, e := VerifyConditionalProtectionArmV1(old, opening, f.plan, grant, os, ps, pins, 115)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC().Unix()
	cp := old.checkpoint
	cp.CheckpointRef = "fresh-independent-checkpoint"
	cp.ObservedUnix = now - 1
	cp.ExpiresUnix = now + 60
	np := old.pin
	np.CheckpointRef = cp.CheckpointRef
	np.ExpiresUnix = now + 60
	cpRaw := recoveryJSONV3(t, cp)
	read := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: np.ReleaseRef, ReleaseEpoch: np.ReleaseEpoch, Symbol: np.Symbol, WriterID: np.WriterID, WriterGeneration: np.WriterGeneration, SourceSequence: np.SourceSequence, BookSequence: np.BookSequence, SourceSHA256: np.SourceSHA256, BookSHA256: np.BookSHA256, SourceBytes: f.r.PostSourceBytes, BookBytes: f.r.PostBookBytes})
	cpSig := protectSignV1(8, nativeStockCheckpointDomainV1, cpRaw)
	current, e := VerifyNativePlanPrestateV1(np, read, cpRaw, cpSig, now)
	if e != nil {
		t.Fatal(e)
	}
	p := ConditionalSLOriginalReadPinV1{Head: conditionalHeadV1(current), GroupRef: arm.proposal.GroupRef, ArmSHA256: ownerModeDigestV3(arm.raw), OwnerID: g.OwnerID, LotID: g.LotID, EntryReferenceSHA256: g.EntryReferenceSHA256, OwnerSigner: pins.Owner, PolicySigner: pins.Policy, GroupSigner: pins.Group, MarkSigner: pins.Mark, OriginalRecoverySigner: OwnerFeeSignerPinV1{Ref: f.pin.RecoverySignerRef, Key: f.pin.RecoverySigner}, CheckpointSigner: OwnerFeeSignerPinV1{Ref: np.CheckpointSignerRef, Key: np.CheckpointSigner}, CheckpointManifestSHA256: ownerModeDigestV3(cpRaw), ReadApprovalSignerRef: "read-only-approver", ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(7, "read-only-approver").Key), ExpiresUnix: now + 50}
	digest := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	_, _, openingRaw, openingSig := f.sealed(t, nil)
	c, l := old.custody[g.OwnerID], old.lots[g.LotID]
	version := l.Version
	native := conditionalSLNativeArmV1{Version: 1, Kind: "STOCK_V3_SL_ARM", ArmSHA256: p.ArmSHA256, GroupRef: p.GroupRef, GroupVersion: 1, StopLossOrderID: "native-sl-" + p.ArmSHA256, TakeProfitState: "NONE", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: version, ProtectedQtyRaw: l.QtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, OpeningEffectID: plan.Fills[0].Effect.EffectID, OpeningReceiptSHA256: g.OpeningReceiptSHA256, Head: arm.proposal.Head, NativeTxID: "57"}
	ra := conditionalSLReadApprovalV1{Version: 1, GroupRef: p.GroupRef, ReleaseRef: np.ReleaseRef, ReleaseEpoch: np.ReleaseEpoch, Symbol: np.Symbol, WriterID: np.WriterID, WriterGeneration: np.WriterGeneration, LeaseSHA256: np.LeaseSHA256, CheckpointRef: np.CheckpointRef, ReaderRole: "bitdx_futures_v2_atomic_exit_recovery_reader", GroupArmSHA256: p.ArmSHA256, ApprovedUntilUnix: p.ExpiresUnix}
	raRaw := recoveryJSONV3(t, ra)
	raSig := bytes.Repeat([]byte{21}, 64) // external independent pin, no invented domain
	p.ReadApprovalSHA256 = ownerModeDigestV3(raRaw)
	p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(raSig)
	r := ConditionalSLOriginalReadbackV1{ArmOriginal: arm.raw, GrantOriginal: grant, OwnerKeyDigest: digest(ownerModeDigestV3(p.OwnerSigner.Key)), OwnerSignature: os, PolicyKeyDigest: digest(ownerModeDigestV3(p.PolicySigner.Key)), PolicySignature: ps, OpeningRecoveryOriginal: openingRaw, RecoveryKeyDigest: digest(ownerModeDigestV3(p.OriginalRecoverySigner.Key)), RecoverySignature: openingSig, GroupArmNativeOriginal: recoveryJSONV3(t, native), CurrentCheckpointOriginal: cpRaw, CurrentCheckpointKeyDigest: digest(ownerModeDigestV3(p.CheckpointSigner.Key)), CurrentCheckpointSignature: cpSig, GroupReadApprovalOriginal: raRaw, GroupReadApprovalSignerRef: p.ReadApprovalSignerRef, GroupReadApprovalKeyDigest: digest(p.ReadApprovalKeySHA256), GroupReadApprovalSignature: raSig, CurrentPositionVersion: &version, CurrentPositionQty: l.QtyRaw, CurrentCustodyRef: c.CustodyRef, CurrentCustodyVersion: c.Version, CurrentCustodyDigest: digest(c.CustodySHA256)}
	raw, e := EncodeConditionalSLOriginalReadbackV1(r, p, now)
	if e != nil {
		t.Fatal("native raw fixture", e)
	}
	return ConditionalSLNativeReadPinV1{p, ownerModeDigestV3(raw), rnTestHash("independent exact read proof")}, r, current, old, arm, opening, f.plan
}

type slReadRTV1 func(*http.Request) (*http.Response, error)

func (f slReadRTV1) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestConditionalSLNativeCurrentDormantHoldV1(t *testing.T) {
	p, r, current, old, arm, opening, plan := slFullReadFixtureV1(t)
	now := time.Now().UTC().Unix()
	raw, e := EncodeConditionalSLOriginalReadbackV1(r, p.Scope, now)
	if e != nil {
		t.Fatal(e)
	}
	v, e := VerifyConditionalSLNativeReadV1(raw, p, current, old, arm, opening, plan, now)
	status, ok := v.ReadStatus(now)
	if e != nil || !ok || status != "DORMANT_PENDING_UNKNOWN" {
		t.Fatal("must hold native dormant pending status", status, e)
	}
	calls := 0
	c := &ConditionalSLOriginalClientV1{scope: p.Scope, target: "https://127.0.0.1:443" + ConditionalSLOriginalReadPathV1, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(ConditionalSLOriginalReadRequestV1{p.Scope.Head.Symbol, p.Scope.GroupRef})
		if req.URL.Path != ConditionalSLOriginalReadPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("transport scope")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
	})}}
	v, e = c.ReadAndVerifyOriginal(context.Background(), p, current, old, arm, opening, plan)
	if e != nil || calls != 2 {
		t.Fatal("two exact read-only native images", calls, e)
	}
	if _, e = VerifyConditionalSLTerminalOriginalV1(v, VerifiedConditionalIntentV1{}, AtomicV3VerifiedExitRecovery{}, ConditionalSLNativeTerminalPinV1{}, now); e == nil {
		t.Fatal("dormant cannot be terminal")
	}
	// Independently repin a structurally valid but false opening effect.
	var n conditionalSLNativeArmV1
	if !rnDecodeV1(r.GroupArmNativeOriginal, &n, 16384) {
		t.Fatal("native arm")
	}
	n.OpeningEffectID = "foreign-opening-effect"
	r.GroupArmNativeOriginal = recoveryJSONV3(t, n)
	bad, e := EncodeConditionalSLOriginalReadbackV1(r, p.Scope, now)
	if e != nil {
		t.Fatal("structurally valid fixture", e)
	}
	q := p
	q.ReadSHA256 = ownerModeDigestV3(bad)
	if _, e = VerifyConditionalSLNativeReadV1(bad, q, current, old, arm, opening, plan, now); e == nil {
		t.Fatal("foreign original effect")
	}
	foreign := current
	foreign.pin.LeaseSHA256 = rnTestHash("wrong lease")
	if _, e = VerifyConditionalSLNativeReadV1(raw, p, foreign, old, arm, opening, plan, now); e == nil {
		t.Fatal("wrong independent current lease")
	}
}
func TestConditionalSLExactOriginalExitProofsV1(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "PARTIAL_PAIRED_CLOSE")
	plan, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	s := ConditionalSLOriginalReadPinV1{OriginalRecoverySigner: protectPinV1(11, "rec"), CheckpointSigner: protectPinV1(12, "cp"), ReadApprovalSignerRef: "read", ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(13, "read").Key)}
	pp := ConditionalSLNativeTerminalPinV1{Long: protectPinV1(1, "long"), Short: protectPinV1(2, "short"), Policy: protectPinV1(3, "policy"), Clearing: protectPinV1(4, "clearing"), Match: protectPinV1(5, "match")}
	owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
	rows := []conditionalSLExitProofRowV1{}
	for j, k := range []OwnerFeeSignerPinV1{pp.Long, pp.Short, pp.Policy, pp.Clearing, pp.Match} {
		role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
		rows = append(rows, conditionalSLExitProofRowV1{Role: role, OwnerID: owners[j], SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(j+1), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", f.plan)})
	}
	raw := recoveryJSONV3(t, rows)
	pp.CloseProofsSHA256 = ownerModeDigestV3(raw)
	if !verifySLExitProofsV1(raw, f.plan, s, pp, "historical-checkpoint", rnTestHash("historical CP key")) {
		t.Fatal("exact original independent five-role signatures")
	}
	if verifySLExitProofsV1(raw, f.plan, s, pp, pp.Long.Ref, ownerModeDigestV3(pp.Long.Key)) {
		t.Fatal("original historical checkpoint signer cannot sign LONG after current CP rotation")
	}
	rows[0].Signature = protectSignV1(2, "BITDX_FUTURES_V3_EXIT_V1/LONG\n", f.plan)
	bad := recoveryJSONV3(t, rows)
	pp.CloseProofsSHA256 = ownerModeDigestV3(bad)
	if verifySLExitProofsV1(bad, f.plan, s, pp, "historical-checkpoint", rnTestHash("historical CP key")) {
		t.Fatal("wrong actual party signer")
	}
}

func TestConditionalSLNativeTerminalExactCommitV1(t *testing.T) {
	pin, r, _, old, arm, opening, openingPlan := slFullReadFixtureV1(t)
	g, h := arm.grant, arm.proposal.Head
	oldCust := old.custody[g.OwnerID]
	var nativeArm conditionalSLNativeArmV1
	if !rnDecodeV1(r.GroupArmNativeOriginal, &nativeArm, 16384) {
		t.Fatal("arm")
	}
	state := ConditionalProtectionStateV1{Version: 1, SignerRef: arm.pins.Group.Ref, ArmSHA256: pin.Scope.ArmSHA256, GroupRef: arm.proposal.GroupRef, GroupVersion: 1, StopLossOrderID: nativeArm.StopLossOrderID, TakeProfitState: "NONE", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: arm.proposal.PositionVersion, PositionQtyRaw: arm.proposal.ProtectedQtyRaw, ProtectedRemainingRaw: arm.proposal.ProtectedQtyRaw, CustodyRef: oldCust.CustodyRef, CustodyVersion: oldCust.Version, CustodySHA256: oldCust.CustodySHA256, Head: h, ObservedUnix: 111, ExpiresUnix: 125}
	stateRaw := recoveryJSONV3(t, state)
	stateSig := protectSignV1(3, ConditionalProtectionStateDomainV1, stateRaw)
	mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: arm.pins.Mark.Ref, Head: h, FrameSHA256: modeFixtureHashV3("f"), PriceRaw: g.StopLossRaw, SourceMS: 114000, ObservedMS: 114500, ExpiresMS: 118000}
	markRaw := recoveryJSONV3(t, mark)
	markSig := protectSignV1(4, ConditionalProtectionMarkDomainV1, markRaw)
	leg := func(side, policy, pd string, limit int64) AtomicV3ExitLeg {
		l := old.lots[g.TradeID+":"+side]
		c := old.custody[l.Account]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: policy, PolicySHA256: pd, InstructionRef: "close-" + side, LimitRaw: limit}
	}
	op, e := DecodeOwnerModePlanV3(openingPlan)
	if e != nil {
		t.Fatal(e)
	}
	a, b := leg("LONG", g.PolicyRef, g.PolicySHA256, g.StopMarketWorstRaw), leg("SHORT", "maker-policy", op.Fills[0].MakerPolicySHA256, g.StopLossRaw)
	pool := old.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-sl-original-action", EffectID: "exit-sl-original-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: g.StopLossRaw, MakerSide: "SHORT", TradeID: "protect-sl-close-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	planRaw, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := PrepareConditionalProtectionIntentV1(old, arm, stateRaw, stateSig, markRaw, markSig, planRaw, "SL", 115000)
	if e != nil {
		t.Fatal("actual synthetic historic pending", e)
	}
	aa, bb, slice, ok := atomicV3ExitAllocatedLegs(plan)
	if !ok {
		t.Fatal("allocate")
	}
	lp, sp, pr, su, ok := atomicV3WholeCloseMath(plan)
	if !ok {
		t.Fatal("close")
	}
	receipt := AtomicV3ExitReceipt{Version: 3, Kind: plan.Kind, ActionRef: plan.ActionRef, EffectID: plan.EffectID, PlanSHA256: ownerModeDigestV3(planRaw), Status: "COMMITTED", WriterGeneration: h.WriterGeneration, DecisionUnix: 115, QtyRaw: plan.CloseQtyRaw, LongLotID: a.LotID, ShortLotID: b.LotID, TradeID: plan.TradeID, LongPnLRaw: lp, ShortPnLRaw: sp, LongHeldReleased: aa.RiskRaw + aa.FeeRaw, ShortHeldReleased: bb.RiskRaw + bb.FeeRaw, PoolPrincipalAfter: pr, PoolSurplusAfter: su, PoolVersionAfter: pool.Version + 1, Slice: slice}
	receiptRaw := recoveryJSONV3(t, receipt)
	receiptSHA := ownerModeDigestV3(receiptRaw)
	f, _, _, source := protectOpeningV1(t)
	event := conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "approved-fixture-destination", PlanSHA256: receipt.PlanSHA256, OutcomeSHA256: receiptSHA, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration}
	eventRaw := recoveryJSONV3(t, event)
	for j, x := range source.Positions {
		var l ownerModeRecoveryLotV3
		_ = json.Unmarshal(x, &l)
		sl := slice.Long
		if l.Side == "SHORT" {
			sl = slice.Short
		}
		l.Version = sl.LotVersionAfter
		l.QtyRaw = sl.QuantityAfter
		l.EntryNotionalRaw = json.Number(strconv.FormatInt(sl.BasisAfter, 10))
		l.RiskRaw = sl.RiskAfter
		l.FeeRaw = sl.FeeAfter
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
	source.Effects = append(source.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{plan.EffectID, receipt.PlanSHA256, receiptSHA}))
	source.Outcomes = append(source.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{receipt.PlanSHA256, receiptSHA}))
	source.Outbox = append(source.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{receipt.PlanSHA256, ownerModeDigestV3(eventRaw)}))
	sr := recoveryJSONV3(t, source)
	sh := ownerModeDigestV3(sr)
	er := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, PlanSHA256: receipt.PlanSHA256, OutcomeSHA256: receiptSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(receiptRaw), PreSourceSequence: h.SourceSequence, PreBookSequence: h.BookSequence, PreSourceSHA256: h.SourceSHA256, PreBookSHA256: h.BookSHA256, PostSourceSequence: source.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, PostSourceBytes: base64.StdEncoding.EncodeToString(sr), PostBookBytes: f.r.PostBookBytes, CurrentSourceSequence: source.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256}
	post := protectPrestateV1(t, er, "sl-post-checkpoint", 116, 117)
	rp := f.pin
	rp.CurrentCheckpointRef = post.pin.CheckpointRef
	rp.CurrentSourceSequence = er.CurrentSourceSequence
	rp.CurrentBookSequence = er.CurrentBookSequence
	rp.CurrentSourceSHA256 = sh
	rp.CurrentBookSHA256 = h.BookSHA256
	rr := recoveryJSONV3(t, er)
	manifest := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: rp.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: rp.CurrentCheckpointRef, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Kind: plan.Kind, PlanSHA256: er.PlanSHA256, OutcomeSHA256: receiptSHA, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: er.PreSourceSequence, PreBookSequence: er.PreBookSequence, PreSourceSHA256: er.PreSourceSHA256, PreBookSHA256: er.PreBookSHA256, PostSourceSequence: er.PostSourceSequence, PostBookSequence: er.PostBookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, CurrentSourceSequence: er.CurrentSourceSequence, CurrentBookSequence: er.CurrentBookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256, ObservedUnix: 116, ExpiresUnix: 130}
	mf := recoveryJSONV3(t, manifest)
	original, e := VerifyAtomicV3ExitRecovery(rp, planRaw, rr, mf, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mf...)), 117)
	if e != nil {
		t.Fatal("synthetic exit original", e)
	}
	// Exact native original group acknowledgement is independent of current signed group commit.
	term := conditionalSLNativeTerminalV1{Version: 1, Kind: "STOCK_V3_SL_TERMINAL", ArmSHA256: pin.Scope.ArmSHA256, StateSHA256: ownerModeDigestV3(stateRaw), IntentSHA256: ownerModeDigestV3(pending.raw), GroupRef: pin.Scope.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "SL", WinningOrderID: nativeArm.StopLossOrderID, ClosePlanSHA256: receipt.PlanSHA256, CloseReceiptSHA256: receiptSHA, ActionRef: plan.ActionRef, EffectID: plan.EffectID, NativeDecisionMS: 115000, ClosedQtyRaw: receipt.QtyRaw, PositionQtyAfterRaw: slice.Long.QuantityAfter, TakeProfitStateAfter: "NONE", StopLossStateAfter: "TERMINAL", PreHead: h, ActualPostSourceSequence: er.PostSourceSequence, ActualPostBookSequence: er.PostBookSequence, ActualPostSourceSHA256: sh, ActualPostBookSHA256: h.BookSHA256, OutboxSHA256: ownerModeDigestV3(eventRaw), NativeTxID: "58"}
	p := pin.Scope
	p.Head = conditionalHeadV1(post)
	p.ExpiresUnix = 125
	p.CheckpointManifestSHA256 = ownerModeDigestV3(slCheckpointBytesV1(post))
	ra := conditionalSLReadApprovalV1{Version: 1, GroupRef: p.GroupRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, LeaseSHA256: h.LeaseSHA256, CheckpointRef: p.Head.CheckpointRef, ReaderRole: "bitdx_futures_v2_atomic_exit_recovery_reader", GroupArmSHA256: p.ArmSHA256, ApprovedUntilUnix: p.ExpiresUnix}
	raRaw := recoveryJSONV3(t, ra)
	p.ReadApprovalSHA256 = ownerModeDigestV3(raRaw)
	digest := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	tp := ConditionalSLNativeTerminalPinV1{Long: protectPinV1(14, "exit-long"), Short: protectPinV1(15, "exit-short"), Policy: protectPinV1(16, "exit-policy"), Clearing: protectPinV1(17, "exit-clearing"), Match: protectPinV1(18, "exit-match"), IndependentSameXIDProofSHA256: rnTestHash("independent same xid")}
	rows := []conditionalSLExitProofRowV1{}
	for j, k := range []OwnerFeeSignerPinV1{tp.Long, tp.Short, tp.Policy, tp.Clearing, tp.Match} {
		role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
		owner := []string{a.OwnerID, b.OwnerID, "", pool.OwnerID, ""}[j]
		rows = append(rows, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", planRaw)})
	}
	r.IntentOriginal = pending.raw
	r.StateOriginal = stateRaw
	r.StateKeyDigest = digest(ownerModeDigestV3(p.GroupSigner.Key))
	r.StateSignature = stateSig
	r.MarkOriginal = markRaw
	r.MarkKeyDigest = digest(ownerModeDigestV3(p.MarkSigner.Key))
	r.MarkSignature = markSig
	r.TerminalNativeOriginal = recoveryJSONV3(t, term)
	r.ClosePlanOriginal = planRaw
	r.CloseProofsOriginal = recoveryJSONV3(t, rows)
	r.CloseReceiptOriginal = receiptRaw
	r.ClosePostSourceOriginal = sr
	r.ClosePostBookOriginal = mustDecodeRecoveryFixtureV3(f.r.PostBookBytes)
	r.CloseOutboxOriginal = eventRaw
	r.CurrentCheckpointOriginal = slCheckpointBytesV1(post)
	r.CurrentCheckpointSignature = protectSignV1(8, nativeStockCheckpointDomainV1, r.CurrentCheckpointOriginal)
	r.GroupReadApprovalOriginal = raRaw
	l, c := post.lots[g.LotID], post.custody[g.OwnerID]
	version := l.Version
	r.CurrentPositionVersion = &version
	r.CurrentPositionQty = l.QtyRaw
	r.CurrentCustodyRef = c.CustodyRef
	r.CurrentCustodyVersion = c.Version
	r.CurrentCustodyDigest = digest(c.CustodySHA256)
	raw, e := EncodeConditionalSLOriginalReadbackV1(r, p, 117)
	if e != nil {
		t.Fatal("native terminal raw", e)
	}
	vr, e := VerifyConditionalSLNativeReadV1(raw, ConditionalSLNativeReadPinV1{p, ownerModeDigestV3(raw), pin.IndependentReadProofSHA256}, post, old, arm, opening, openingPlan, 117)
	if e != nil {
		t.Fatal("native terminal correlation", e)
	}
	tp.TerminalSHA256 = ownerModeDigestV3(r.TerminalNativeOriginal)
	tp.CloseProofsSHA256 = ownerModeDigestV3(r.CloseProofsOriginal)
	v, e := VerifyConditionalSLTerminalOriginalV1(vr, pending, original, tp, 117)
	if e != nil {
		t.Fatal("actual signed original terminal read", e)
	}
	got, ok := v.OriginalReceipt(117)
	if !ok || !bytes.Equal(got, receiptRaw) {
		t.Fatal("original exact receipt")
	}
	group := ConditionalProtectionCommitV1{Version: 1, SignerRef: p.GroupSigner.Ref, ArmSHA256: term.ArmSHA256, StateSHA256: term.StateSHA256, IntentSHA256: term.IntentSHA256, GroupRef: term.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "SL", WinningOrderID: term.WinningOrderID, ClosePlanSHA256: term.ClosePlanSHA256, CloseReceiptSHA256: term.CloseReceiptSHA256, ActionRef: term.ActionRef, EffectID: term.EffectID, SameXIDProofSHA256: tp.IndependentSameXIDProofSHA256, NativeDecisionMS: term.NativeDecisionMS, ClosedQtyRaw: term.ClosedQtyRaw, PositionQtyAfterRaw: term.PositionQtyAfterRaw, TakeProfitStateAfter: "NONE", StopLossStateAfter: "TERMINAL", PostHead: p.Head, ObservedUnix: 116, ExpiresUnix: 125}
	groupRaw := recoveryJSONV3(t, group)
	gp := ConditionalProtectionCommitPinV1{GroupReceiptSHA256: ownerModeDigestV3(groupRaw), SameXIDProofSHA256: group.SameXIDProofSHA256}
	if _, e = VerifyConditionalSLCurrentCommitV1(v, post, groupRaw, protectSignV1(3, ConditionalProtectionReceiptDomainV1, groupRaw), gp, 117); e != nil {
		t.Fatal("independent actual signed synthetic current group commit", e)
	}
	// Adjacent positive roster cannot promote raw consumption without
	// the full independently signed original receipt and same-XID proof.
	candidate := SLIntentNativeCandidateV1{IntentSHA256: ownerModeDigestV3(r.IntentOriginal), GroupVersion: 1, ActionRef: term.ActionRef, EffectID: term.EffectID, ClosePlanSHA256: term.ClosePlanSHA256, ProofSHA256: tp.CloseProofsSHA256, IntentOriginal: r.IntentOriginal, StateOriginal: r.StateOriginal, StateKeyDigest: r.StateKeyDigest, StateSignature: r.StateSignature, MarkOriginal: r.MarkOriginal, MarkKeyDigest: r.MarkKeyDigest, MarkSignature: r.MarkSignature, ClosePlanOriginal: r.ClosePlanOriginal, CloseProofsOriginal: r.CloseProofsOriginal, ApprovalUntilMicros: 118000000, PlanApprovalUntilMicros: 124000000, Status: "CONSUMED_NATIVE_ORIGINAL", Consumption: &SLIntentRosterConsumptionV1{NativeTxID: term.NativeTxID, TerminalSHA256: tp.TerminalSHA256, ReceiptSHA256: term.CloseReceiptSHA256, PostSourceSHA256: term.ActualPostSourceSHA256, PostBookSHA256: term.ActualPostBookSHA256, OutboxSHA256: term.OutboxSHA256}}
	rosterPin, rosterRaw := sealSLPositiveReviewRosterV1(t, ConditionalSLNativeReadPinV1{p, ownerModeDigestV3(raw), pin.IndependentReadProofSHA256}, raw, []SLIntentNativeCandidateV1{candidate}, 124, 117)
	roster, e := VerifyConditionalSLIntentRosterV1(rosterRaw, rosterPin, post, old, arm, opening, openingPlan, 117)
	if e != nil {
		t.Fatal("consumed native original roster", e)
	}
	consumed, e := VerifyConditionalSLRosterConsumedOriginalV1(roster, pending, original, tp, 117)
	if actual, ok := consumed.OriginalReceipt(117); e != nil || !ok || !bytes.Equal(actual, receiptRaw) {
		t.Fatal("exact consumed original through typed reconciliation", e)
	}
	if _, e = VerifyConditionalSLRosterConsumedOriginalV1(roster, pending, AtomicV3VerifiedExitRecovery{}, tp, 117); e == nil {
		t.Fatal("raw consumption is not independently signed original")
	}
	event.Destination = "wrong-but-structurally-valid"
	r.CloseOutboxOriginal = recoveryJSONV3(t, event)
	term.OutboxSHA256 = ownerModeDigestV3(r.CloseOutboxOriginal)
	r.TerminalNativeOriginal = recoveryJSONV3(t, term)
	bad, e := EncodeConditionalSLOriginalReadbackV1(r, p, 117)
	if e != nil {
		t.Fatal("repinned valid raw", e)
	}
	bv, e := VerifyConditionalSLNativeReadV1(bad, ConditionalSLNativeReadPinV1{p, ownerModeDigestV3(bad), pin.IndependentReadProofSHA256}, post, old, arm, opening, openingPlan, 117)
	if e != nil {
		t.Fatal("structural raw", e)
	}
	tp.TerminalSHA256 = ownerModeDigestV3(r.TerminalNativeOriginal)
	if _, e = VerifyConditionalSLTerminalOriginalV1(bv, pending, original, tp, 117); e == nil {
		t.Fatal("native outbox differs from actual original source roster")
	}
}
