package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

func TestConditionalSLIntentRosterPositiveOnlyV1(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "PARTIAL_PAIRED_CLOSE")
	plan, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	plan.MakerSide = "SHORT"
	closePlan, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := DecodeAtomicV3ExitReceipt(mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes), f.plan)
	if e != nil {
		t.Fatal(e)
	}
	receipt.PlanSHA256 = ownerModeDigestV3(closePlan)
	closeReceipt, e := json.Marshal(receipt)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeAtomicV3ExitReceipt(closeReceipt, closePlan); e != nil {
		t.Fatal(e)
	}
	h := ConditionalProtectionHeadV1{plan.ReleaseRef, plan.ReleaseEpoch, plan.Symbol, plan.WriterID, plan.WriterGeneration, rnTestHash("current lease"), plan.CheckpointRef, plan.SourceSequence, plan.BookSequence, plan.SourceSHA256, plan.BookSHA256}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, OwnerID: plan.First.OwnerID, ParentOrderID: plan.First.OrderID, TradeID: "opening-long", LotID: plan.First.LotID, PositionSide: "LONG", OpeningPlanSHA256: rnTestHash("original opening plan"), OpeningOutcomeSHA256: rnTestHash("original opening outcome"), OpeningReceiptSHA256: rnTestHash("original opening receipt"), EntryReferenceRaw: 11000000000, EntryReferenceSHA256: rnTestHash("entry"), StopLossRaw: 10000000000, StopMarketWorstRaw: 10000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: plan.First.PolicyRef, PolicySHA256: plan.First.PolicySHA256, ObservedUnix: 90, ExpiresUnix: 110}
	grant, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	refs, _ := json.Marshal([]string{g.ReleaseRef, strconv.FormatInt(g.ReleaseEpoch, 10), g.Symbol, g.OwnerID, g.ParentOrderID, g.TradeID})
	id := ownerModeDigestV3(refs)
	arm := ConditionalProtectionArmProposalV1{Version: 1, GrantSHA256: ownerModeDigestV3(grant), GroupRef: "protection-" + id, StopLossRef: "sl-" + id, OwnerID: g.OwnerID, PositionSide: "LONG", ReduceSide: "SHORT", ReduceOnly: true, StopLossKind: "STOP_MARKET_IOC", StopLossTriggerRaw: g.StopLossRaw, StopMarketWorstRaw: g.StopMarketWorstRaw, MaxPriceRaw: g.MaxPriceRaw, TickRaw: g.TickRaw, OpeningQtyRaw: plan.First.QtyRaw, PositionVersion: plan.First.Version, ProtectedQtyRaw: plan.First.QtyRaw, Head: h}
	armRaw := recoveryJSONV3(t, arm)
	armSHA := ownerModeDigestV3(armRaw)
	p := ConditionalSLOriginalReadPinV1{Head: h, GroupRef: arm.GroupRef, ArmSHA256: armSHA, OwnerID: g.OwnerID, LotID: g.LotID, EntryReferenceSHA256: g.EntryReferenceSHA256, OwnerSigner: protectPinV1(1, "owner"), PolicySigner: protectPinV1(2, "policy"), GroupSigner: protectPinV1(3, "group"), MarkSigner: protectPinV1(4, "mark"), OriginalRecoverySigner: protectPinV1(5, "opening-recovery"), CheckpointSigner: protectPinV1(6, "checkpoint"), ReadApprovalSignerRef: "read-approver", ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(7, "read-approver").Key), ExpiresUnix: 110}
	digest := func(h string) []byte {
		v, e := hex.DecodeString(h)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	opening := OwnerModeRecoveryManifestV3{Version: 3, SignerRef: p.OriginalRecoverySigner.Ref, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: h.CheckpointRef, PlanSHA256: g.OpeningPlanSHA256, OutcomeSHA256: g.OpeningOutcomeSHA256, CurrentSourceSequence: h.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: h.SourceSHA256, CurrentBookSHA256: h.BookSHA256, ObservedUnix: 95, ExpiresUnix: 110}
	openingRaw := recoveryJSONV3(t, opening)
	armNative := conditionalSLNativeArmV1{Version: 1, Kind: "STOCK_V3_SL_ARM", ArmSHA256: armSHA, GroupRef: arm.GroupRef, GroupVersion: 1, StopLossOrderID: "native-sl-" + armSHA, TakeProfitState: "NONE", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: arm.PositionVersion, ProtectedQtyRaw: arm.ProtectedQtyRaw, CustodyRef: plan.First.CustodyRef, CustodyVersion: plan.First.CustodyVersion, CustodySHA256: plan.First.CustodySHA256, OpeningEffectID: "original-opening-effect", OpeningReceiptSHA256: g.OpeningReceiptSHA256, Head: h, NativeTxID: "56"}
	ver := armNative.PositionVersion
	r := ConditionalSLOriginalReadbackV1{ArmOriginal: armRaw, GrantOriginal: grant, OwnerKeyDigest: digest(ownerModeDigestV3(p.OwnerSigner.Key)), OwnerSignature: protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), PolicyKeyDigest: digest(ownerModeDigestV3(p.PolicySigner.Key)), PolicySignature: protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant), OpeningRecoveryOriginal: openingRaw, RecoveryKeyDigest: digest(ownerModeDigestV3(p.OriginalRecoverySigner.Key)), RecoverySignature: protectSignV1(5, OwnerModeRecoveryDomainV3, openingRaw), GroupArmNativeOriginal: recoveryJSONV3(t, armNative), CurrentCheckpointKeyDigest: digest(ownerModeDigestV3(p.CheckpointSigner.Key)), GroupReadApprovalSignerRef: p.ReadApprovalSignerRef, GroupReadApprovalKeyDigest: digest(p.ReadApprovalKeySHA256), CurrentPositionVersion: &ver, CurrentPositionQty: armNative.ProtectedQtyRaw, CurrentCustodyRef: armNative.CustodyRef, CurrentCustodyVersion: armNative.CustodyVersion, CurrentCustodyDigest: digest(armNative.CustodySHA256)}
	slOriginalReadSealCurrentV1(t, &p, &r, 99, 120)
	dormantBase, e := EncodeConditionalSLOriginalReadbackV1(r, p, 100)
	if e != nil {
		t.Fatal(e)
	}
	dormantPin := p
	sealRoster := func(g ConditionalSLOriginalReadPinV1, base []byte, entries []SLIntentNativeCandidateV1) (ConditionalSLIntentRosterPinV1, ConditionalSLIntentRosterReadbackV1) {
		x := ConditionalSLIntentRosterPinV1{Group: g, RosterApprovalRef: "roster-approval", RosterSignerRef: "roster-reader", RosterKeySHA256: rnTestHash("roster external key"), ExpiresUnix: 108}
		a := slIntentRosterApprovalV1{1, x.RosterApprovalRef, g.GroupRef, g.ArmSHA256, g.Head.CheckpointRef, g.ReadApprovalSHA256, g.Head.WriterID, g.Head.WriterGeneration, g.Head.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", 108}
		ar := recoveryJSONV3(t, a)
		sig := bytes.Repeat([]byte{79}, 64)
		x.RosterApprovalSHA256 = ownerModeDigestV3(ar)
		x.RosterSignatureSHA256 = ownerModeDigestV3(sig)
		v := SLIntentNativeRosterV1{Version: 1, GroupRef: g.GroupRef, ArmSHA256: g.ArmSHA256, Head: g.Head, RosterApprovalSHA256: x.RosterApprovalSHA256, PositiveOnly: true, Intents: entries}
		return x, ConditionalSLIntentRosterReadbackV1{GroupOriginal: base, RosterOriginal: recoveryJSONV3(t, v), RosterApprovalOriginal: ar, RosterApprovalSignerRef: x.RosterSignerRef, RosterApprovalKeyDigest: digest(x.RosterKeySHA256), RosterApprovalSignature: sig}
	}
	pp, rr := sealRoster(dormantPin, dormantBase, []SLIntentNativeCandidateV1{})
	raw, e := EncodeConditionalSLIntentRosterReadbackV1(rr, pp, 100)
	if e != nil {
		t.Fatal("empty positive list", e)
	}
	_, vv, e := DecodeConditionalSLIntentRosterReadbackV1(raw, pp, 100)
	if e != nil || vv.AbsenceProven || vv.StateSigningAuthorized {
		t.Fatal("empty absence promotion")
	}

	state := ConditionalProtectionStateV1{Version: 1, SignerRef: p.GroupSigner.Ref, ArmSHA256: p.ArmSHA256, GroupRef: p.GroupRef, GroupVersion: 1, StopLossOrderID: armNative.StopLossOrderID, TakeProfitState: "NONE", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: ver, PositionQtyRaw: arm.ProtectedQtyRaw, ProtectedRemainingRaw: arm.ProtectedQtyRaw, CustodyRef: armNative.CustodyRef, CustodyVersion: armNative.CustodyVersion, CustodySHA256: armNative.CustodySHA256, Head: h, ObservedUnix: 99, ExpiresUnix: 115}
	mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: p.MarkSigner.Ref, Head: h, FrameSHA256: rnTestHash("actual mark frame"), PriceRaw: g.StopLossRaw, SourceMS: 99000, ObservedMS: 99500, ExpiresMS: 103000}
	sr, mr := recoveryJSONV3(t, state), recoveryJSONV3(t, mark)
	i := ConditionalProtectionIntentV1{Version: 1, ArmSHA256: armSHA, StateSHA256: ownerModeDigestV3(sr), GroupRef: arm.GroupRef, GroupVersion: 1, Role: "SL", WinningOrderID: armNative.StopLossOrderID, LotID: g.LotID, PositionVersion: ver, QtyRaw: receipt.QtyRaw, LimitRaw: g.StopMarketWorstRaw, MarkSHA256: ownerModeDigestV3(mr), ClosePlanSHA256: ownerModeDigestV3(closePlan), ActionRef: plan.ActionRef, EffectID: plan.EffectID, Head: h, NotBeforeMS: 100000, ExpiresMS: 103000}
	ir := recoveryJSONV3(t, i)
	r.IntentOriginal = ir
	r.StateOriginal = sr
	r.StateKeyDigest = digest(ownerModeDigestV3(p.GroupSigner.Key))
	r.StateSignature = protectSignV1(3, ConditionalProtectionStateDomainV1, sr)
	r.MarkOriginal = mr
	r.MarkKeyDigest = digest(ownerModeDigestV3(p.MarkSigner.Key))
	r.MarkSignature = protectSignV1(4, ConditionalProtectionMarkDomainV1, mr)
	r.ClosePlanOriginal = closePlan
	proofRows := []conditionalSLExitProofRowV1{}
	for k, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
		proofRows = append(proofRows, conditionalSLExitProofRowV1{Role: role, OwnerID: owners[k], SignerRef: "original-exit-" + role, KeySHA256: rnTestHash("original exit key " + role), Signature: bytes.Repeat([]byte{byte(k + 1)}, 64)})
	}
	r.CloseProofsOriginal = recoveryJSONV3(t, proofRows)
	r.CloseReceiptOriginal = closeReceipt
	r.ClosePostSourceOriginal = mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	r.ClosePostBookOriginal = mustDecodeRecoveryFixtureV3(f.r.PostBookBytes)
	ev := conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "approved-fixture-destination", PlanSHA256: i.ClosePlanSHA256, OutcomeSHA256: ownerModeDigestV3(closeReceipt), WriterID: h.WriterID, WriterGeneration: h.WriterGeneration}
	r.CloseOutboxOriginal = recoveryJSONV3(t, ev)
	tdoc := conditionalSLNativeTerminalV1{Version: 1, Kind: "STOCK_V3_SL_TERMINAL", ArmSHA256: armSHA, StateSHA256: i.StateSHA256, IntentSHA256: ownerModeDigestV3(ir), GroupRef: arm.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "SL", WinningOrderID: armNative.StopLossOrderID, ClosePlanSHA256: i.ClosePlanSHA256, CloseReceiptSHA256: ev.OutcomeSHA256, ActionRef: i.ActionRef, EffectID: i.EffectID, NativeDecisionMS: 100000, ClosedQtyRaw: receipt.QtyRaw, PositionQtyAfterRaw: state.PositionQtyRaw - receipt.QtyRaw, ProtectedRemainingRaw: 0, TakeProfitStateAfter: "NONE", StopLossStateAfter: "TERMINAL", PreHead: h, ActualPostSourceSequence: h.SourceSequence + 1, ActualPostBookSequence: h.BookSequence, ActualPostSourceSHA256: ownerModeDigestV3(r.ClosePostSourceOriginal), ActualPostBookSHA256: ownerModeDigestV3(r.ClosePostBookOriginal), OutboxSHA256: ownerModeDigestV3(r.CloseOutboxOriginal), NativeTxID: "57"}
	r.TerminalNativeOriginal = recoveryJSONV3(t, tdoc)
	p.Head.CheckpointRef = "new-current"
	p.Head.SourceSequence = tdoc.ActualPostSourceSequence
	p.Head.BookSequence = tdoc.ActualPostBookSequence
	p.Head.SourceSHA256 = tdoc.ActualPostSourceSHA256
	p.Head.BookSHA256 = tdoc.ActualPostBookSHA256
	version := receipt.Slice.Long.LotVersionAfter
	r.CurrentPositionVersion = &version
	r.CurrentPositionQty = tdoc.PositionQtyAfterRaw
	r.CurrentCustodyVersion++
	r.CurrentCustodyDigest = digest(rnTestHash("actual current custody"))
	slOriginalReadSealCurrentV1(t, &p, &r, 101, 120)
	terminalBase, e := EncodeConditionalSLOriginalReadbackV1(r, p, 105)
	if e != nil {
		t.Fatal("original terminal base", e)
	}
	c := SLIntentNativeCandidateV1{IntentSHA256: ownerModeDigestV3(r.IntentOriginal), GroupVersion: 1, ActionRef: i.ActionRef, EffectID: i.EffectID, ClosePlanSHA256: i.ClosePlanSHA256, ProofSHA256: ownerModeDigestV3(r.CloseProofsOriginal), IntentOriginal: r.IntentOriginal, StateOriginal: r.StateOriginal, StateKeyDigest: r.StateKeyDigest, StateSignature: r.StateSignature, MarkOriginal: r.MarkOriginal, MarkKeyDigest: r.MarkKeyDigest, MarkSignature: r.MarkSignature, ClosePlanOriginal: r.ClosePlanOriginal, CloseProofsOriginal: r.CloseProofsOriginal, ApprovalUntilMicros: 103000000, PlanApprovalUntilMicros: 120000000, Status: "ADMITTED_UNRESOLVED"}
	c2 := c
	plan2 := plan
	plan2.ActionRef = "exit-second-action"
	plan2.EffectID = "exit-second-effect"
	plan2.TradeID = "second-close"
	pl, e := EncodeAtomicV3ExitPlan(plan2)
	if e != nil {
		t.Fatal(e)
	}
	i2 := i
	i2.ActionRef = plan2.ActionRef
	i2.EffectID = plan2.EffectID
	i2.ClosePlanSHA256 = ownerModeDigestV3(pl)
	c2.IntentOriginal = recoveryJSONV3(t, i2)
	c2.IntentSHA256 = ownerModeDigestV3(c2.IntentOriginal)
	c2.ActionRef = i2.ActionRef
	c2.EffectID = i2.EffectID
	c2.ClosePlanSHA256 = i2.ClosePlanSHA256
	c2.ClosePlanOriginal = pl
	entries := []SLIntentNativeCandidateV1{c, c2}
	sort.Slice(entries, func(i, j int) bool { return entries[i].IntentSHA256 < entries[j].IntentSHA256 })
	pp, rr = sealRoster(dormantPin, dormantBase, entries)
	raw, e = EncodeConditionalSLIntentRosterReadbackV1(rr, pp, 105)
	if e != nil {
		t.Fatal("two historical expired unresolved intents", e)
	}
	_, vv, e = DecodeConditionalSLIntentRosterReadbackV1(raw, pp, 105)
	if e != nil || len(vv.Intents) != 2 || vv.AbsenceProven || vv.StateSigningAuthorized {
		t.Fatal("unresolved promotion", e)
	}
	vv.StateSigningAuthorized = true
	bad := rr
	bad.RosterOriginal = recoveryJSONV3(t, vv)
	if _, e = EncodeConditionalSLIntentRosterReadbackV1(bad, pp, 105); e == nil {
		t.Fatal("false state authority")
	}
	c.Status = "CONSUMED_NATIVE_ORIGINAL"
	c.Consumption = &SLIntentRosterConsumptionV1{tdoc.NativeTxID, ownerModeDigestV3(r.TerminalNativeOriginal), ownerModeDigestV3(r.CloseReceiptOriginal), ownerModeDigestV3(r.ClosePostSourceOriginal), ownerModeDigestV3(r.ClosePostBookOriginal), ownerModeDigestV3(r.CloseOutboxOriginal)}
	entries = []SLIntentNativeCandidateV1{c, c2}
	sort.Slice(entries, func(i, j int) bool { return entries[i].IntentSHA256 < entries[j].IntentSHA256 })
	pp, rr = sealRoster(p, terminalBase, entries)
	raw, e = EncodeConditionalSLIntentRosterReadbackV1(rr, pp, 105)
	if e != nil {
		t.Fatal("one actual terminal original plus unresolved prior", e)
	}
	_, vv, e = DecodeConditionalSLIntentRosterReadbackV1(raw, pp, 105)
	if e != nil || len(vv.Intents) != 2 {
		t.Fatal(e)
	}
	for j := range vv.Intents {
		if vv.Intents[j].Consumption != nil {
			vv.Intents[j].Consumption.NativeTxID = "999"
		}
	}
	bad = rr
	bad.RosterOriginal = recoveryJSONV3(t, vv)
	if _, e = EncodeConditionalSLIntentRosterReadbackV1(bad, pp, 105); e == nil {
		t.Fatal("false original transaction")
	}
}
