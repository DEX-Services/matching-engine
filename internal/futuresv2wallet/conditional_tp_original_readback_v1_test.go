package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
)

func TestConditionalTPOriginalArmAndPairedV1(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "PARTIAL_PAIRED_CLOSE")
	plan, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	// The ordinary surviving row is placed on the taker's own side, so
	// it never displaces this independently verified earliest resting TP.
	bRaw := mustDecodeRecoveryFixtureV3(f.r.PostBookBytes)
	sRaw := mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	var book ownerModeRecoveryBookImageV3
	json.Unmarshal(bRaw, &book)
	var surv OwnerModeRecoveryBookRowV3
	json.Unmarshal(book.Orders[0], &surv)
	surv.Side = "LONG"
	book.Orders = recoveryRowsV3(t, surv)
	bRaw = recoveryJSONV3(t, book)
	oldPlanSHA := ownerModeDigestV3(f.plan)
	oldRec := mustDecodeRecoveryFixtureV3(f.r.OutcomeBytes)
	oldRecSHA := ownerModeDigestV3(oldRec)
	oldBookSHA := plan.BookSHA256
	plan.BookSHA256 = ownerModeDigestV3(bRaw)
	closePlan, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	rec, e := DecodeAtomicV3ExitReceipt(oldRec, f.plan)
	if e != nil {
		t.Fatal(e)
	}
	rec.PlanSHA256 = ownerModeDigestV3(closePlan)
	closeRec := recoveryJSONV3(t, rec)
	sRaw = bytes.ReplaceAll(sRaw, []byte(oldPlanSHA), []byte(rec.PlanSHA256))
	sRaw = bytes.ReplaceAll(sRaw, []byte(oldRecSHA), []byte(ownerModeDigestV3(closeRec)))
	sRaw = bytes.ReplaceAll(sRaw, []byte(oldBookSHA), []byte(plan.BookSHA256))
	h := ConditionalProtectionHeadV1{plan.ReleaseRef, plan.ReleaseEpoch, plan.Symbol, plan.WriterID, plan.WriterGeneration, rnTestHash("lease"), plan.CheckpointRef, plan.SourceSequence, plan.BookSequence, plan.SourceSHA256, plan.BookSHA256}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, OwnerID: plan.First.OwnerID, ParentOrderID: plan.First.OrderID, TradeID: "opening-long", LotID: plan.First.LotID, PositionSide: "LONG", OpeningPlanSHA256: rnTestHash("opening plan"), OpeningOutcomeSHA256: rnTestHash("opening outcome"), OpeningReceiptSHA256: rnTestHash("opening receipt"), EntryReferenceRaw: 9000000000, EntryReferenceSHA256: rnTestHash("entry"), TakeProfitRaw: plan.PriceRaw, StopLossRaw: 8000000000, StopMarketWorstRaw: 8000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: plan.First.PolicyRef, PolicySHA256: plan.First.PolicySHA256, ObservedUnix: 90, ExpiresUnix: 115}
	gr, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	refs, _ := json.Marshal([]string{g.ReleaseRef, strconv.FormatInt(g.ReleaseEpoch, 10), g.Symbol, g.OwnerID, g.ParentOrderID, g.TradeID})
	id := ownerModeDigestV3(refs)
	arm := ConditionalProtectionArmProposalV1{Version: 1, GrantSHA256: ownerModeDigestV3(gr), GroupRef: "protection-" + id, TakeProfitRef: "tp-" + id, StopLossRef: "sl-" + id, OwnerID: g.OwnerID, PositionSide: g.PositionSide, ReduceSide: "SHORT", ReduceOnly: true, TakeProfitKind: "LIMIT_GTC", TakeProfitLimitRaw: g.TakeProfitRaw, StopLossKind: "STOP_MARKET_IOC", StopLossTriggerRaw: g.StopLossRaw, StopMarketWorstRaw: g.StopMarketWorstRaw, MaxPriceRaw: g.MaxPriceRaw, TickRaw: g.TickRaw, OpeningQtyRaw: plan.First.QtyRaw, PositionVersion: plan.First.Version, ProtectedQtyRaw: plan.First.QtyRaw, Head: h}
	ar := recoveryJSONV3(t, arm)
	armSHA := ownerModeDigestV3(ar)
	p := ConditionalTPOriginalPinV1{GroupRef: arm.GroupRef, OwnerID: g.OwnerID, LotID: g.LotID, ArmSHA256: armSHA, EntryReferenceSHA256: g.EntryReferenceSHA256, OwnerSigner: protectPinV1(1, "owner"), PolicySigner: protectPinV1(2, "policy"), GroupSigner: protectPinV1(3, "group"), MarkSigner: protectPinV1(4, "mark"), OriginalRecoverySigner: protectPinV1(5, "opening-recovery"), CurrentBaseSigner: protectPinV1(6, "base"), ReadApprovalSignerRef: "read-approver", ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(7, "read").Key), ExpiresUnix: 110}
	dig := func(s string) []byte {
		x, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	key := func(p OwnerFeeSignerPinV1) []byte { return dig(ownerModeDigestV3(p.Key)) }
	sign := func(x byte) []byte { return bytes.Repeat([]byte{x}, 64) }
	r := ConditionalTPOriginalReadbackV1{ArmOriginal: ar, GrantOriginal: gr, OwnerSignerRef: p.OwnerSigner.Ref, OwnerKeyDigest: key(p.OwnerSigner), OwnerSignature: protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", gr), PolicySignerRef: p.PolicySigner.Ref, PolicyKeyDigest: key(p.PolicySigner), PolicySignature: protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", gr), GroupSignerRef: p.GroupSigner.Ref, GroupKeyDigest: key(p.GroupSigner), MarkSignerRef: p.MarkSigner.Ref, MarkKeyDigest: key(p.MarkSigner), RecoverySignerRef: p.OriginalRecoverySigner.Ref, RecoveryKeyDigest: key(p.OriginalRecoverySigner), EntryReferenceProofDigest: dig(g.EntryReferenceSHA256), CurrentGroupVersion: 1, CurrentGroupLotVersion: plan.First.Version, CurrentGroupLotRemaining: plan.First.QtyRaw, CurrentProtectedRemaining: plan.First.QtyRaw, CurrentTPState: "RESTING", CurrentSLState: "ARMED", CurrentLotID: g.LotID, CurrentLotPresent: true, CurrentActualLotVersion: &plan.First.Version, CurrentActualLotQty: plan.First.QtyRaw, CurrentCustodyRef: plan.First.CustodyRef, CurrentCustodyVersion: plan.First.CustodyVersion, CurrentCustodyDigest: dig(plan.First.CustodySHA256)}
	opening := OwnerModeRecoveryManifestV3{Version: 3, SignerRef: p.OriginalRecoverySigner.Ref, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: h.CheckpointRef, PlanSHA256: g.OpeningPlanSHA256, OutcomeSHA256: g.OpeningOutcomeSHA256, CurrentSourceSequence: h.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: h.SourceSHA256, CurrentBookSHA256: h.BookSHA256, ObservedUnix: 95, ExpiresUnix: 110}
	r.OpeningRecoveryOriginal = recoveryJSONV3(t, opening)
	r.RecoverySignature = protectSignV1(5, OwnerModeRecoveryDomainV3, r.OpeningRecoveryOriginal)
	ord := tpCombinedRowV1{"ORDINARY_OPEN", surv.ID, surv.Account, surv.Side, surv.PriceRaw, surv.RemainingRaw, surv.CreatedNS, surv.Version, "", "", 0, false}
	tp := tpCombinedRowV1{"REDUCE_ONLY_PROTECTION", "native-tp-" + armSHA, g.OwnerID, "SHORT", g.TakeProfitRaw, arm.ProtectedQtyRaw, 99000000000, 1, p.GroupRef, p.LotID, arm.PositionVersion, true}
	combined := func(h ConditionalProtectionHeadV1, seq int64, rows ...tpCombinedRowV1) []byte {
		return recoveryJSONV3(t, tpCombinedBookV1{1, ConditionalTPCombinedTypeV1, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, seq, rows})
	}
	compKey := dig(rnTestHash("combined independently configured key"))
	compRef := "configured-combined"
	ccp := func(h ConditionalProtectionHeadV1, ref string, seq int64, b []byte) []byte {
		return recoveryJSONV3(t, tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, ref, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, seq, ownerModeDigestV3(b), compRef, hex.EncodeToString(compKey), 120})
	}
	r.ArmCombinedPre = combined(h, 2, ord)
	r.ArmCombinedPost = combined(h, 3, ord, tp)
	r.ArmCombinedCheckpointOriginal = ccp(h, "arm-combined", 2, r.ArmCombinedPre)
	r.ArmCombinedCheckpointSignerRef = compRef
	r.ArmCombinedCheckpointKeyDigest = compKey
	r.ArmCombinedCheckpointSignature = sign(31)
	n := tpNativeArmV1{1, "STOCK_COMBINED_TP_ARM", armSHA, p.GroupRef, 1, tp.ID, "RESTING", "native-sl-" + armSHA, "ARMED", p.OwnerID, p.LotID, arm.PositionVersion, arm.ProtectedQtyRaw, plan.First.CustodyRef, plan.First.CustodyVersion, plan.First.CustodySHA256, "actual-opening-effect", g.OpeningReceiptSHA256, h, "arm-combined", ownerModeDigestV3(r.ArmCombinedPre), 3, tp.CreatedNS, "100"}
	r.GroupArmOriginal = recoveryJSONV3(t, n)
	seal := func(h ConditionalProtectionHeadV1, ref string, seq int64, b []byte, observed int64) {
		r.CurrentCombinedCheckpointOriginal = ccp(h, ref, seq, b)
		r.CurrentCombinedCheckpointSignerRef = compRef
		r.CurrentCombinedCheckpointKeyDigest = compKey
		r.CurrentCombinedCheckpointSignature = sign(32)
		p.Current = ConditionalTPCurrentPinV1{h, ref, seq, ownerModeDigestV3(b), compRef, hex.EncodeToString(compKey), ownerModeDigestV3(r.CurrentCombinedCheckpointOriginal), ownerModeDigestV3(r.CurrentCombinedCheckpointSignature), 120}
		cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: h.CheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: observed, ExpiresUnix: 130}
		r.CurrentBaseCheckpointOriginal = recoveryJSONV3(t, cp)
		r.CurrentBaseCheckpointSignerRef = p.CurrentBaseSigner.Ref
		r.CurrentBaseCheckpointKeyDigest = key(p.CurrentBaseSigner)
		r.CurrentBaseCheckpointSignature = protectSignV1(6, nativeStockCheckpointDomainV1, r.CurrentBaseCheckpointOriginal)
		p.CurrentBaseManifestSHA256 = ownerModeDigestV3(r.CurrentBaseCheckpointOriginal)
		ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, ref, p.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", 110}
		r.CurrentGroupReadApprovalOriginal = recoveryJSONV3(t, ra)
		r.CurrentGroupReadSignerRef = p.ReadApprovalSignerRef
		r.CurrentGroupReadKeyDigest = dig(p.ReadApprovalKeySHA256)
		r.CurrentGroupReadSignature = sign(33)
		p.ReadApprovalSHA256 = ownerModeDigestV3(r.CurrentGroupReadApprovalOriginal)
		p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.CurrentGroupReadSignature)
	}
	seal(h, "current-arm", 3, r.ArmCombinedPost, 99)
	raw, e := EncodeConditionalTPOriginalReadbackV1(r, p, 100)
	if e != nil {
		t.Fatal("arm original", e)
	}
	if _, e = DecodeConditionalTPOriginalReadbackV1(raw, p, 100); e != nil {
		t.Fatal(e)
	}
	bad := r
	bad.IntentOriginal = []byte("{}")
	if _, e = EncodeConditionalTPOriginalReadbackV1(bad, p, 100); e == nil {
		t.Fatal("arm only extra original accepted")
	}
	// An actual paired TP partial closes one slice and cancels dormant SL once.
	p.ActionRef = plan.ActionRef
	r.ActionCombinedPre = r.ArmCombinedPost
	r.ActionCombinedCheckpointOriginal = ccp(h, "action-combined", 3, r.ActionCombinedPre)
	r.ActionCombinedCheckpointSignerRef = &compRef
	r.ActionCombinedCheckpointKeyDigest = compKey
	r.ActionCombinedCheckpointSignature = sign(41)
	s := ConditionalProtectionStateV1{Version: 1, SignerRef: p.GroupSigner.Ref, ArmSHA256: armSHA, GroupRef: p.GroupRef, GroupVersion: 1, TakeProfitOrderID: n.TakeProfitOrderID, StopLossOrderID: n.StopLossOrderID, TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: p.OwnerID, LotID: p.LotID, PositionVersion: plan.First.Version, PositionQtyRaw: plan.First.QtyRaw, ProtectedRemainingRaw: plan.First.QtyRaw, CustodyRef: plan.First.CustodyRef, CustodyVersion: plan.First.CustodyVersion, CustodySHA256: plan.First.CustodySHA256, Head: h, ObservedUnix: 99, ExpiresUnix: 110}
	r.StateOriginal = recoveryJSONV3(t, s)
	r.StateKeyDigest = key(p.GroupSigner)
	r.StateSignature = protectSignV1(3, ConditionalProtectionStateDomainV1, r.StateOriginal)
	i := ConditionalProtectionIntentV1{Version: 1, ArmSHA256: armSHA, StateSHA256: ownerModeDigestV3(r.StateOriginal), GroupRef: p.GroupRef, GroupVersion: 1, Role: "TP", WinningOrderID: n.TakeProfitOrderID, SiblingOrderID: n.StopLossOrderID, LotID: p.LotID, PositionVersion: s.PositionVersion, QtyRaw: rec.QtyRaw, LimitRaw: g.TakeProfitRaw, ClosePlanSHA256: ownerModeDigestV3(closePlan), ActionRef: plan.ActionRef, EffectID: plan.EffectID, Head: h, NotBeforeMS: 100000, ExpiresMS: 105000}
	r.IntentOriginal = recoveryJSONV3(t, i)
	r.ClosePlanOriginal = closePlan
	r.CloseReceiptOriginal = closeRec
	r.ClosePostSourceOriginal = sRaw
	r.ClosePostBookOriginal = bRaw
	rows := []conditionalSLExitProofRowV1{}
	for k, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
		rows = append(rows, conditionalSLExitProofRowV1{role, owners[k], "original-" + role, rnTestHash("original key " + role), sign(byte(k + 10))})
	}
	r.CloseProofsOriginal = recoveryJSONV3(t, rows)
	r.MatchSignerRef = &rows[4].SignerRef
	r.MatchKeyDigest = dig(rows[4].KeySHA256)
	r.MatchSignature = sign(45)
	r.MatchOriginal = recoveryJSONV3(t, tpNativeMatchV1{1, "ACTUAL_PAIRED_TP_MATCH", "action-combined", ownerModeDigestV3(r.ActionCombinedPre), p.GroupRef, n.TakeProfitOrderID, 1, plan.Second.LotID, plan.Second.Version, plan.Second.LimitRaw, rec.QtyRaw, rec.QtyRaw, g.TakeProfitRaw, i.ClosePlanSHA256})
	r.CloseOutboxOriginal = recoveryJSONV3(t, conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "fixture-destination", PlanSHA256: i.ClosePlanSHA256, OutcomeSHA256: ownerModeDigestV3(closeRec), WriterID: h.WriterID, WriterGeneration: h.WriterGeneration})
	var src ownerModeRecoverySourceImageV3
	if e := json.Unmarshal(sRaw, &src); e != nil {
		t.Fatal(e)
	}
	for ix, raw := range src.Outbox {
		var x ownerModeRecoveryEventV3
		json.Unmarshal(raw, &x)
		if x.PlanSHA256 == i.ClosePlanSHA256 {
			x.EventSHA256 = ownerModeDigestV3(r.CloseOutboxOriginal)
			src.Outbox[ix] = recoveryJSONV3(t, x)
		}
	}
	sRaw = recoveryJSONV3(t, src)
	r.ClosePostSourceOriginal = sRaw
	r.SiblingCancelOriginal = recoveryJSONV3(t, tpNativeSiblingV1{1, "ACTUAL_DORMANT_SL_OCO_CANCEL", p.GroupRef, 1, 2, n.StopLossOrderID, "ARMED", "CANCELED", ownerModeDigestV3(closeRec), "101"})
	postHead := h
	postHead.SourceSequence++
	postHead.SourceSHA256 = ownerModeDigestV3(sRaw)
	postHead.BookSHA256 = ownerModeDigestV3(bRaw)
	postHead.CheckpointRef = "post-checkpoint"
	tp.OrderVersion = 2
	tp.LotVersion++
	tp.RemainingRaw -= rec.QtyRaw
	r.ActionCombinedPost = combined(postHead, 4, ord, tp)
	a := tpNativeActionV1{Version: 1, Kind: "STOCK_COMBINED_TP_PAIRED", ArmSHA256: armSHA, StateSHA256: i.StateSHA256, IntentSHA256: ownerModeDigestV3(r.IntentOriginal), MatchProofSHA256: ownerModeDigestV3(r.MatchOriginal), GroupRef: p.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "TP", WinningOrderID: n.TakeProfitOrderID, CanceledSiblingID: n.StopLossOrderID, SiblingCancelReceiptSHA256: ownerModeDigestV3(r.SiblingCancelOriginal), ClosePlanSHA256: i.ClosePlanSHA256, CloseReceiptSHA256: ownerModeDigestV3(closeRec), ActionRef: i.ActionRef, EffectID: i.EffectID, NativeDecisionMS: 100000, ClosedQtyRaw: rec.QtyRaw, PositionQtyAfterRaw: tp.RemainingRaw, ProtectedRemainingRaw: tp.RemainingRaw, TakeProfitStateAfter: "RESTING", StopLossStateAfter: "CANCELED", PreHead: h, ActualPostSourceSequence: postHead.SourceSequence, ActualPostBookSequence: postHead.BookSequence, ActualPostSourceSHA256: postHead.SourceSHA256, ActualPostBookSHA256: postHead.BookSHA256, CombinedCheckpointRef: "action-combined", CombinedPreSHA256: ownerModeDigestV3(r.ActionCombinedPre), CombinedPostSHA256: ownerModeDigestV3(r.ActionCombinedPost), ConditionalSequenceBefore: 3, ConditionalSequenceAfter: 4, OutboxSHA256: ownerModeDigestV3(r.CloseOutboxOriginal), NativeTxID: "101"}
	r.GroupActionOriginal = recoveryJSONV3(t, a)
	r.CurrentGroupVersion = 2
	r.CurrentGroupLotVersion = tp.LotVersion
	r.CurrentGroupLotRemaining = tp.RemainingRaw
	r.CurrentProtectedRemaining = tp.RemainingRaw
	r.CurrentTPState = "RESTING"
	r.CurrentSLState = "CANCELED"
	r.CurrentWinnerRole = "TP"
	v := tp.LotVersion
	r.CurrentActualLotVersion = &v
	r.CurrentActualLotQty = tp.RemainingRaw
	r.CurrentCustodyVersion++
	for _, b := range src.Custody {
		var c ownerModeRecoveryCustodyV3
		json.Unmarshal(b, &c)
		if c.OwnerID == p.OwnerID {
			r.CurrentCustodyDigest = dig(c.CustodySHA256)
		}
	}
	seal(postHead, "current-after", 4, r.ActionCombinedPost, 101)
	raw, e = EncodeConditionalTPOriginalReadbackV1(r, p, 105)
	if e != nil {
		t.Fatal("paired original", e)
	}
	if _, e = DecodeConditionalTPOriginalReadbackV1(raw, p, 105); e != nil {
		t.Fatal(e)
	}
	bad = r
	bad.CurrentGroupLotRemaining++
	if _, e = EncodeConditionalTPOriginalReadbackV1(bad, p, 105); e == nil {
		t.Fatal("false current residual")
	}
	bad = r
	bad.MatchSignerRef = &p.GroupSigner.Ref
	if _, e = EncodeConditionalTPOriginalReadbackV1(bad, p, 105); e == nil {
		t.Fatal("match role alias")
	}
	bad = r
	bad.CloseOutboxOriginal = append([]byte(nil), r.CloseOutboxOriginal...)
	bad.CloseOutboxOriginal[0] ^= 1
	if _, e = EncodeConditionalTPOriginalReadbackV1(bad, p, 105); e == nil {
		t.Fatal("false outbox original")
	}
	bad = r
	bad.SiblingCancelOriginal = nil
	if _, e = EncodeConditionalTPOriginalReadbackV1(bad, p, 105); e == nil {
		t.Fatal("missing actual sibling cancellation")
	}
}
