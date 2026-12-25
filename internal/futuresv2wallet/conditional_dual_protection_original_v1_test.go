package futuresv2wallet

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
)

func TestConditionalDualProtectionOwnOriginalV1(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "PARTIAL_PAIRED_CLOSE")
	plan, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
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
	ev := recoveryJSONV3(t, conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "fixture-destination", PlanSHA256: rec.PlanSHA256, OutcomeSHA256: ownerModeDigestV3(closeRec), WriterID: h.WriterID, WriterGeneration: h.WriterGeneration})
	var src ownerModeRecoverySourceImageV3
	json.Unmarshal(sRaw, &src)
	for ix, raw := range src.Outbox {
		var x ownerModeRecoveryEventV3
		json.Unmarshal(raw, &x)
		if x.PlanSHA256 == rec.PlanSHA256 {
			x.EventSHA256 = ownerModeDigestV3(ev)
			src.Outbox[ix] = recoveryJSONV3(t, x)
		}
	}
	sRaw = recoveryJSONV3(t, src)
	postHead := h
	postHead.SourceSequence++
	postHead.SourceSHA256 = ownerModeDigestV3(sRaw)
	postHead.CheckpointRef = "post-checkpoint"
	dig := func(s string) []byte {
		x, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	key := func(p OwnerFeeSignerPinV1) []byte { return dig(ownerModeDigestV3(p.Key)) }
	sign := func(n byte) []byte { return bytes.Repeat([]byte{n}, 64) }
	ck := dig(rnTestHash("combined independent key"))
	cref := "combined-signer"
	type ownFixture struct {
		p      ConditionalDualProtectionOriginalPinV1
		r      ConditionalDualProtectionOriginalReadbackV1
		grant  ConditionalProtectionArmGrantV1
		state  ConditionalProtectionStateV1
		intent ConditionalProtectionIntentV1
		row    tpCombinedRowV1
		leg    dualNativeLegV1
	}
	mk := func(role string, leg AtomicV3ExitLeg, seed byte, entry, tp, sl, worst int64, created int64) ownFixture {
		x := ownFixture{}
		grant := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, OwnerID: leg.OwnerID, ParentOrderID: leg.OrderID, TradeID: "opening-long", LotID: leg.LotID, PositionSide: leg.Side, OpeningPlanSHA256: rnTestHash(role + " opening plan"), OpeningOutcomeSHA256: rnTestHash(role + " opening outcome"), OpeningReceiptSHA256: rnTestHash(role + " opening receipt"), EntryReferenceRaw: entry, EntryReferenceSHA256: rnTestHash(role + " entry"), TakeProfitRaw: tp, StopLossRaw: sl, StopMarketWorstRaw: worst, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: leg.PolicyRef, PolicySHA256: leg.PolicySHA256, ObservedUnix: 90, ExpiresUnix: 115}
		reduce := "SHORT"
		if leg.Side == "SHORT" {
			grant.TradeID = "opening-short"
			reduce = "LONG"
		}
		x.grant = grant
		gr, e := EncodeConditionalProtectionArmGrantV1(grant)
		if e != nil {
			t.Fatal(role, e)
		}
		refs, _ := json.Marshal([]string{grant.ReleaseRef, strconv.FormatInt(grant.ReleaseEpoch, 10), grant.Symbol, grant.OwnerID, grant.ParentOrderID, grant.TradeID})
		id := ownerModeDigestV3(refs)
		arm := ConditionalProtectionArmProposalV1{Version: 1, GrantSHA256: ownerModeDigestV3(gr), GroupRef: "protection-" + id, TakeProfitRef: "tp-" + id, StopLossRef: "sl-" + id, OwnerID: grant.OwnerID, PositionSide: grant.PositionSide, ReduceSide: reduce, ReduceOnly: true, TakeProfitKind: "LIMIT_GTC", TakeProfitLimitRaw: tp, StopLossKind: "STOP_MARKET_IOC", StopLossTriggerRaw: sl, StopMarketWorstRaw: worst, MaxPriceRaw: grant.MaxPriceRaw, TickRaw: grant.TickRaw, OpeningQtyRaw: leg.QtyRaw, PositionVersion: leg.Version, ProtectedQtyRaw: leg.QtyRaw, Head: h}
		ar := recoveryJSONV3(t, arm)
		sha := ownerModeDigestV3(ar)
		group := ConditionalTPOriginalPinV1{GroupRef: arm.GroupRef, ActionRef: plan.ActionRef, OwnerID: grant.OwnerID, LotID: grant.LotID, ArmSHA256: sha, EntryReferenceSHA256: grant.EntryReferenceSHA256, OwnerSigner: protectPinV1(seed, role+"-owner"), PolicySigner: protectPinV1(seed+1, role+"-policy"), GroupSigner: protectPinV1(seed+2, role+"-group"), MarkSigner: protectPinV1(seed+3, role+"-mark"), OriginalRecoverySigner: protectPinV1(seed+4, role+"-recovery"), CurrentBaseSigner: protectPinV1(40, "base"), ReadApprovalSignerRef: role + "-read", ReadApprovalKeySHA256: rnTestHash(role + " independent read key"), ExpiresUnix: 110}
		x.p = ConditionalDualProtectionOriginalPinV1{group, role, ar, gr, protectSignV1(seed, ConditionalProtectionArmDomainV1+"owner\n", gr), protectSignV1(seed+1, ConditionalProtectionArmDomainV1+"policy\n", gr)}
		x.row = tpCombinedRowV1{"REDUCE_ONLY_PROTECTION", "native-tp-" + sha, grant.OwnerID, reduce, tp, leg.QtyRaw, created, 1, group.GroupRef, group.LotID, leg.Version, true}
		slID := "native-sl-" + sha
		x.state = ConditionalProtectionStateV1{Version: 1, SignerRef: group.GroupSigner.Ref, ArmSHA256: sha, GroupRef: group.GroupRef, GroupVersion: 1, TakeProfitOrderID: x.row.ID, StopLossOrderID: slID, TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: group.OwnerID, LotID: group.LotID, PositionVersion: leg.Version, PositionQtyRaw: leg.QtyRaw, ProtectedRemainingRaw: leg.QtyRaw, CustodyRef: leg.CustodyRef, CustodyVersion: leg.CustodyVersion, CustodySHA256: leg.CustodySHA256, Head: h, ObservedUnix: 99, ExpiresUnix: 110}
		x.r.StateOriginal = recoveryJSONV3(t, x.state)
		x.r.StateKeyDigest = key(group.GroupSigner)
		x.r.StateSignature = protectSignV1(seed+2, ConditionalProtectionStateDomainV1, x.r.StateOriginal)
		win, sib, limit := x.row.ID, slID, tp
		sr, sb := "SL", "ARMED"
		posAfter := leg.QtyRaw - rec.QtyRaw
		prot, ts, ss := posAfter, "RESTING", "CANCELED"
		markSHA := ""
		if role == "SL" {
			win, sib, limit = slID, x.row.ID, worst
			sr, sb = "TP", "RESTING"
			prot, ts, ss = 0, "CANCELED", "TERMINAL"
			mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: group.MarkSigner.Ref, Head: h, FrameSHA256: rnTestHash("actual mark"), PriceRaw: sl, SourceMS: 99000, ObservedMS: 99500, ExpiresMS: 103000}
			x.r.MarkOriginal = recoveryJSONV3(t, mark)
			x.r.MarkKeyDigest = key(group.MarkSigner)
			x.r.MarkSignature = protectSignV1(seed+3, ConditionalProtectionMarkDomainV1, x.r.MarkOriginal)
			markSHA = ownerModeDigestV3(x.r.MarkOriginal)
		}
		x.intent = ConditionalProtectionIntentV1{Version: 1, ArmSHA256: sha, StateSHA256: ownerModeDigestV3(x.r.StateOriginal), GroupRef: group.GroupRef, GroupVersion: 1, Role: role, WinningOrderID: win, SiblingOrderID: sib, LotID: group.LotID, PositionVersion: leg.Version, QtyRaw: rec.QtyRaw, LimitRaw: limit, MarkSHA256: markSHA, ClosePlanSHA256: rec.PlanSHA256, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Head: h, NotBeforeMS: 100000, ExpiresMS: 103000}
		x.r.IntentOriginal = recoveryJSONV3(t, x.intent)
		x.r.SiblingCancelOriginal = recoveryJSONV3(t, dualNativeSiblingV1{1, "ACTUAL_DUAL_PROTECTION_OCO_CANCEL", group.GroupRef, 1, 2, sib, sr, sb, "CANCELED", ownerModeDigestV3(closeRec), "302"})
		x.leg = dualNativeLegV1{Version: 1, Kind: "STOCK_COMBINED_DUAL_PROTECTION_LEG", ArmSHA256: sha, StateSHA256: x.intent.StateSHA256, IntentSHA256: ownerModeDigestV3(x.r.IntentOriginal), GroupRef: group.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: role, WinningOrderID: win, CanceledSiblingID: sib, SiblingCancelReceiptSHA256: ownerModeDigestV3(x.r.SiblingCancelOriginal), ClosePlanSHA256: rec.PlanSHA256, CloseReceiptSHA256: ownerModeDigestV3(closeRec), ActionRef: plan.ActionRef, EffectID: plan.EffectID, NativeDecisionMS: 100000, ClosedQtyRaw: rec.QtyRaw, PositionQtyAfterRaw: posAfter, ProtectedRemainingRaw: prot, TakeProfitStateAfter: ts, StopLossStateAfter: ss, PreHead: h, ActualPostSourceSequence: postHead.SourceSequence, ActualPostBookSequence: postHead.BookSequence, ActualPostSourceSHA256: postHead.SourceSHA256, ActualPostBookSHA256: postHead.BookSHA256, OutboxSHA256: ownerModeDigestV3(ev), NativeTxID: "302"}
		x.r.LegOriginal = recoveryJSONV3(t, x.leg)
		x.r.CurrentGroupVersion = 2
		x.r.CurrentGroupLotVersion = leg.Version + 1
		x.r.CurrentGroupLotRemaining = posAfter
		x.r.CurrentProtectedRemaining = prot
		x.r.CurrentTPState = ts
		x.r.CurrentSLState = ss
		x.r.CurrentWinnerRole = role
		x.r.CurrentLotID = leg.LotID
		x.r.CurrentLotPresent = true
		v := leg.Version + 1
		x.r.CurrentActualLotVersion = &v
		x.r.CurrentActualLotQty = posAfter
		x.r.CurrentCustodyRef = leg.CustodyRef
		x.r.CurrentCustodyVersion = leg.CustodyVersion + 1
		for _, b := range src.Custody {
			var c ownerModeRecoveryCustodyV3
			json.Unmarshal(b, &c)
			if c.OwnerID == leg.OwnerID {
				x.r.CurrentCustodyDigest = dig(c.CustodySHA256)
			}
		}
		return x
	}
	tp := mk("TP", plan.First, 1, 9000000000, 10000000000, 8000000000, 8000000000, 99000000000)
	sl := mk("SL", *plan.Second, 11, 8000000000, 7000000000, 9000000000, 10000000000, 99000000001)
	ord := tpCombinedRowV1{"ORDINARY_OPEN", surv.ID, surv.Account, surv.Side, surv.PriceRaw, surv.RemainingRaw, surv.CreatedNS, surv.Version, "", "", 0, false}
	combined := func(h ConditionalProtectionHeadV1, seq int64, rows ...tpCombinedRowV1) []byte {
		return recoveryJSONV3(t, tpCombinedBookV1{1, ConditionalTPCombinedTypeV1, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, seq, rows})
	}
	pre := combined(h, 7, ord, tp.row, sl.row)
	tpAfter := tp.row
	tpAfter.OrderVersion++
	tpAfter.LotVersion++
	tpAfter.RemainingRaw -= rec.QtyRaw
	post := combined(postHead, 8, ord, tpAfter)
	match := recoveryJSONV3(t, dualNativeMatchV1{1, "ACTUAL_DUAL_PROTECTION_PAIRED_MATCH", "original-combined", ownerModeDigestV3(pre), sl.p.Group.GroupRef, 1, sl.leg.WinningOrderID, sl.p.Group.LotID, sl.state.PositionVersion, tp.p.Group.GroupRef, 1, tp.row.ID, tp.p.Group.LotID, tp.state.PositionVersion, rec.QtyRaw, rec.QtyRaw, plan.PriceRaw, rec.PlanSHA256})
	header := recoveryJSONV3(t, dualNativeHeaderV1{1, "STOCK_COMBINED_DUAL_PROTECTION_PAIRED", plan.ActionRef, plan.EffectID, rec.PlanSHA256, ownerModeDigestV3(closeRec), ownerModeDigestV3(match), rec.QtyRaw, 100000, sl.p.Group.GroupRef, tp.p.Group.GroupRef, ownerModeDigestV3(sl.r.LegOriginal), ownerModeDigestV3(tp.r.LegOriginal), "original-combined", 7, 8, ownerModeDigestV3(pre), ownerModeDigestV3(post), postHead.SourceSHA256, postHead.BookSHA256, ownerModeDigestV3(ev), "302"})
	proofs := []conditionalSLExitProofRowV1{}
	for k, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owners := []string{plan.First.OwnerID, plan.Second.OwnerID, "", plan.Clearing.OwnerID, ""}
		proofs = append(proofs, conditionalSLExitProofRowV1{role, owners[k], "original-" + role, rnTestHash("original key " + role), sign(byte(k + 50))})
	}
	ccp := func(h ConditionalProtectionHeadV1, ref string, seq int64, b []byte) []byte {
		return recoveryJSONV3(t, tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, ref, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, seq, ownerModeDigestV3(b), cref, hex.EncodeToString(ck), 120})
	}
	for _, x := range []*ownFixture{&sl, &tp} {
		r := &x.r
		p := &x.p.Group
		r.DualHeaderOriginal = header
		r.MatchOriginal = match
		r.MatchSignerRef = proofs[4].SignerRef
		r.MatchKeyDigest = dig(proofs[4].KeySHA256)
		r.MatchSignature = sign(42)
		r.ClosePlanOriginal = closePlan
		r.CloseProofsOriginal = recoveryJSONV3(t, proofs)
		r.CloseReceiptOriginal = closeRec
		r.ClosePostSourceOriginal = sRaw
		r.ClosePostBookOriginal = bRaw
		r.CloseOutboxOriginal = ev
		r.CombinedPre = pre
		r.CombinedPost = post
		r.OriginalCombinedCheckpoint = ccp(h, "original-combined", 7, pre)
		r.OriginalCombinedSignerRef = cref
		r.OriginalCombinedKeyDigest = ck
		r.OriginalCombinedSignature = sign(30)
		r.CurrentCombinedCheckpoint = ccp(postHead, "current-combined", 8, post)
		r.CurrentCombinedSignerRef = cref
		r.CurrentCombinedKeyDigest = ck
		r.CurrentCombinedSignature = sign(31)
		p.Current = ConditionalTPCurrentPinV1{postHead, "current-combined", 8, ownerModeDigestV3(post), cref, hex.EncodeToString(ck), ownerModeDigestV3(r.CurrentCombinedCheckpoint), ownerModeDigestV3(r.CurrentCombinedSignature), 120}
		base := NativePlanCheckpointV1{Version: 3, CheckpointRef: postHead.CheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: postHead.SourceSequence, BookSequence: postHead.BookSequence, SourceSHA256: postHead.SourceSHA256, BookSHA256: postHead.BookSHA256, ObservedUnix: 101, ExpiresUnix: 130}
		r.CurrentBaseCheckpoint = recoveryJSONV3(t, base)
		r.CurrentBaseSignerRef = p.CurrentBaseSigner.Ref
		r.CurrentBaseKeyDigest = key(p.CurrentBaseSigner)
		r.CurrentBaseSignature = protectSignV1(40, nativeStockCheckpointDomainV1, r.CurrentBaseCheckpoint)
		p.CurrentBaseManifestSHA256 = ownerModeDigestV3(r.CurrentBaseCheckpoint)
		ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", 110}
		r.CurrentReadApproval = recoveryJSONV3(t, ra)
		r.CurrentReadSignerRef = p.ReadApprovalSignerRef
		r.CurrentReadKeyDigest = dig(p.ReadApprovalKeySHA256)
		r.CurrentReadSignature = sign(32)
		p.ReadApprovalSHA256 = ownerModeDigestV3(r.CurrentReadApproval)
		p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.CurrentReadSignature)
		raw, e := EncodeConditionalDualProtectionOriginalReadbackV1(*r, x.p, 105)
		if e != nil {
			t.Fatal(x.p.Role, e)
		}
		if _, e = DecodeConditionalDualProtectionOriginalReadbackV1(raw, x.p, 105); e != nil {
			t.Fatal(e)
		}
		bad := *r
		bad.SiblingCancelOriginal = nil
		if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(bad, x.p, 105); e == nil {
			t.Fatal("missing sibling")
		}
		bad = *r
		bad.CurrentGroupLotRemaining++
		if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(bad, x.p, 105); e == nil {
			t.Fatal("invalid current residual")
		}
		lateP, lateR := x.p, *r
		lateP.Group.Current.ConditionalSequence++
		lateP.Group.Current.CombinedBookSHA256 = rnTestHash("later independently authenticated combined book")
		var lc tpCombinedCheckpointV1
		json.Unmarshal(lateR.CurrentCombinedCheckpoint, &lc)
		lc.ConditionalSequence = lateP.Group.Current.ConditionalSequence
		lc.CombinedBookSHA256 = lateP.Group.Current.CombinedBookSHA256
		lateR.CurrentCombinedCheckpoint = recoveryJSONV3(t, lc)
		lateP.Group.Current.CombinedCheckpointSHA256 = ownerModeDigestV3(lateR.CurrentCombinedCheckpoint)
		var lr tpReadApprovalV1
		json.Unmarshal(lateR.CurrentReadApproval, &lr)
		lr.CombinedBookSHA256 = lateP.Group.Current.CombinedBookSHA256
		lateR.CurrentReadApproval = recoveryJSONV3(t, lr)
		lateP.Group.ReadApprovalSHA256 = ownerModeDigestV3(lateR.CurrentReadApproval)
		if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(lateR, lateP, 105); e != nil {
			t.Fatal("genuine later unrelated conditional book", e)
		}
		lateR.CurrentGroupLotRemaining++
		if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(lateR, lateP, 105); e == nil {
			t.Fatal("later group residual increased")
		}
		lateR.CurrentGroupLotRemaining--
		if x.p.Role == "SL" {
			lateR.CurrentGroupVersion++
			if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(lateR, lateP, 105); e == nil {
				t.Fatal("terminal SL group advanced after original")
			}
		}

	}
	if _, e = EncodeConditionalDualProtectionOriginalReadbackV1(sl.r, tp.p, 105); e == nil {
		t.Fatal("other group's raw original not independently authorized")
	}
}
