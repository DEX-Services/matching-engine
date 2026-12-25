package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

func tpOriginalCurrentFixtureV1(t *testing.T, b NativePlanVerifiedPrestateV1, book, source []byte, ref string, seq, expiry, now int64, protection []StockConditionalBookRowV1) (VerifiedConditionalTPCurrentV1, ConditionalTPCurrentReadbackV1) {
	t.Helper()
	h := conditionalHeadV1(b)
	rows := append([]StockConditionalBookRowV1{}, protection...)
	for _, x := range b.currentRows {
		rows = append(rows, StockConditionalBookRowV1{Kind: "ORDINARY_OPEN", ID: x.ID, OwnerID: x.Account, Side: x.Side, PriceRaw: x.PriceRaw, RemainingRaw: x.RemainingRaw, CreatedNS: x.CreatedNS, OrderVersion: x.Version})
	}
	sort.Slice(rows, func(i, j int) bool { return stockConditionalFIFOOrderV1(rows[i], rows[j]) })
	d := stockConditionalBookImageV1{Version: 1, Type: StockConditionalCombinedBookTypeV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, BaseSourceSequence: h.SourceSequence, BaseBookSequence: h.BookSequence, BaseSourceSHA256: h.SourceSHA256, BaseBookSHA256: h.BookSHA256, ConditionalSequence: seq, Orders: []json.RawMessage{}}
	for _, x := range rows {
		d.Orders = append(d.Orders, recoveryJSONV3(t, x))
	}
	cb := recoveryJSONV3(t, d)
	k := ownerModeDigestV3(protectPinV1(19, "combined").Key)
	kd, _ := hex.DecodeString(k)
	sig := bytes.Repeat([]byte{19}, 64)
	p := ConditionalTPCurrentPinV1{Head: h, CombinedCheckpointRef: ref, ConditionalSequence: seq, CombinedBookSHA256: ownerModeDigestV3(cb), CombinedSignerRef: "independent-combined", CombinedSignerKeySHA256: k, CombinedSignatureSHA256: ownerModeDigestV3(sig), ExpiresUnix: expiry}
	cp := tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, ref, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, seq, p.CombinedBookSHA256, p.CombinedSignerRef, k, expiry}
	cpr := recoveryJSONV3(t, cp)
	p.CombinedCheckpointSHA256 = ownerModeDigestV3(cpr)
	r := ConditionalTPCurrentReadbackV1{book, source, cb, cpr, p.CombinedSignerRef, kd, sig}
	raw, e := EncodeConditionalTPCurrentReadbackV1(r, p, now)
	if e != nil {
		t.Fatal("raw current", e)
	}
	rp := ConditionalTPCurrentReviewPinV1{p, ownerModeDigestV3(raw), rnTestHash("independently authenticated combined proof"), ownerModeDigestV3(recoveryJSONV3(t, protection)), rnTestHash("independently authenticated complete protection roster")}
	v, e := VerifyConditionalTPCurrentV1(raw, rp, b, protection, now)
	if e != nil {
		t.Fatal("actual current verified", e)
	}
	return v, r
}

func TestConditionalTPOriginalVerifiedPairedCommitV1(t *testing.T) {
	f, op, out, source := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	old := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	pin := ConditionalProtectionPinsV1{Owner: protectPinV1(1, "conditional-owner"), Policy: protectPinV1(2, "conditional-policy"), Group: protectPinV1(3, "conditional-group"), Mark: protectPinV1(4, "conditional-mark"), OwnerID: op.Intent.OwnerID, OriginalRecoveryRef: f.pin.RecoverySignerRef, OriginalRecoveryKeySHA256: ownerModeDigestV3(f.pin.RecoverySigner), EntryReferenceSHA256: modeFixtureHashV3("c")}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: op.Intent.ReleaseRef, ReleaseEpoch: op.Intent.ReleaseEpoch, Symbol: op.Intent.Symbol, OwnerID: op.Intent.OwnerID, ParentOrderID: op.Intent.OrderID, TradeID: op.Fills[0].TradeID, LotID: op.Fills[0].TradeID + ":LONG", PositionSide: "LONG", OpeningPlanSHA256: f.r.PlanSHA256, OpeningOutcomeSHA256: f.r.OutcomeSHA256, OpeningReceiptSHA256: out.Fills[0].ReceiptSHA256, EntryReferenceRaw: 10000000000, EntryReferenceSHA256: pin.EntryReferenceSHA256, TakeProfitRaw: 11000000000, StopLossRaw: 9000000000, StopMarketWorstRaw: 8000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: op.Intent.PolicyRef, PolicySHA256: op.Intent.PolicySHA256, ObservedUnix: 110, ExpiresUnix: 125}
	gr, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	os, ps := protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", gr), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", gr)
	arm, e := VerifyConditionalProtectionArmV1(old, opening, f.plan, gr, os, ps, pin, 115)
	if e != nil {
		t.Fatal(e)
	}
	h := conditionalHeadV1(old)
	l, c := old.lots[g.LotID], old.custody[g.OwnerID]
	armSHA := ownerModeDigestV3(arm.raw)
	n := tpNativeArmV1{Version: 1, Kind: "STOCK_COMBINED_TP_ARM", ArmSHA256: armSHA, GroupRef: arm.proposal.GroupRef, GroupVersion: 1, TakeProfitOrderID: "native-tp-" + armSHA, TakeProfitState: "RESTING", StopLossOrderID: "native-sl-" + armSHA, StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: l.Version, ProtectedQtyRaw: l.QtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, OpeningEffectID: op.Fills[0].Effect.EffectID, OpeningReceiptSHA256: g.OpeningReceiptSHA256, Head: h, CombinedCheckpointRef: "arm-before", ConditionalSequenceAfter: 2, CreatedNS: 113000000000, NativeTxID: "57"}
	book, src := mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	before, br := tpOriginalCurrentFixtureV1(t, old, book, src, n.CombinedCheckpointRef, 1, 125, 113, []StockConditionalBookRowV1{})
	n.CombinedPreSHA256 = before.scope.CombinedBookSHA256
	row := StockConditionalBookRowV1{Kind: "REDUCE_ONLY_PROTECTION", ID: n.TakeProfitOrderID, OwnerID: g.OwnerID, Side: "SHORT", PriceRaw: g.TakeProfitRaw, RemainingRaw: l.QtyRaw, CreatedNS: n.CreatedNS, OrderVersion: 1, GroupRef: n.GroupRef, LotID: g.LotID, LotVersion: l.Version, RiskReducing: true}
	actionBefore, ar := tpOriginalCurrentFixtureV1(t, old, book, src, "action-before", 2, 125, 115, []StockConditionalBookRowV1{row})
	digest := func(s string) []byte {
		b, e := hex.DecodeString(s)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	_, _, om, osig := f.sealed(t, nil)
	p := ConditionalTPOriginalPinV1{GroupRef: n.GroupRef, OwnerID: g.OwnerID, LotID: g.LotID, ArmSHA256: armSHA, EntryReferenceSHA256: g.EntryReferenceSHA256, OwnerSigner: pin.Owner, PolicySigner: pin.Policy, GroupSigner: pin.Group, MarkSigner: pin.Mark, OriginalRecoverySigner: OwnerFeeSignerPinV1{Ref: f.pin.RecoverySignerRef, Key: f.pin.RecoverySigner}, CurrentBaseSigner: OwnerFeeSignerPinV1{Ref: old.pin.CheckpointSignerRef, Key: old.pin.CheckpointSigner}, ReadApprovalSignerRef: "independent-read", ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(20, "independent-read").Key), ExpiresUnix: 124}
	ver := l.Version
	r := ConditionalTPOriginalReadbackV1{ArmOriginal: arm.raw, GrantOriginal: gr, OwnerSignerRef: p.OwnerSigner.Ref, OwnerKeyDigest: digest(ownerModeDigestV3(p.OwnerSigner.Key)), OwnerSignature: os, PolicySignerRef: p.PolicySigner.Ref, PolicyKeyDigest: digest(ownerModeDigestV3(p.PolicySigner.Key)), PolicySignature: ps, GroupSignerRef: p.GroupSigner.Ref, GroupKeyDigest: digest(ownerModeDigestV3(p.GroupSigner.Key)), MarkSignerRef: p.MarkSigner.Ref, MarkKeyDigest: digest(ownerModeDigestV3(p.MarkSigner.Key)), OpeningRecoveryOriginal: om, RecoverySignerRef: p.OriginalRecoverySigner.Ref, RecoveryKeyDigest: digest(ownerModeDigestV3(p.OriginalRecoverySigner.Key)), RecoverySignature: osig, EntryReferenceProofDigest: digest(g.EntryReferenceSHA256), GroupArmOriginal: recoveryJSONV3(t, n), ArmCombinedPre: br.CombinedBookOriginal, ArmCombinedPost: ar.CombinedBookOriginal, ArmCombinedCheckpointOriginal: br.CombinedCheckpointOriginal, ArmCombinedCheckpointSignerRef: br.CombinedCheckpointSignerRef, ArmCombinedCheckpointKeyDigest: br.CombinedCheckpointKeyDigest, ArmCombinedCheckpointSignature: br.CombinedCheckpointSignature, CurrentGroupVersion: 1, CurrentGroupLotVersion: l.Version, CurrentGroupLotRemaining: l.QtyRaw, CurrentProtectedRemaining: l.QtyRaw, CurrentTPState: "RESTING", CurrentSLState: "ARMED", CurrentLotID: g.LotID, CurrentLotPresent: true, CurrentActualLotVersion: &ver, CurrentActualLotQty: l.QtyRaw, CurrentCustodyRef: c.CustodyRef, CurrentCustodyVersion: c.Version, CurrentCustodyDigest: digest(c.CustodySHA256)}
	seal := func(v VerifiedConditionalTPCurrentV1, cr ConditionalTPCurrentReadbackV1) {
		p.Current = v.scope
		r.CurrentCombinedCheckpointOriginal = cr.CombinedCheckpointOriginal
		r.CurrentCombinedCheckpointSignerRef = cr.CombinedCheckpointSignerRef
		r.CurrentCombinedCheckpointKeyDigest = cr.CombinedCheckpointKeyDigest
		r.CurrentCombinedCheckpointSignature = cr.CombinedCheckpointSignature
		r.CurrentBaseCheckpointOriginal = slCheckpointBytesV1(v.base)
		r.CurrentBaseCheckpointSignerRef = p.CurrentBaseSigner.Ref
		r.CurrentBaseCheckpointKeyDigest = digest(ownerModeDigestV3(p.CurrentBaseSigner.Key))
		r.CurrentBaseCheckpointSignature = protectSignV1(8, nativeStockCheckpointDomainV1, r.CurrentBaseCheckpointOriginal)
		p.CurrentBaseManifestSHA256 = ownerModeDigestV3(r.CurrentBaseCheckpointOriginal)
		ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, p.Current.Head.WriterID, p.Current.Head.WriterGeneration, p.Current.Head.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", p.ExpiresUnix}
		r.CurrentGroupReadApprovalOriginal = recoveryJSONV3(t, ra)
		r.CurrentGroupReadSignerRef = p.ReadApprovalSignerRef
		r.CurrentGroupReadKeyDigest = digest(p.ReadApprovalKeySHA256)
		r.CurrentGroupReadSignature = bytes.Repeat([]byte{20}, 64)
		p.ReadApprovalSHA256 = ownerModeDigestV3(r.CurrentGroupReadApprovalOriginal)
		p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.CurrentGroupReadSignature)
	}
	seal(actionBefore, ar)
	raw, e := EncodeConditionalTPOriginalReadbackV1(r, p, 115)
	if e != nil {
		t.Fatal("raw arm original", e)
	}
	rp := ConditionalTPOriginalReviewPinV1{p, ownerModeDigestV3(raw), rnTestHash("independent raw read proof")}
	armRead, e := VerifyConditionalTPOriginalV1(raw, rp, actionBefore, before, arm, opening, f.plan, 115)
	if e != nil {
		t.Fatal("verified actual arm original/current", e)
	}
	status, ok := armRead.ReadStatus(115)
	if !ok || status != "ARM_ORIGINAL_PENDING_UNKNOWN" {
		t.Fatal("arm-only inferred no pending")
	}
	// Exact actual TP-first native partial plan and independently verified original.
	state := ConditionalProtectionStateV1{Version: 1, SignerRef: pin.Group.Ref, ArmSHA256: armSHA, GroupRef: n.GroupRef, GroupVersion: 1, TakeProfitOrderID: n.TakeProfitOrderID, StopLossOrderID: n.StopLossOrderID, TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: l.Version, PositionQtyRaw: l.QtyRaw, ProtectedRemainingRaw: l.QtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, Head: h, ObservedUnix: 114, ExpiresUnix: 125}
	sr := recoveryJSONV3(t, state)
	ss := protectSignV1(3, ConditionalProtectionStateDomainV1, sr)
	leg := func(side, policy, pd string) AtomicV3ExitLeg {
		l := old.lots[g.TradeID+":"+side]
		c := old.custody[l.Account]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: policy, PolicySHA256: pd, InstructionRef: "close-" + side, LimitRaw: g.TakeProfitRaw}
	}
	a, b := leg("LONG", g.PolicyRef, g.PolicySHA256), leg("SHORT", "maker-policy", op.Fills[0].MakerPolicySHA256)
	pool := old.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-tp-original", EffectID: "exit-tp-original-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: g.TakeProfitRaw, MakerSide: "LONG", TradeID: "tp-original-close-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	pr, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := PrepareConditionalProtectionIntentV1(old, arm, sr, ss, nil, nil, pr, "TP", 115000)
	if e != nil {
		t.Fatal(e)
	}
	taker := ConditionalTPUnencumberedTakerPinV1{Head: h, CombinedCheckpointRef: actionBefore.scope.CombinedCheckpointRef, CombinedBookSHA256: actionBefore.scope.CombinedBookSHA256, OwnerID: b.OwnerID, LotID: b.LotID, LotVersion: b.Version, RequestedQtyRaw: 100000000, ClosePlanSHA256: ownerModeDigestV3(pr), IndependentNoProtectionProofSHA256: rnTestHash("actual independent no protection")}
	matchRaw, e := PrepareConditionalTPMatchV1(actionBefore, pending, pr, taker, 115000)
	if e != nil {
		t.Fatal(e)
	}
	aa, bb, slice, ok := atomicV3ExitAllocatedLegs(plan)
	if !ok {
		t.Fatal("allocation")
	}
	lp, sp, principal, surplus, ok := atomicV3WholeCloseMath(plan)
	if !ok {
		t.Fatal("math")
	}
	rec := AtomicV3ExitReceipt{Version: 3, Kind: plan.Kind, ActionRef: plan.ActionRef, EffectID: plan.EffectID, PlanSHA256: ownerModeDigestV3(pr), Status: "COMMITTED", WriterGeneration: h.WriterGeneration, DecisionUnix: 115, QtyRaw: plan.CloseQtyRaw, LongLotID: a.LotID, ShortLotID: b.LotID, TradeID: plan.TradeID, LongPnLRaw: lp, ShortPnLRaw: sp, LongHeldReleased: aa.RiskRaw + aa.FeeRaw, ShortHeldReleased: bb.RiskRaw + bb.FeeRaw, PoolPrincipalAfter: principal, PoolSurplusAfter: surplus, PoolVersionAfter: pool.Version + 1, Slice: slice}
	recRaw := recoveryJSONV3(t, rec)
	recSHA := ownerModeDigestV3(recRaw)
	eventRaw := recoveryJSONV3(t, conditionalSLOutboxV1{Version: 3, Kind: "owner-exit-outcome", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, Destination: "approved-fixture-destination", PlanSHA256: rec.PlanSHA256, OutcomeSHA256: recSHA, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration})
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
	source.Effects = append(source.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{plan.EffectID, rec.PlanSHA256, recSHA}))
	source.Outcomes = append(source.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{rec.PlanSHA256, recSHA}))
	source.Outbox = append(source.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{rec.PlanSHA256, ownerModeDigestV3(eventRaw)}))
	psr := recoveryJSONV3(t, source)
	sh := ownerModeDigestV3(psr)
	er := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, PlanSHA256: rec.PlanSHA256, OutcomeSHA256: recSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(recRaw), PreSourceSequence: h.SourceSequence, PreBookSequence: h.BookSequence, PreSourceSHA256: h.SourceSHA256, PreBookSHA256: h.BookSHA256, PostSourceSequence: source.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, PostSourceBytes: base64.StdEncoding.EncodeToString(psr), PostBookBytes: base64.StdEncoding.EncodeToString(book), CurrentSourceSequence: source.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256}
	postBase := protectPrestateV1(t, er, "tp-post-checkpoint", 116, 117)
	postRow := row
	postRow.OrderVersion++
	postRow.LotVersion = slice.Long.LotVersionAfter
	postRow.RemainingRaw = slice.Long.QuantityAfter
	post, postRaw := tpOriginalCurrentFixtureV1(t, postBase, book, psr, "tp-post-combined", 3, 125, 117, []StockConditionalBookRowV1{postRow})
	rp2 := f.pin
	rp2.CurrentCheckpointRef = postBase.pin.CheckpointRef
	rp2.CurrentSourceSequence = er.CurrentSourceSequence
	rp2.CurrentBookSequence = er.CurrentBookSequence
	rp2.CurrentSourceSHA256 = sh
	rp2.CurrentBookSHA256 = h.BookSHA256
	rr := recoveryJSONV3(t, er)
	manifest := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: rp2.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: rp2.CurrentCheckpointRef, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Kind: plan.Kind, PlanSHA256: er.PlanSHA256, OutcomeSHA256: recSHA, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: er.PreSourceSequence, PreBookSequence: er.PreBookSequence, PreSourceSHA256: er.PreSourceSHA256, PreBookSHA256: er.PreBookSHA256, PostSourceSequence: er.PostSourceSequence, PostBookSequence: er.PostBookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, CurrentSourceSequence: er.CurrentSourceSequence, CurrentBookSequence: er.CurrentBookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256, ObservedUnix: 116, ExpiresUnix: 130}
	mf := recoveryJSONV3(t, manifest)
	original, e := VerifyAtomicV3ExitRecovery(rp2, pr, rr, mf, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mf...)), 117)
	if e != nil {
		t.Fatal("actual exit recovery", e)
	}
	actionPin := ConditionalTPActionReviewPinV1{Long: protectPinV1(14, "exit-long"), Short: protectPinV1(15, "exit-short"), Policy: protectPinV1(16, "exit-policy"), Clearing: protectPinV1(17, "exit-clearing"), Match: protectPinV1(18, "exit-match"), IndependentSameXIDProofSHA256: rnTestHash("independently approved same xid"), IndependentMatchProofSHA256: rnTestHash("independent actual original match signature proof")}
	party := []OwnerFeeSignerPinV1{actionPin.Long, actionPin.Short, actionPin.Policy, actionPin.Clearing, actionPin.Match}
	proofs := []conditionalSLExitProofRowV1{}
	for j, k := range party {
		role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
		owner := []string{a.OwnerID, b.OwnerID, "", pool.OwnerID, ""}[j]
		proofs = append(proofs, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", pr)})
	}
	r.SiblingCancelOriginal = recoveryJSONV3(t, tpNativeSiblingV1{1, "ACTUAL_DORMANT_SL_OCO_CANCEL", n.GroupRef, 1, 2, n.StopLossOrderID, "ARMED", "CANCELED", recSHA, "58"})
	tdoc := tpNativeActionV1{Version: 1, Kind: "STOCK_COMBINED_TP_PAIRED", ArmSHA256: armSHA, StateSHA256: ownerModeDigestV3(sr), IntentSHA256: ownerModeDigestV3(pending.raw), MatchProofSHA256: ownerModeDigestV3(matchRaw), GroupRef: n.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "TP", WinningOrderID: n.TakeProfitOrderID, CanceledSiblingID: n.StopLossOrderID, SiblingCancelReceiptSHA256: ownerModeDigestV3(r.SiblingCancelOriginal), ClosePlanSHA256: rec.PlanSHA256, CloseReceiptSHA256: recSHA, ActionRef: plan.ActionRef, EffectID: plan.EffectID, NativeDecisionMS: 115000, ClosedQtyRaw: rec.QtyRaw, PositionQtyAfterRaw: postRow.RemainingRaw, ProtectedRemainingRaw: postRow.RemainingRaw, TakeProfitStateAfter: "RESTING", StopLossStateAfter: "CANCELED", PreHead: h, ActualPostSourceSequence: er.PostSourceSequence, ActualPostBookSequence: er.PostBookSequence, ActualPostSourceSHA256: sh, ActualPostBookSHA256: h.BookSHA256, CombinedCheckpointRef: actionBefore.scope.CombinedCheckpointRef, CombinedPreSHA256: actionBefore.scope.CombinedBookSHA256, CombinedPostSHA256: post.scope.CombinedBookSHA256, ConditionalSequenceBefore: 2, ConditionalSequenceAfter: 3, OutboxSHA256: ownerModeDigestV3(eventRaw), NativeTxID: "58"}
	p.ActionRef = plan.ActionRef
	r.IntentOriginal = pending.raw
	r.StateOriginal = sr
	r.StateKeyDigest = digest(ownerModeDigestV3(p.GroupSigner.Key))
	r.StateSignature = ss
	r.MatchOriginal = matchRaw
	r.MatchSignerRef = &actionPin.Match.Ref
	r.MatchKeyDigest = digest(ownerModeDigestV3(actionPin.Match.Key))
	r.MatchSignature = bytes.Repeat([]byte{42}, 64)
	r.GroupActionOriginal = recoveryJSONV3(t, tdoc)
	r.ClosePlanOriginal = pr
	r.CloseProofsOriginal = recoveryJSONV3(t, proofs)
	r.CloseReceiptOriginal = recRaw
	r.ClosePostSourceOriginal = psr
	r.ClosePostBookOriginal = book
	r.CloseOutboxOriginal = eventRaw
	r.ActionCombinedPre = ar.CombinedBookOriginal
	r.ActionCombinedPost = postRaw.CombinedBookOriginal
	r.ActionCombinedCheckpointOriginal = ar.CombinedCheckpointOriginal
	r.ActionCombinedCheckpointSignerRef = &ar.CombinedCheckpointSignerRef
	r.ActionCombinedCheckpointKeyDigest = ar.CombinedCheckpointKeyDigest
	r.ActionCombinedCheckpointSignature = ar.CombinedCheckpointSignature
	postLot, postCust := postBase.lots[g.LotID], postBase.custody[g.OwnerID]
	version := postLot.Version
	r.CurrentGroupVersion = 2
	r.CurrentGroupLotVersion = version
	r.CurrentGroupLotRemaining = postLot.QtyRaw
	r.CurrentProtectedRemaining = postLot.QtyRaw
	r.CurrentTPState = "RESTING"
	r.CurrentSLState = "CANCELED"
	r.CurrentWinnerRole = "TP"
	r.CurrentActualLotVersion = &version
	r.CurrentActualLotQty = postLot.QtyRaw
	r.CurrentCustodyVersion = postCust.Version
	r.CurrentCustodyDigest = digest(postCust.CustodySHA256)
	seal(post, postRaw)
	raw, e = EncodeConditionalTPOriginalReadbackV1(r, p, 117)
	if e != nil {
		t.Fatal("native original paired", e)
	}
	rp = ConditionalTPOriginalReviewPinV1{p, ownerModeDigestV3(raw), rp.IndependentReadProofSHA256}
	actual, e := VerifyConditionalTPOriginalV1(raw, rp, post, before, arm, opening, f.plan, 117)
	if e != nil {
		t.Fatal("native paired current correlation", e)
	}
	actionPin.ActionSHA256 = ownerModeDigestV3(r.GroupActionOriginal)
	actionPin.CloseProofsSHA256 = ownerModeDigestV3(r.CloseProofsOriginal)
	actionPin.MatchOriginalSHA256 = ownerModeDigestV3(r.MatchOriginal)
	actionPin.MatchSignatureSHA256 = ownerModeDigestV3(r.MatchSignature)
	verified, e := VerifyConditionalTPActionOriginalV1(actual, actionBefore, pending, taker, original, actionPin, 117)
	if e != nil {
		t.Fatal("verified original action/roles/match", e)
	}
	got, ok := verified.OriginalReceipt(117)
	if !ok || !bytes.Equal(got, recRaw) {
		t.Fatal("exact original close receipt")
	}
	group := ConditionalProtectionCommitV1{Version: 1, SignerRef: p.GroupSigner.Ref, ArmSHA256: armSHA, StateSHA256: tdoc.StateSHA256, IntentSHA256: tdoc.IntentSHA256, GroupRef: n.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "TP", WinningOrderID: n.TakeProfitOrderID, CanceledSiblingID: n.StopLossOrderID, SiblingCancelReceiptSHA256: tdoc.SiblingCancelReceiptSHA256, ClosePlanSHA256: tdoc.ClosePlanSHA256, CloseReceiptSHA256: recSHA, ActionRef: plan.ActionRef, EffectID: plan.EffectID, SameXIDProofSHA256: actionPin.IndependentSameXIDProofSHA256, NativeDecisionMS: 115000, ClosedQtyRaw: rec.QtyRaw, PositionQtyAfterRaw: postLot.QtyRaw, ProtectedRemainingRaw: postLot.QtyRaw, TakeProfitStateAfter: "RESTING", StopLossStateAfter: "CANCELED", PostHead: post.scope.Head, ObservedUnix: 116, ExpiresUnix: 124}
	graw := recoveryJSONV3(t, group)
	gp := ConditionalProtectionCommitPinV1{GroupReceiptSHA256: ownerModeDigestV3(graw), SameXIDProofSHA256: group.SameXIDProofSHA256, SiblingCancelReceiptSHA256: group.SiblingCancelReceiptSHA256}
	if _, e = VerifyConditionalTPCurrentCommitV1(verified, post, graw, protectSignV1(3, ConditionalProtectionReceiptDomainV1, graw), gp, 117); e != nil {
		t.Fatal("actual independent current group commit", e)
	}
	foreign := actionPin
	foreign.MatchSignatureSHA256 = rnTestHash("wrong actual independent original match signature")
	if _, e = VerifyConditionalTPActionOriginalV1(actual, actionBefore, pending, taker, original, foreign, 117); e == nil {
		t.Fatal("foreign retained match signature")
	}
	if _, e = VerifyConditionalTPActionOriginalV1(actual, before, pending, taker, original, actionPin, 117); e == nil {
		t.Fatal("wrong old combined cp")
	}
	wrong := gp
	wrong.SiblingCancelReceiptSHA256 = rnTestHash("wrong sibling")
	if _, e = VerifyConditionalTPCurrentCommitV1(verified, post, graw, protectSignV1(3, ConditionalProtectionReceiptDomainV1, graw), wrong, 117); e == nil {
		t.Fatal("wrong independent sibling receipt")
	}
}

func TestConditionalTPOriginalTLSProofRoleAliasesV1(t *testing.T) {
	p := ConditionalTPOriginalPinV1{OwnerSigner: protectPinV1(1, "owner"), PolicySigner: protectPinV1(2, "policy"), GroupSigner: protectPinV1(3, "group"), MarkSigner: protectPinV1(4, "mark"), OriginalRecoverySigner: protectPinV1(5, "recovery"), CurrentBaseSigner: protectPinV1(6, "base"), Current: ConditionalTPCurrentPinV1{CombinedSignerKeySHA256: ownerModeDigestV3(protectPinV1(7, "combined").Key)}, ReadApprovalKeySHA256: ownerModeDigestV3(protectPinV1(8, "read").Key)}
	for j := byte(1); j <= 8; j++ {
		if !tpOriginalTLSProofKeyAliasV1(p, protectPinV1(j, "key").Key) {
			t.Fatal("proof key aliased TLS", j)
		}
	}
	if tpOriginalTLSProofKeyAliasV1(p, protectPinV1(9, "distinct").Key) {
		t.Fatal("independent TLS key denied")
	}
}
