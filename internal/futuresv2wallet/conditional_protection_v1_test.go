package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
)

func protectKeyV1(n byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
}
func protectPinV1(n byte, ref string) OwnerFeeSignerPinV1 {
	return OwnerFeeSignerPinV1{ref, protectKeyV1(n).Public().(ed25519.PublicKey)}
}
func protectSignV1(n byte, domain string, raw []byte) []byte {
	return ed25519.Sign(protectKeyV1(n), append([]byte(domain), raw...))
}
func protectOpeningV1(t *testing.T) (recoveryFixtureV3, OwnerModePlanV3, OwnerModeOutcomeV3, ownerModeRecoverySourceImageV3) {
	t.Helper()
	f := newRecoveryFixtureV3(t, "ioc")
	p, _ := DecodeOwnerModePlanV3(f.plan)
	p.Intent.QtyRaw = 500000000
	p.Intent.LimitPriceRaw = 10000000000
	p.Intent.MaxPriceRaw = p.Intent.LimitPriceRaw
	p.Fills[0].PriceRaw = p.Intent.LimitPriceRaw
	p.Fills[0].QtyRaw = 300000000
	p.Fills[0].MakerAvailableQtyRaw = 300000000
	p.MatchableQtyRaw = p.Fills[0].QtyRaw
	modeFixtureBindIntentV3(t, &p)
	raw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	f.plan = raw
	o := modeFixtureOutcomeV3(t, p)
	o.AtomicCommitRef = "atomic-" + ownerModeDigestV3(raw)
	receiptVersion := func(r *OwnerModeReceiptV3, version int64) {
		a, e := DecodeOwnerModeStoredReceiptV3(r.ReceiptBytes)
		if e != nil {
			t.Fatal(e)
		}
		a.ReceiptVersion = version
		r.ReceiptBytes, e = EncodeOwnerModeStoredReceiptV3(a)
		if e != nil {
			t.Fatal(e)
		}
		r.ReceiptSHA256 = ownerModeDigestV3(r.ReceiptBytes)
	}
	receiptVersion(&o.Fills[0], 2)
	receiptVersion(o.Remainder, 3)
	out, e := EncodeOwnerModeOutcomeV3(o, p)
	if e != nil {
		t.Fatal(e)
	}
	f.r.PlanSHA256 = ownerModeDigestV3(raw)
	f.r.OutcomeSHA256 = ownerModeDigestV3(out)
	f.r.OutcomeBytes = base64.StdEncoding.EncodeToString(out)
	var s ownerModeRecoverySourceImageV3
	if json.Unmarshal(mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), &s) != nil {
		t.Fatal("source")
	}
	s.Custody = append(s.Custody, recoveryJSONV3(t, ownerModeRecoveryCustodyV3{"pool-owner", "pool-custody", 1, modeFixtureHashV3("a")}))
	for j, r := range s.Positions {
		var l ownerModeRecoveryLotV3
		if json.Unmarshal(r, &l) != nil {
			t.Fatal("position")
		}
		l.QtyRaw = 300000000
		l.EntryPriceRaw = 10000000000
		l.EntryNotionalRaw = json.Number("300000000")
		l.RiskRaw = 60000000
		l.FeeRaw = 1000000
		s.Positions[j] = recoveryJSONV3(t, l)
	}
	s.Effects = []json.RawMessage{}
	for _, x := range []*OwnerModeReceiptV3{o.Reserve, &o.Fills[0], o.Remainder} {
		s.Effects = append(s.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{x.Effect.EffectID, f.r.PlanSHA256, x.ReceiptSHA256}))
	}
	s.Outcomes = recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{f.r.PlanSHA256, f.r.OutcomeSHA256})
	s.Outbox = recoveryRowsV3(t, ownerModeRecoveryEventV3{f.r.PlanSHA256, modeFixtureHashV3("a")})
	source := recoveryJSONV3(t, s)
	f.r.PostSourceBytes = base64.StdEncoding.EncodeToString(source)
	f.r.PostSourceSHA256 = ownerModeDigestV3(source)
	f.r.CurrentSourceSHA256 = f.r.PostSourceSHA256
	f.pin.CheckpointSignerSHA256 = ownerModeDigestV3(protectPinV1(8, "synthetic-checkpoint").Key)
	return f, p, o, s
}
func protectPrestateV1(t *testing.T, r ownerModeRecoveryReadV3, cpRef string, observed, now int64) NativePlanVerifiedPrestateV1 {
	t.Helper()
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CheckpointRef: cpRef, SourceSequence: r.CurrentSourceSequence, BookSequence: r.CurrentBookSequence, SourceSHA256: r.CurrentSourceSHA256, BookSHA256: r.CurrentBookSHA256, LeaseSHA256: modeFixtureHashV3("b"), CheckpointSignerRef: "synthetic-checkpoint", CheckpointSigner: protectPinV1(8, "synthetic-checkpoint").Key, ExpiresUnix: 140}
	cp := recoveryJSONV3(t, NativePlanCheckpointV1{Version: 3, CheckpointRef: cpRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: r.CurrentSourceSequence, BookSequence: r.CurrentBookSequence, SourceSHA256: r.CurrentSourceSHA256, BookSHA256: r.CurrentBookSHA256, ObservedUnix: observed, ExpiresUnix: 130})
	read := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, SourceSequence: r.CurrentSourceSequence, BookSequence: r.CurrentBookSequence, SourceSHA256: r.CurrentSourceSHA256, BookSHA256: r.CurrentBookSHA256, SourceBytes: r.PostSourceBytes, BookBytes: r.PostBookBytes})
	v, e := VerifyNativePlanPrestateV1(pin, read, cp, protectSignV1(8, nativeStockCheckpointDomainV1, cp), now)
	if e != nil {
		t.Fatal("signed prestate", e)
	}
	return v
}
func TestConditionalProtectionV1NativeArmAndPriceBound(t *testing.T) {
	f, p, o, source := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal("actual synthetic original proof", e)
	}
	v := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	pins := ConditionalProtectionPinsV1{Owner: protectPinV1(1, "conditional-owner"), Policy: protectPinV1(2, "conditional-policy"), Group: protectPinV1(3, "conditional-group"), Mark: protectPinV1(4, "conditional-mark"), OwnerID: p.Intent.OwnerID, OriginalRecoveryRef: f.pin.RecoverySignerRef, OriginalRecoveryKeySHA256: ownerModeDigestV3(f.pin.RecoverySigner), EntryReferenceSHA256: modeFixtureHashV3("c")}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, OwnerID: p.Intent.OwnerID, ParentOrderID: p.Intent.OrderID, TradeID: p.Fills[0].TradeID, LotID: p.Fills[0].TradeID + ":LONG", PositionSide: "LONG", OpeningPlanSHA256: f.r.PlanSHA256, OpeningOutcomeSHA256: f.r.OutcomeSHA256, OpeningReceiptSHA256: o.Fills[0].ReceiptSHA256, EntryReferenceRaw: 10000000000, EntryReferenceSHA256: pins.EntryReferenceSHA256, TakeProfitRaw: 11000000000, StopLossRaw: 9000000000, StopMarketWorstRaw: 8000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: p.Intent.PolicyRef, PolicySHA256: p.Intent.PolicySHA256, ObservedUnix: 110, ExpiresUnix: 125}
	grant, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	arm, e := VerifyConditionalProtectionArmV1(v, opening, f.plan, grant, protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant), pins, 115)
	if e != nil || arm.proposal.OpeningQtyRaw != 300000000 || arm.proposal.ProtectedQtyRaw != 300000000 || arm.proposal.ProtectedQtyRaw == p.Intent.QtyRaw || !arm.proposal.ReduceOnly || arm.proposal.TakeProfitKind != "LIMIT_GTC" || arm.proposal.StopLossKind != "STOP_MARKET_IOC" || arm.proposal.ReduceSide != "SHORT" {
		t.Fatal("actual fill not requested qty", e)
	}
	// Each opaque result verifies under its supplied pin, but only the
	// independently configured exact recovery key/CP/lease may arm.
	for _, change := range []func(*recoveryFixtureV3){
		func(x *recoveryFixtureV3) {
			x.key = protectKeyV1(9)
			x.pin.RecoverySigner = x.key.Public().(ed25519.PublicKey)
		},
		func(x *recoveryFixtureV3) { x.pin.CheckpointSignerSHA256 = modeFixtureHashV3("d") },
		func(x *recoveryFixtureV3) { x.pin.LeaseSHA256 = modeFixtureHashV3("e") },
	} {
		foreign := f
		change(&foreign)
		vForeign, e := foreign.verify(t)
		if e != nil {
			t.Fatal("independently valid alternate pin fixture", e)
		}
		if _, e = VerifyConditionalProtectionArmV1(v, vForeign, f.plan, grant, protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant), pins, 115); e == nil {
			t.Fatal("foreign provenance admitted")
		}
	}
	originalArm, _ := arm.ArmProposal()
	dup, e := VerifyConditionalProtectionArmV1(v, opening, f.plan, grant, protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant), pins, 115)
	dupArm, _ := dup.ArmProposal()
	if e != nil || !bytes.Equal(originalArm, dupArm) {
		t.Fatal("duplicate arm changed identity")
	}
	// Exact actual maker fill can also arm its own distinct parent/lot.
	mk := g
	mk.OwnerID = p.Fills[0].MakerOwnerID
	mk.ParentOrderID = p.Fills[0].MakerOrderID
	mk.PositionSide = "SHORT"
	mk.LotID = mk.TradeID + ":SHORT"
	mk.PolicyRef = "maker-policy"
	mk.PolicySHA256 = p.Fills[0].MakerPolicySHA256
	mk.TakeProfitRaw = 9000000000
	mk.StopLossRaw = 11000000000
	mk.StopMarketWorstRaw = 12000000000
	mkPins := pins
	mkPins.OwnerID = mk.OwnerID
	mkPins.Owner = protectPinV1(5, "conditional-maker")
	mr, e := EncodeConditionalProtectionArmGrantV1(mk)
	if e != nil {
		t.Fatal(e)
	}
	ma, e := VerifyConditionalProtectionArmV1(v, opening, f.plan, mr, protectSignV1(5, ConditionalProtectionArmDomainV1+"owner\n", mr), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", mr), mkPins, 115)
	if e != nil || ma.proposal.GroupRef == arm.proposal.GroupRef || ma.proposal.OpeningQtyRaw != arm.proposal.OpeningQtyRaw {
		t.Fatal("actual maker arm", e)
	}
	c := v.custody[g.OwnerID]
	h := conditionalHeadV1(v)
	state := ConditionalProtectionStateV1{Version: 1, SignerRef: pins.Group.Ref, ArmSHA256: ownerModeDigestV3(originalArm), GroupRef: arm.proposal.GroupRef, GroupVersion: 1, TakeProfitOrderID: "native-tp", StopLossOrderID: "native-sl", TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: 1, PositionQtyRaw: 300000000, ProtectedRemainingRaw: 300000000, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, Head: h, ObservedUnix: 111, ExpiresUnix: 125}
	stateRaw := recoveryJSONV3(t, state)
	stateSig := protectSignV1(3, ConditionalProtectionStateDomainV1, stateRaw)
	leg := func(side, policy, pd string, limit int64) AtomicV3ExitLeg {
		l := v.lots[g.TradeID+":"+side]
		c := v.custody[l.Account]
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: 300000000, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: policy, PolicySHA256: pd, InstructionRef: "close-" + side, LimitRaw: limit}
	}
	pool := v.custody["pool-owner"]
	a, b := leg("LONG", g.PolicyRef, g.PolicySHA256, g.TakeProfitRaw), leg("SHORT", mk.PolicyRef, mk.PolicySHA256, g.TakeProfitRaw)
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-protection-tp", EffectID: "exit-protection-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: g.TakeProfitRaw, MakerSide: "LONG", TradeID: "protect-close-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	raw, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	tp, e := PrepareConditionalProtectionIntentV1(v, arm, stateRaw, stateSig, nil, nil, raw, "TP", 115000)
	if e != nil || tp.intent.QtyRaw != 100000000 || tp.intent.LimitRaw != g.TakeProfitRaw || tp.intent.MarkSHA256 != "" || tp.intent.SiblingOrderID != "native-sl" {
		t.Fatal("actual resting TP proposal", e)
	}
	// SL inclusive at exact trigger, independently signed mark required.
	slp := plan
	slp.ActionRef = "exit-protection-sl"
	slp.EffectID = "exit-protection-sl-effect"
	slp.First.LimitRaw = g.StopMarketWorstRaw
	slb := b
	slb.LimitRaw = g.StopLossRaw
	slp.Second = &slb
	slp.PriceRaw = g.StopLossRaw
	slp.MakerSide = "SHORT"
	slraw, e := EncodeAtomicV3ExitPlan(slp)
	if e != nil {
		t.Fatal(e)
	}
	mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: pins.Mark.Ref, Head: h, FrameSHA256: modeFixtureHashV3("f"), PriceRaw: g.StopLossRaw, SourceMS: 114000, ObservedMS: 114500, ExpiresMS: 118000}
	mrk := recoveryJSONV3(t, mark)
	sl, e := PrepareConditionalProtectionIntentV1(v, arm, stateRaw, stateSig, mrk, protectSignV1(4, ConditionalProtectionMarkDomainV1, mrk), slraw, "SL", 115000)
	if e != nil || sl.intent.MarkSHA256 != ownerModeDigestV3(mrk) || sl.intent.ExpiresMS != 118000 || sl.intent.SiblingOrderID != "native-tp" {
		t.Fatal("inclusive SL", e)
	}
	// A syntactically valid SL plan cannot pretend the triggered market
	// exit is the resting maker, even at its independently bounded price.
	wrongRole := slp
	wrongRole.PriceRaw = g.StopMarketWorstRaw
	wrongRole.MakerSide = g.PositionSide
	wrongRoleRaw, e := EncodeAtomicV3ExitPlan(wrongRole)
	if e != nil {
		t.Fatal("fixture must be a valid paired plan", e)
	}
	if _, e = PrepareConditionalProtectionIntentV1(v, arm, stateRaw, stateSig, mrk, protectSignV1(4, ConditionalProtectionMarkDomainV1, mrk), wrongRoleRaw, "SL", 115000); e == nil {
		t.Fatal("SL market became maker")
	}
	if _, ok := sl.Proposal(118000); ok {
		t.Fatal("expired mark remained proposed")
	}
	mark.PriceRaw++
	wrong := recoveryJSONV3(t, mark)
	if _, e = PrepareConditionalProtectionIntentV1(v, arm, stateRaw, stateSig, wrong, protectSignV1(4, ConditionalProtectionMarkDomainV1, wrong), slraw, "SL", 115000); e == nil {
		t.Fatal("untriggered stop")
	}
	if _, e = PrepareConditionalProtectionIntentV1(v, arm, stateRaw, stateSig, mrk, protectSignV1(4, ConditionalProtectionMarkDomainV1, mrk), raw, "TP", 115000); e == nil {
		t.Fatal("TP used mark")
	}
	pending := state
	pending.PendingIntentSHA256 = ownerModeDigestV3(tp.raw)
	pb := recoveryJSONV3(t, pending)
	if _, e = PrepareConditionalProtectionIntentV1(v, arm, pb, protectSignV1(3, ConditionalProtectionStateDomainV1, pb), nil, nil, raw, "TP", 115000); e == nil {
		t.Fatal("unknown pending group retried")
	}
	// Synthetic original native partial close proof, with actual
	// residual lot/custody source bytes and independently signed current
	// read. Group receipt remains separate; the close alone is insufficient.
	aa, bb, slice, ok := atomicV3ExitAllocatedLegs(plan)
	if !ok {
		t.Fatal("partial")
	}
	lp, sp, pr, su, ok := atomicV3WholeCloseMath(plan)
	if !ok {
		t.Fatal("close math")
	}
	receipt := AtomicV3ExitReceipt{Version: 3, Kind: plan.Kind, ActionRef: plan.ActionRef, EffectID: plan.EffectID, PlanSHA256: ownerModeDigestV3(raw), Status: "COMMITTED", WriterGeneration: h.WriterGeneration, DecisionUnix: 115, QtyRaw: plan.CloseQtyRaw, LongLotID: a.LotID, ShortLotID: b.LotID, TradeID: plan.TradeID, LongPnLRaw: lp, ShortPnLRaw: sp, LongHeldReleased: aa.RiskRaw + aa.FeeRaw, ShortHeldReleased: bb.RiskRaw + bb.FeeRaw, PoolPrincipalAfter: pr, PoolSurplusAfter: su, PoolVersionAfter: pool.Version + 1, Slice: slice}
	receiptRaw := recoveryJSONV3(t, receipt)
	receiptSHA := ownerModeDigestV3(receiptRaw)
	for j, r := range source.Positions {
		var l ownerModeRecoveryLotV3
		_ = json.Unmarshal(r, &l)
		x := slice.Long
		if l.Side == "SHORT" {
			x = slice.Short
		}
		l.Version = x.LotVersionAfter
		l.QtyRaw = x.QuantityAfter
		l.EntryNotionalRaw = json.Number(strconv.FormatInt(x.BasisAfter, 10))
		l.RiskRaw = x.RiskAfter
		l.FeeRaw = x.FeeAfter
		source.Positions[j] = recoveryJSONV3(t, l)
	}
	for j, r := range source.Custody {
		var c ownerModeRecoveryCustodyV3
		_ = json.Unmarshal(r, &c)
		c.Version++
		c.CustodySHA256 = ownerModeDigestV3([]byte(c.OwnerID + "after"))
		source.Custody[j] = recoveryJSONV3(t, c)
	}
	source.SourceSequence++
	source.Effects = append(source.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{plan.EffectID, receipt.PlanSHA256, receiptSHA}))
	source.Outcomes = append(source.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{receipt.PlanSHA256, receiptSHA}))
	source.Outbox = append(source.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{receipt.PlanSHA256, modeFixtureHashV3("e")}))
	sr := recoveryJSONV3(t, source)
	sh := ownerModeDigestV3(sr)
	er := ownerModeRecoveryReadV3{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, PlanSHA256: receipt.PlanSHA256, OutcomeSHA256: receiptSHA, OutcomeBytes: base64.StdEncoding.EncodeToString(receiptRaw), PreSourceSequence: h.SourceSequence, PreBookSequence: h.BookSequence, PreSourceSHA256: h.SourceSHA256, PreBookSHA256: h.BookSHA256, PostSourceSequence: source.SourceSequence, PostBookSequence: h.BookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, PostSourceBytes: base64.StdEncoding.EncodeToString(sr), PostBookBytes: f.r.PostBookBytes, CurrentSourceSequence: source.SourceSequence, CurrentBookSequence: h.BookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256}
	post := protectPrestateV1(t, er, "protect-post", 116, 117)
	pin := f.pin
	pin.CurrentCheckpointRef = "protect-post"
	pin.CurrentSourceSequence = er.CurrentSourceSequence
	pin.CurrentBookSequence = er.CurrentBookSequence
	pin.CurrentSourceSHA256 = sh
	pin.CurrentBookSHA256 = h.BookSHA256
	rr := recoveryJSONV3(t, er)
	manifest := AtomicV3ExitRecoveryManifest{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, ActionRef: plan.ActionRef, EffectID: plan.EffectID, Kind: plan.Kind, PlanSHA256: er.PlanSHA256, OutcomeSHA256: receiptSHA, ReaderSHA256: ownerModeDigestV3(rr), PreSourceSequence: er.PreSourceSequence, PreBookSequence: er.PreBookSequence, PreSourceSHA256: er.PreSourceSHA256, PreBookSHA256: er.PreBookSHA256, PostSourceSequence: er.PostSourceSequence, PostBookSequence: er.PostBookSequence, PostSourceSHA256: sh, PostBookSHA256: h.BookSHA256, CurrentSourceSequence: er.CurrentSourceSequence, CurrentBookSequence: er.CurrentBookSequence, CurrentSourceSHA256: sh, CurrentBookSHA256: h.BookSHA256, ObservedUnix: 116, ExpiresUnix: 130}
	mf := recoveryJSONV3(t, manifest)
	rec, e := VerifyAtomicV3ExitRecovery(pin, raw, rr, mf, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mf...)), 117)
	if e != nil {
		t.Fatal("synthetic actual native close recovery", e)
	}
	if _, e = VerifyConditionalProtectionCommitV1(tp, raw, rec, post, nil, nil, ConditionalProtectionCommitPinV1{}, 117); e == nil {
		t.Fatal("close alone established OCO")
	}
	commit := ConditionalProtectionCommitV1{Version: 1, SignerRef: pins.Group.Ref, ArmSHA256: tp.intent.ArmSHA256, StateSHA256: tp.intent.StateSHA256, IntentSHA256: ownerModeDigestV3(tp.raw), GroupRef: tp.intent.GroupRef, GroupVersionBefore: 1, GroupVersionAfter: 2, WinnerRole: "TP", WinningOrderID: "native-tp", CanceledSiblingID: "native-sl", SiblingCancelReceiptSHA256: modeFixtureHashV3("e"), ClosePlanSHA256: receipt.PlanSHA256, CloseReceiptSHA256: receiptSHA, ActionRef: plan.ActionRef, EffectID: plan.EffectID, SameXIDProofSHA256: modeFixtureHashV3("f"), NativeDecisionMS: 115000, ClosedQtyRaw: receipt.QtyRaw, PositionQtyAfterRaw: 200000000, ProtectedRemainingRaw: 200000000, TakeProfitStateAfter: "RESTING", StopLossStateAfter: "CANCELED", PostHead: conditionalHeadV1(post), ObservedUnix: 116, ExpiresUnix: 125}
	cb := recoveryJSONV3(t, commit)
	cp := ConditionalProtectionCommitPinV1{ownerModeDigestV3(cb), commit.SameXIDProofSHA256, commit.SiblingCancelReceiptSHA256}
	foreignPin := pin
	foreignKey := protectKeyV1(9)
	foreignPin.RecoverySigner = foreignKey.Public().(ed25519.PublicKey)
	foreignRec, e := VerifyAtomicV3ExitRecovery(foreignPin, raw, rr, mf, ed25519.Sign(foreignKey, append([]byte(AtomicV3ExitRecoveryDomain), mf...)), 117)
	if e != nil {
		t.Fatal("valid alternate original key fixture", e)
	}
	if _, e = VerifyConditionalProtectionCommitV1(tp, raw, foreignRec, post, cb, protectSignV1(3, ConditionalProtectionReceiptDomainV1, cb), cp, 117); e == nil {
		t.Fatal("foreign close signer matched ref")
	}
	got, e := VerifyConditionalProtectionCommitV1(tp, raw, rec, post, cb, protectSignV1(3, ConditionalProtectionReceiptDomainV1, cb), cp, 117)
	if e != nil || !bytes.Equal(got, cb) {
		t.Fatal("actual partial OCO receipt", e)
	}
	early := commit
	early.ObservedUnix = 114
	earlyRaw := recoveryJSONV3(t, early)
	earlyPin := cp
	earlyPin.GroupReceiptSHA256 = ownerModeDigestV3(earlyRaw)
	if _, e = VerifyConditionalProtectionCommitV1(tp, raw, rec, post, earlyRaw, protectSignV1(3, ConditionalProtectionReceiptDomainV1, earlyRaw), earlyPin, 117); e == nil {
		t.Fatal("group observation predates native decision")
	}
	commit.ProtectedRemainingRaw++
	bad := recoveryJSONV3(t, commit)
	cp.GroupReceiptSHA256 = ownerModeDigestV3(bad)
	if _, e = VerifyConditionalProtectionCommitV1(tp, raw, rec, post, bad, protectSignV1(3, ConditionalProtectionReceiptDomainV1, bad), cp, 117); e == nil {
		t.Fatal("one atom excess protection")
	}
}
