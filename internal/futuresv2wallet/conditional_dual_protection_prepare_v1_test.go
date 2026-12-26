package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

type dualPreparationFixtureV1 struct {
	current VerifiedConditionalTPCurrentV1
	sl, tp  dualSyntheticOwnArmV1
	p       ConditionalDualPreparationPinV1
	in      ConditionalDualPreparationInputV1
	nowMS   int64
}

// Use the existing exact native-shaped arm originals, then establish one
// separately signed fresh current base checkpoint and actual complete
// combined read. Both group originals are reverified at that same current
// scope. Historical arm signatures and identity remain unchanged.
func newDualPreparationFixtureV1(t *testing.T, slSide string, ahead ...string) dualPreparationFixtureV1 {
	t.Helper()
	f, op, out, _ := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	old := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	book, source := mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes)
	pre, preRaw := tpOriginalCurrentFixtureV1(t, old, book, source, "dual-prep-earlier", 1, 125, 112, []StockConditionalBookRowV1{})
	long, afterLong, afterLongRaw := dualSyntheticArmV1(t, f, op, out, opening, old, "LONG", pre, preRaw, []StockConditionalBookRowV1{}, 1, 3, 4, 20, 112, 2, "dual-prep-after-long")
	short, _, _ := dualSyntheticArmV1(t, f, op, out, opening, old, "SHORT", afterLong, afterLongRaw, []StockConditionalBookRowV1{long.row}, 5, 6, 7, 21, 113, 3, "dual-prep-after-short")
	nowMS := time.Now().UTC().UnixMilli()
	now := nowMS / 1000
	pin := old.pin
	protection := []StockConditionalBookRowV1{long.row, short.row}
	combinedSeq := int64(3)
	// Optional genuinely separately signed current image with a newly
	// visible competing ordinary/protective order. Historical arm evidence
	// is unchanged; this is explicitly a native-shaped synthetic fixture.
	if len(ahead) > 0 {
		var si ownerModeRecoverySourceImageV3
		var bi ownerModeRecoveryBookImageV3
		if json.Unmarshal(source, &si) != nil || json.Unmarshal(book, &bi) != nil {
			t.Fatal("native fixture image")
		}
		id := "independent-ahead-owner"
		custody := ownerModeRecoveryCustodyV3{id, id + "-custody", 2, modeFixtureHashV3("c")}
		si.Custody = append(si.Custody, recoveryJSONV3(t, custody))
		maker := short.row
		side := "SHORT"
		if slSide == "SHORT" {
			maker = long.row
			side = "LONG"
		}
		better := maker.PriceRaw + 100000000
		if slSide == "SHORT" {
			better = maker.PriceRaw - 100000000
		}
		if ahead[0] == "ordinary" {
			r := OwnerModeRecoveryBookRowV3{ID: OwnerModeOrderIDV3(pin.Symbol, pin.ReleaseRef, id, "ahead-client"), Account: id, ClientID: "ahead-client", Side: slSide, PriceRaw: better, MaxPriceRaw: better, QtyRaw: 100000000, RemainingRaw: 100000000, Leverage: 5, HeldRaw: json.Number("21000000"), HeldRiskRaw: 20000000, HeldFeeRaw: 1000000, CreatedNS: maker.CreatedNS + 1, Version: 2, PolicyRef: "ahead-policy", PolicySHA256: modeFixtureHashV3("e"), CustodyRef: custody.CustodyRef, CustodyVersion: custody.Version, CustodySHA256: custody.CustodySHA256}
			bi.Orders = append(bi.Orders, recoveryJSONV3(t, r))
			bi.BookSequence++
			book = recoveryJSONV3(t, bi)
			si.BookSequence, si.BookSHA256 = bi.BookSequence, ownerModeDigestV3(book)
			pin.BookSequence, pin.BookSHA256 = bi.BookSequence, si.BookSHA256
		} else {
			lot := ownerModeRecoveryLotV3{ID: "ahead-trade:" + side, Account: id, Side: side, QtyRaw: 100000000, EntryPriceRaw: 10000000000, EntryNotionalRaw: json.Number("100000000"), RiskRaw: 20000000, FeeRaw: 1000000, Version: 2, OriginOrderID: "ahead-prior-order"}
			si.Positions = append(si.Positions, recoveryJSONV3(t, lot))
			protection = append(protection, StockConditionalBookRowV1{Kind: "REDUCE_ONLY_PROTECTION", ID: "ahead-tp-order", OwnerID: id, Side: slSide, PriceRaw: better, RemainingRaw: lot.QtyRaw, CreatedNS: maker.CreatedNS + 1, OrderVersion: 2, GroupRef: "ahead-protection-group", LotID: lot.ID, LotVersion: lot.Version, RiskReducing: true})
			combinedSeq++
		}
		si.SourceSequence++
		source = recoveryJSONV3(t, si)
		pin.SourceSequence, pin.SourceSHA256 = si.SourceSequence, ownerModeDigestV3(source)
	}
	pin.CheckpointRef = "dual-prep-fresh-base"
	pin.ExpiresUnix = now + 60
	cp := old.checkpoint
	cp.SourceSequence, cp.BookSequence, cp.SourceSHA256, cp.BookSHA256 = pin.SourceSequence, pin.BookSequence, pin.SourceSHA256, pin.BookSHA256
	cp.CheckpointRef = pin.CheckpointRef
	cp.ObservedUnix, cp.ExpiresUnix = now-3, now+60
	cpRaw := recoveryJSONV3(t, cp)
	cpSig := protectSignV1(8, nativeStockCheckpointDomainV1, cpRaw)
	read := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: pin.ReleaseRef, ReleaseEpoch: pin.ReleaseEpoch, Symbol: pin.Symbol, WriterID: pin.WriterID, WriterGeneration: pin.WriterGeneration, SourceSequence: pin.SourceSequence, BookSequence: pin.BookSequence, SourceSHA256: pin.SourceSHA256, BookSHA256: pin.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
	base, e := VerifyNativePlanPrestateV1(pin, read, cpRaw, cpSig, now)
	if e != nil {
		t.Fatal("fresh base", e)
	}
	h := conditionalHeadV1(base)
	current, curRaw := tpOriginalCurrentFixtureV1(t, base, book, source, "dual-prep-fresh-combined", combinedSeq, now+50, now, protection)
	rebind := func(x dualSyntheticOwnArmV1, before VerifiedConditionalTPCurrentV1) dualSyntheticOwnArmV1 {
		p, r := x.p, x.proof.raw
		p.Current = current.scope
		p.ExpiresUnix = now + 40
		p.CurrentBaseManifestSHA256 = ownerModeDigestV3(cpRaw)
		r.CurrentCombinedCheckpointOriginal = curRaw.CombinedCheckpointOriginal
		r.CurrentCombinedCheckpointSignerRef = curRaw.CombinedCheckpointSignerRef
		r.CurrentCombinedCheckpointKeyDigest = curRaw.CombinedCheckpointKeyDigest
		r.CurrentCombinedCheckpointSignature = curRaw.CombinedCheckpointSignature
		r.CurrentBaseCheckpointOriginal = cpRaw
		r.CurrentBaseCheckpointSignature = cpSig
		ra := tpReadApprovalV1{1, p.GroupRef, p.ArmSHA256, p.Current.CombinedCheckpointRef, p.Current.CombinedBookSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", p.ExpiresUnix}
		r.CurrentGroupReadApprovalOriginal = recoveryJSONV3(t, ra)
		// The pre-existing protected read-approval protocol has no Go signature
		// domain; these bytes are only synthetic independently pinned evidence.
		p.ReadApprovalSHA256 = ownerModeDigestV3(r.CurrentGroupReadApprovalOriginal)
		p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.CurrentGroupReadSignature)
		raw, e := EncodeConditionalTPOriginalReadbackV1(r, p, now)
		if e != nil {
			t.Fatal("fresh native group original", e)
		}
		v, e := VerifyConditionalTPOriginalV1(raw, ConditionalTPOriginalReviewPinV1{p, ownerModeDigestV3(raw), rnTestHash("independently scoped current fixture " + p.GroupRef)}, current, before, x.arm, opening, f.plan, now)
		if e != nil {
			t.Fatal("same-world fresh independently verified group", x.arm.grant.PositionSide, e)
		}
		x.p, x.proof = p, v
		return x
	}
	long, short = rebind(long, pre), rebind(short, afterLong)
	sl, tp := long, short
	if slSide == "SHORT" {
		sl, tp = short, long
	}
	leg := func(g ConditionalProtectionArmGrantV1, limit int64) AtomicV3ExitLeg {
		l := base.lots[g.LotID]
		c := base.custody[g.OwnerID]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: g.PositionSide, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: g.PolicyRef, PolicySHA256: g.PolicySHA256, InstructionRef: "close-" + g.PositionSide, LimitRaw: limit}
	}
	as, bt := leg(sl.arm.grant, sl.arm.grant.StopMarketWorstRaw), leg(tp.arm.grant, tp.arm.grant.TakeProfitRaw)
	a, b := as, bt
	if a.Side == "SHORT" {
		a, b = b, a
	}
	pool := base.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-dual-current-action", EffectID: "exit-dual-current-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-current-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: now - 2, ExpiresUnix: now + 30, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: tp.arm.grant.TakeProfitRaw, MakerSide: tp.arm.grant.PositionSide, TradeID: "dual-prepared-trade", MatchEvidenceRef: "fixture-independent-native-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	pr, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	member := func(x dualSyntheticOwnArmV1, role string, key byte) ConditionalDualCurrentMemberV1 {
		g, n := x.arm.grant, x.n
		cust := base.custody[g.OwnerID]
		state := ConditionalProtectionStateV1{Version: 1, SignerRef: x.arm.pins.Group.Ref, ArmSHA256: n.ArmSHA256, GroupRef: n.GroupRef, GroupVersion: 1, TakeProfitOrderID: n.TakeProfitOrderID, StopLossOrderID: n.StopLossOrderID, TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: n.PositionVersion, PositionQtyRaw: n.ProtectedQtyRaw, ProtectedRemainingRaw: n.ProtectedQtyRaw, CustodyRef: cust.CustodyRef, CustodyVersion: cust.Version, CustodySHA256: cust.CustodySHA256, Head: h, ObservedUnix: now - 1, ExpiresUnix: now + 40}
		raw := recoveryJSONV3(t, state)
		m := ConditionalDualCurrentMemberV1{Original: x.proof, StateOriginal: raw, StateSignature: protectSignV1(key, ConditionalProtectionStateDomainV1, raw)}
		if role == "SL" {
			mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: x.arm.pins.Mark.Ref, Head: h, FrameSHA256: modeFixtureHashV3("f"), PriceRaw: x.arm.grant.StopLossRaw, SourceMS: nowMS - 100, ObservedMS: nowMS - 50, ExpiresMS: nowMS + 3000}
			m.MarkOriginal = recoveryJSONV3(t, mark)
			markKey := byte(4)
			if g.PositionSide == "SHORT" {
				markKey = 7
			}
			m.MarkSignature = protectSignV1(markKey, ConditionalProtectionMarkDomainV1, m.MarkOriginal)
		}
		return m
	}
	slKey, tpKey := byte(3), byte(6)
	if slSide == "SHORT" {
		slKey, tpKey = tpKey, slKey
	}
	sm, tm := member(sl, "SL", slKey), member(tp, "TP", tpKey)
	match := dualNativeMatchV1{Version: 1, Type: "ACTUAL_DUAL_PROTECTION_PAIRED_MATCH", CombinedCheckpointRef: current.scope.CombinedCheckpointRef, CombinedBookSHA256: current.scope.CombinedBookSHA256, SLGroupRef: sl.n.GroupRef, SLGroupVersion: 1, SLOrderID: sl.n.StopLossOrderID, SLLotID: as.LotID, SLLotVersion: as.Version, TPGroupRef: tp.n.GroupRef, TPGroupVersion: 1, TPOrderID: tp.n.TakeProfitOrderID, TPLotID: bt.LotID, TPLotVersion: bt.Version, RequestedQtyRaw: 100000000, ActualQtyRaw: 100000000, ActualPriceRaw: plan.PriceRaw, ClosePlanSHA256: ownerModeDigestV3(pr)}
	mr := recoveryJSONV3(t, match)
	pins := ConditionalDualPreparationPinV1{Current: current.scope, SLGroupRef: sl.n.GroupRef, TPGroupRef: tp.n.GroupRef, Long: protectPinV1(14, "exit-long"), Short: protectPinV1(15, "exit-short"), Policy: protectPinV1(16, "exit-policy"), Clearing: protectPinV1(17, "exit-clearing"), Match: protectPinV1(18, "exit-match"), ClosePlanSHA256: ownerModeDigestV3(pr), MatchOriginalSHA256: ownerModeDigestV3(mr), IndependentMatchProofSHA256: rnTestHash("independent current dual match proof"), ApprovedUntilUnix: now + 20}
	// This separate MATCH original has an opaque external proof commitment
	// in the real retained protocol. Never pretend the bytes below are a
	// verified Ed25519 signature. All five native plan signatures are real.
	ms := bytes.Repeat([]byte{42}, 64)
	pins.MatchSignatureSHA256 = ownerModeDigestV3(ms)
	rows := []conditionalSLExitProofRowV1{}
	for j, k := range []OwnerFeeSignerPinV1{pins.Long, pins.Short, pins.Policy, pins.Clearing, pins.Match} {
		role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
		owner := []string{a.OwnerID, b.OwnerID, "", pool.OwnerID, ""}[j]
		rows = append(rows, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", pr)})
	}
	proofs := recoveryJSONV3(t, rows)
	pins.CloseProofsSHA256 = ownerModeDigestV3(proofs)
	return dualPreparationFixtureV1{current, sl, tp, pins, ConditionalDualPreparationInputV1{sm, tm, pr, proofs, mr, ms}, nowMS}
}

func TestConditionalDualPreparationExactNativeArgumentsV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		t.Run(side, func(t *testing.T) {
			f := newDualPreparationFixtureV1(t, side)
			v, e := PrepareConditionalDualProtectionV1(f.current, f.p, f.in)
			a, ok := v.NativeArguments()
			if e != nil || !ok || !bytes.Equal(a.ClosePlanOriginal, f.in.ClosePlanOriginal) || !bytes.Equal(a.CloseProofsOriginal, f.in.CloseProofsOriginal) || a.CheckpointSigner != f.current.base.pin.CheckpointSignerRef ||
				a.CheckpointKeyDigest != dualFixtureArrayV1(t, ownerModeDigestV3(f.current.base.pin.CheckpointSigner)) || a.CheckpointManifestDigest != dualFixtureArrayV1(t, ownerModeDigestV3(slCheckpointBytesV1(f.current.base))) ||
				a.CheckpointSignatureDigest != dualFixtureArrayV1(t, ownerModeDigestV3(f.sl.proof.raw.CurrentBaseCheckpointSignature)) || a.LeaseDigest != dualFixtureArrayV1(t, f.current.scope.Head.LeaseSHA256) {
				t.Fatal("exact native dual arguments", e)
			}
			var s, m ConditionalProtectionIntentV1
			if !ownerModeDecodeV3(a.SLIntentOriginal, &s, 8192) || !ownerModeDecodeV3(a.TPIntentOriginal, &m, 8192) || s.Role != "SL" || m.Role != "TP" || s.QtyRaw != 100000000 || m.QtyRaw != s.QtyRaw || s.ClosePlanSHA256 != m.ClosePlanSHA256 || m.MarkSHA256 != "" || s.MarkSHA256 == "" {
				t.Fatal("two exact native same-plan intents")
			}
			a.ClosePlanOriginal[0] ^= 1
			a.SLIntentOriginal[0] ^= 1
			f.in.ClosePlanOriginal[0] ^= 1
			again, ok := v.NativeArguments()
			if !ok || again.ClosePlanOriginal[0] == a.ClosePlanOriginal[0] || again.SLIntentOriginal[0] == a.SLIntentOriginal[0] {
				t.Fatal("prepared arguments not owned")
			}
			stale := v
			stale.expiresMS = time.Now().UTC().UnixMilli()
			if x, ok := stale.NativeArguments(); ok || len(x.ClosePlanOriginal) != 0 {
				t.Fatal("wall-clock expired original exposed")
			}
		})
	}
}
func dualFixtureArrayV1(t *testing.T, s string) (x [32]byte) {
	t.Helper()
	b := dualFixtureDigestV1(t, s)
	if len(b) != 32 {
		t.Fatal("digest")
	}
	copy(x[:], b)
	return
}

func TestConditionalDualPreparationRejectsChangedSignedProofV1(t *testing.T) {
	f := newDualPreparationFixtureV1(t, "LONG")
	for _, tc := range []struct {
		name string
		edit func(*ConditionalDualPreparationPinV1, *ConditionalDualPreparationInputV1)
	}{
		{"signed-mark-one-atom-untriggered", func(_ *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			var m ConditionalProtectionMarkV1
			_ = json.Unmarshal(i.SL.MarkOriginal, &m)
			m.PriceRaw++
			i.SL.MarkOriginal = recoveryJSONV3(t, m)
			i.SL.MarkSignature = protectSignV1(4, ConditionalProtectionMarkDomainV1, i.SL.MarkOriginal)
		}},
		{"signed-state-native-version-drift", func(_ *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			var s ConditionalProtectionStateV1
			_ = json.Unmarshal(i.TP.StateOriginal, &s)
			s.GroupVersion++
			i.TP.StateOriginal = recoveryJSONV3(t, s)
			i.TP.StateSignature = protectSignV1(6, ConditionalProtectionStateDomainV1, i.TP.StateOriginal)
		}},
		{"same-role-group", func(_ *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) { i.TP = i.SL }},
		{"lost-match-attestation", func(p *ConditionalDualPreparationPinV1, _ *ConditionalDualPreparationInputV1) {
			p.IndependentMatchProofSHA256 = ""
		}},
		{"changed-native-match-identity", func(p *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			var m dualNativeMatchV1
			_ = json.Unmarshal(i.MatchOriginal, &m)
			m.TPOrderID = "other-protective-maker"
			i.MatchOriginal = recoveryJSONV3(t, m)
			p.MatchOriginalSHA256 = ownerModeDigestV3(i.MatchOriginal)
			p.IndependentMatchProofSHA256 = rnTestHash("different independently pinned native original")
		}},
		{"one-atom-quantity", func(p *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			var m dualNativeMatchV1
			_ = json.Unmarshal(i.MatchOriginal, &m)
			m.ActualQtyRaw++
			i.MatchOriginal = recoveryJSONV3(t, m)
			p.MatchOriginalSHA256 = ownerModeDigestV3(i.MatchOriginal)
			p.IndependentMatchProofSHA256 = rnTestHash("different independently pinned match amount")
		}},
		{"wrong-match-role", func(p *ConditionalDualPreparationPinV1, _ *ConditionalDualPreparationInputV1) {
			p.Match = f.sl.arm.pins.Group
		}},
		{"bad-actual-native-party-consent", func(p *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			var rows []conditionalSLExitProofRowV1
			_ = json.Unmarshal(i.CloseProofsOriginal, &rows)
			rows[0].Signature[0] ^= 1
			i.CloseProofsOriginal = recoveryJSONV3(t, rows)
			p.CloseProofsSHA256 = ownerModeDigestV3(i.CloseProofsOriginal)
		}},
		{"signed-tp-is-not-actual-maker-price", func(p *ConditionalDualPreparationPinV1, i *ConditionalDualPreparationInputV1) {
			plan, _ := DecodeAtomicV3ExitPlan(i.ClosePlanOriginal)
			plan.PriceRaw += 100000000
			plan.Second.LimitRaw = plan.PriceRaw
			raw, e := EncodeAtomicV3ExitPlan(plan)
			if e != nil {
				t.Fatal(e)
			}
			i.ClosePlanOriginal = raw
			p.ClosePlanSHA256 = ownerModeDigestV3(raw)
			// All five genuine native role signatures are independently re-signed.
			var rows []conditionalSLExitProofRowV1
			_ = json.Unmarshal(i.CloseProofsOriginal, &rows)
			for j := range rows {
				rows[j].Signature = protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+rows[j].Role+"\n", raw)
			}
			i.CloseProofsOriginal = recoveryJSONV3(t, rows)
			p.CloseProofsSHA256 = ownerModeDigestV3(i.CloseProofsOriginal)
			var m dualNativeMatchV1
			_ = json.Unmarshal(i.MatchOriginal, &m)
			m.ClosePlanSHA256 = p.ClosePlanSHA256
			m.ActualPriceRaw = plan.PriceRaw
			i.MatchOriginal = recoveryJSONV3(t, m)
			p.MatchOriginalSHA256 = ownerModeDigestV3(i.MatchOriginal)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, i := f.p, f.in
			tc.edit(&p, &i)
			v, e := PrepareConditionalDualProtectionV1(f.current, p, i)
			if a, ok := v.NativeArguments(); e == nil || ok || len(a.ClosePlanOriginal) != 0 {
				t.Fatal("changed detached proof yielded native argument bundle", e)
			}
		})
	}
}

// Scoped helper geometry only; the artificial smaller capacity is not
// claimed to be a physically retained original arming receipt. It proves
// the exact SQL no-skip/no-later-marketability branch for both directions.
func TestConditionalDualPreparationFirstAndRemainderGeometryV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		t.Run(side, func(t *testing.T) {
			f := newDualPreparationFixtureV1(t, side)
			rows, ok := f.current.CurrentRows(f.nowMS / 1000)
			if !ok {
				t.Fatal("verified current fixture")
			}
			maker := f.tp.row
			// Build geometry from the independently checked actual current row.
			for j, r := range rows {
				if r.ID == maker.ID {
					rows[j].RemainingRaw = 10
				}
			}
			first, q, ok := dualPreparationFirstMatchV1(rows, maker.ID, f.sl.arm.grant.OwnerID, f.tp.arm.grant.PositionSide, f.sl.arm.grant.StopMarketWorstRaw, 20)
			if !ok || first.ID != maker.ID || q != 10 {
				t.Fatal("first partial without later eligible row")
			}
			next := maker
			next.ID = "other-ordinary"
			next.OwnerID = "ordinary-owner"
			next.CreatedNS = maker.CreatedNS + 1
			next.Kind = "ORDINARY_OPEN"
			next.GroupRef = ""
			next.LotID = ""
			next.LotVersion = 0
			next.RiskReducing = false
			next.RemainingRaw = 25
			if _, _, ok := dualPreparationFirstMatchV1(append(rows, next), maker.ID, f.sl.arm.grant.OwnerID, f.tp.arm.grant.PositionSide, f.sl.arm.grant.StopMarketWorstRaw, 20); ok {
				t.Fatal("marketable ordinary remainder skipped")
			}
			next.CreatedNS = maker.CreatedNS - 1
			if _, _, ok := dualPreparationFirstMatchV1(append(rows, next), maker.ID, f.sl.arm.grant.OwnerID, f.tp.arm.grant.PositionSide, f.sl.arm.grant.StopMarketWorstRaw, 5); ok {
				t.Fatal("earlier ordinary FIFO bypassed")
			}
			other := maker
			other.ID = "other-protection"
			other.GroupRef = "other-group"
			other.LotID = "other-lot"
			other.OwnerID = "other-owner"
			other.CreatedNS = maker.CreatedNS + 1
			if side == "LONG" {
				other.PriceRaw++
			} else {
				other.PriceRaw--
			}
			if _, _, ok := dualPreparationFirstMatchV1(append(rows, other), maker.ID, f.sl.arm.grant.OwnerID, f.tp.arm.grant.PositionSide, f.sl.arm.grant.StopMarketWorstRaw, 5); ok {
				t.Fatal("better protective row was bypassed")
			}
		})
	}
}

func TestConditionalDualPreparationActualCurrentAheadRefusesV1(t *testing.T) {
	for _, side := range []string{"LONG", "SHORT"} {
		for _, ahead := range []string{"ordinary", "protective"} {
			t.Run(side+"/"+ahead, func(t *testing.T) {
				f := newDualPreparationFixtureV1(t, side, ahead)
				if _, ok := f.current.CurrentRows(f.nowMS / 1000); !ok {
					t.Fatal("expected actual independently verified current fixture")
				}
				// All legitimate member signatures and native plan proof still agree;
				// the absolute first current row has changed and must not be skipped.
				for _, q := range []struct {
					m    ConditionalDualCurrentMemberV1
					role string
				}{{f.in.SL, "SL"}, {f.in.TP, "TP"}} {
					if _, ok := dualPreparationMemberV1(f.current, q.m, f.in.ClosePlanOriginal, q.role, f.p.Match, f.nowMS); !ok {
						t.Fatal("member must reach first-row test", q.role)
					}
				}
				v, e := PrepareConditionalDualProtectionV1(f.current, f.p, f.in)
				if _, ok := v.NativeArguments(); e == nil || ok {
					t.Fatal("actual current competing order skipped", ahead)
				}
			})
		}
	}
}

func TestConditionalDualPreparationWholePairedExactQuantityV1(t *testing.T) {
	f := newDualPreparationFixtureV1(t, "LONG")
	p, i := f.p, f.in
	plan, e := DecodeAtomicV3ExitPlan(i.ClosePlanOriginal)
	if e != nil {
		t.Fatal(e)
	}
	plan.Kind, plan.CloseQtyRaw = "WHOLE_PAIRED_CLOSE", 0
	i.ClosePlanOriginal, e = EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	p.ClosePlanSHA256 = ownerModeDigestV3(i.ClosePlanOriginal)
	var proofs []conditionalSLExitProofRowV1
	if json.Unmarshal(i.CloseProofsOriginal, &proofs) != nil {
		t.Fatal("proofs")
	}
	for j := range proofs {
		proofs[j].Signature = protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+proofs[j].Role+"\n", i.ClosePlanOriginal)
	}
	i.CloseProofsOriginal = recoveryJSONV3(t, proofs)
	p.CloseProofsSHA256 = ownerModeDigestV3(i.CloseProofsOriginal)
	var m dualNativeMatchV1
	if json.Unmarshal(i.MatchOriginal, &m) != nil {
		t.Fatal("match")
	}
	m.ClosePlanSHA256 = p.ClosePlanSHA256
	m.RequestedQtyRaw = plan.First.QtyRaw
	m.ActualQtyRaw = plan.First.QtyRaw
	i.MatchOriginal = recoveryJSONV3(t, m)
	p.MatchOriginalSHA256 = ownerModeDigestV3(i.MatchOriginal)
	p.IndependentMatchProofSHA256 = rnTestHash("independent whole-pair match proof fixture")
	v, e := PrepareConditionalDualProtectionV1(f.current, p, i)
	args, ok := v.NativeArguments()
	var si, ti ConditionalProtectionIntentV1
	if e != nil || !ok || !ownerModeDecodeV3(args.SLIntentOriginal, &si, 8192) || !ownerModeDecodeV3(args.TPIntentOriginal, &ti, 8192) || si.QtyRaw != plan.First.QtyRaw || ti.QtyRaw != plan.Second.QtyRaw {
		t.Fatal("exact whole paired preparation", e)
	}
}
