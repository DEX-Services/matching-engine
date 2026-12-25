package futuresv2wallet

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

// A synthetic two-decision native-original proof fixture, not a DB or
// process restart. It exercises the actual independently pinned read-only
// recovery path with separately recreated checkpoint evidence.
type unequalSequenceFixtureV1 struct {
	source     ownerModeRecoverySourceImageV3
	book       []byte
	cash, held map[string]int64
	lease      string
	now        int64
}

type unequalSequenceCheckpointV1 struct {
	state            NativePlanVerifiedPrestateV1
	raw, sig, source []byte
}
type unequalSequenceOriginalV1 struct {
	plan       StockUnequalPairedPlanV1
	receipt    StockUnequalReceiptV1
	raw, event []byte
	verify     func(unequalSequenceCheckpointV1) (StockUnequalVerifiedOriginalV1, error)
	retained   func(unequalSequenceCheckpointV1) (StockUnequalOriginalReviewPinV1, []byte)
}

func unequalSequenceStateV1(t *testing.T, p StockUnequalPairedPlanV1, f *unequalSequenceFixtureV1, observed int64, cpRef string, key byte) unequalSequenceCheckpointV1 {
	t.Helper()
	source, book, lease := recoveryJSONV3(t, f.source), f.book, f.lease
	makeState := func(source, book []byte, srcSeq, bookSeq, observed, expiry, at int64, cpRef string, key byte) (NativePlanVerifiedPrestateV1, []byte, []byte) {
		cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: cpRef, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: ownerModeDigestV3(source), BookSHA256: ownerModeDigestV3(book), ObservedUnix: observed, ExpiresUnix: expiry}
		cpRaw := recoveryJSONV3(t, cp)
		signer := protectPinV1(key, "checkpoint-"+cpRef)
		pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, CheckpointRef: cpRef, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, LeaseSHA256: lease, CheckpointSignerRef: signer.Ref, CheckpointSigner: signer.Key, ExpiresUnix: expiry}
		r := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: srcSeq, BookSequence: bookSeq, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
		sig := protectSignV1(key, nativeStockCheckpointDomainV1, cpRaw)
		v, e := VerifyNativePlanPrestateV1(pin, r, cpRaw, sig, at)
		if e != nil {
			t.Fatal("actual signed native source", cpRef, e)
		}
		return v, cpRaw, sig
	}

	v, cp, sig := makeState(source, book, f.source.SourceSequence, f.source.BookSequence, observed, f.now+60, f.now, cpRef, key)
	return unequalSequenceCheckpointV1{v, cp, sig, source}
}

func unequalSequenceCommitFixtureV1(t *testing.T, f *unequalSequenceFixtureV1, p StockUnequalPairedPlanV1, before unequalSequenceCheckpointV1, decision int64, tx string, cpRef string, cpKey byte) (unequalSequenceOriginalV1, unequalSequenceCheckpointV1) {
	t.Helper()
	pre, oc, os := before.state, before.raw, before.sig
	p.CheckpointRef, p.SourceSequence, p.BookSequence = pre.pin.CheckpointRef, pre.pin.SourceSequence, pre.pin.BookSequence
	p.SourceSHA256, p.BookSHA256 = pre.pin.SourceSHA256, pre.pin.BookSHA256
	p.ObservedUnix, p.ExpiresUnix = pre.checkpoint.ObservedUnix, f.now+50
	plan, e := EncodeStockUnequalPairedPlanV1(p)
	if e != nil {
		t.Fatal("approved fixture plan", e)
	}
	m, e := CalculateStockUnequalPairedV1(p)
	if e != nil {
		t.Fatal("approved fixture math", e)
	}
	cash, held := f.cash, f.held
	actual := func(l AtomicV3ExitLeg, a StockUnequalLegAllocationV1) StockUnequalLegOriginalV1 {
		return StockUnequalLegOriginalV1{Version: 1, Type: "STOCK_UNEQUAL_PAIRED_LEG_V1", ActionRef: p.ActionRef, Side: l.Side, OwnerID: l.OwnerID, LotID: l.LotID, LotVersionBefore: a.VersionBefore, LotVersionAfter: a.VersionAfter, Terminal: a.Terminal, QtyBeforeRaw: a.QtyBefore, QtyClosedRaw: a.QtyClosed, QtyAfterRaw: a.QtyAfter, BasisBeforeRaw: a.BasisBefore, BasisReleasedRaw: a.BasisReleased, BasisAfterRaw: a.BasisAfter, RiskBeforeRaw: a.RiskBefore, RiskReleasedRaw: a.RiskReleased, RiskAfterRaw: a.RiskAfter, FeeBeforeRaw: a.FeeBefore, FeeReleasedRaw: a.FeeReleased, FeeAfterRaw: a.FeeAfter, PnLRaw: a.PnLRaw, CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: l.CustodySHA256, CustodySHA256After: rnTestHash(tx + " actual after " + l.OwnerID), TotalBeforeRaw: strconv.FormatInt(cash[l.OwnerID], 10), TotalAfterRaw: strconv.FormatInt(cash[l.OwnerID]+a.PnLRaw, 10), HeldBeforeRaw: strconv.FormatInt(held[l.OwnerID], 10), HeldAfterRaw: strconv.FormatInt(held[l.OwnerID]-a.RiskReleased-a.FeeReleased, 10), NativeTxID: tx}
	}
	l, s := actual(p.First, m.Long), actual(p.Second, m.Short)
	lr, sr := recoveryJSONV3(t, l), recoveryJSONV3(t, s)
	receipt := StockUnequalReceiptV1{Version: 1, Type: p.Type, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ownerModeDigestV3(plan), Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: decision, QtyRaw: p.CloseQtyRaw, LongLotID: p.First.LotID, ShortLotID: p.Second.LotID, TradeID: p.TradeID, PriceRaw: p.PriceRaw, LongPnLRaw: m.Long.PnLRaw, ShortPnLRaw: m.Short.PnLRaw, LongHeldReleased: m.Long.RiskReleased + m.Long.FeeReleased, ShortHeldReleased: m.Short.RiskReleased + m.Short.FeeReleased, PoolPrincipalBefore: p.Clearing.PrincipalRaw, PoolPrincipalAfter: m.PoolPrincipalAfter, PoolSurplusBefore: p.Clearing.SurplusRaw, PoolSurplusAfter: m.PoolSurplusAfter, PoolVersionBefore: p.Clearing.Version, PoolVersionAfter: p.Clearing.Version + 1, LongLeg: lr, ShortLeg: sr, LongLegSHA256: ownerModeDigestV3(lr), ShortLegSHA256: ownerModeDigestV3(sr), NativeTxID: tx}
	rec := recoveryJSONV3(t, receipt)
	rs := ownerModeDigestV3(rec)
	ev := recoveryJSONV3(t, stockUnequalNativeEventV1{1, StockUnequalPairedTypeV1, "unequal-paired-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "fixture-destination", receipt.PlanSHA256, rs, p.WriterID, p.WriterGeneration, receipt.NativeTxID})

	// Synthetic same-XID original custody/lot tails; only exact named lots
	// are updated. The unrelated independently admitted counterpart remains.
	for i, raw := range f.source.Custody {
		var c ownerModeRecoveryCustodyV3
		if json.Unmarshal(raw, &c) != nil {
			t.Fatal("custody fixture")
		}
		switch c.OwnerID {
		case l.OwnerID:
			c.Version, c.CustodySHA256 = l.CustodyVersionAfter, l.CustodySHA256After
			cash[c.OwnerID] += l.PnLRaw
			held[c.OwnerID] -= l.RiskReleasedRaw + l.FeeReleasedRaw
		case s.OwnerID:
			c.Version, c.CustodySHA256 = s.CustodyVersionAfter, s.CustodySHA256After
			cash[c.OwnerID] += s.PnLRaw
			held[c.OwnerID] -= s.RiskReleasedRaw + s.FeeReleasedRaw
		case p.Clearing.OwnerID:
			c.Version, c.CustodySHA256 = receipt.PoolVersionAfter, rnTestHash(tx+" pool after")
		}
		f.source.Custody[i] = recoveryJSONV3(t, c)
	}
	rows := make([]json.RawMessage, 0, len(f.source.Positions))
	for _, raw := range f.source.Positions {
		var lot ownerModeRecoveryLotV3
		if json.Unmarshal(raw, &lot) != nil {
			t.Fatal("lot fixture")
		}
		var a *StockUnequalLegOriginalV1
		if lot.ID == l.LotID {
			a = &l
		}
		if lot.ID == s.LotID {
			a = &s
		}
		if a == nil {
			rows = append(rows, raw)
			continue
		}
		if a.Terminal {
			continue
		}
		lot.Version, lot.QtyRaw, lot.EntryNotionalRaw, lot.RiskRaw, lot.FeeRaw = *a.LotVersionAfter, a.QtyAfterRaw, json.Number(strconv.FormatInt(a.BasisAfterRaw, 10)), a.RiskAfterRaw, a.FeeAfterRaw
		rows = append(rows, recoveryJSONV3(t, lot))
	}
	f.source.Positions = rows
	f.source.SourceSequence++
	f.source.Effects = append(f.source.Effects, recoveryJSONV3(t, ownerModeRecoveryEffectV3{p.EffectID, receipt.PlanSHA256, rs}))
	f.source.Outcomes = append(f.source.Outcomes, recoveryJSONV3(t, ownerModeRecoveryOutcomeV3{receipt.PlanSHA256, rs}))
	f.source.Outbox = append(f.source.Outbox, recoveryJSONV3(t, ownerModeRecoveryEventV3{receipt.PlanSHA256, ownerModeDigestV3(ev)}))
	after := unequalSequenceStateV1(t, p, f, decision+1, cpRef, cpKey)
	source, book, lease, now := after.source, f.book, f.lease, f.now
	dig := func(x string) []byte {
		b, e := hex.DecodeString(x)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	party := []conditionalSLExitProofRowV1{}
	var partyPins [5]StockUnequalOriginalPartyProofPinV1
	for j, role := range []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"} {
		owner := []string{p.First.OwnerID, p.Second.OwnerID, "", p.Clearing.OwnerID, ""}[j]
		key := rnTestHash("actual original role " + role)
		sig := bytes.Repeat([]byte{byte(j + 10)}, 64)
		ref := "actual-original-" + role
		party = append(party, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: ref, KeySHA256: key, Signature: sig})
		partyPins[j] = StockUnequalOriginalPartyProofPinV1{Role: role, OwnerID: owner, SignerRef: ref, KeySHA256: key, SignatureSHA256: ownerModeDigestV3(sig), IndependentProofSHA256: rnTestHash("independently authenticated actual role " + role)}
	}
	proof := recoveryJSONV3(t, party)
	makeRead := func(postSource, postBook, currentSource, currentBook []byte, cur NativePlanVerifiedPrestateV1, curCP, curSig []byte) (StockUnequalOriginalReviewPinV1, []byte) {
		scope := StockUnequalOriginalReadPinV1{Head: conditionalHeadV1(cur), ActionRef: p.ActionRef, EffectID: p.EffectID, LongOwnerID: p.First.OwnerID, ShortOwnerID: p.Second.OwnerID, PlanSHA256: receipt.PlanSHA256, ProofSHA256: ownerModeDigestV3(proof), OriginalWriterLeaseSHA256: lease, OriginalCheckpointSigner: OwnerFeeSignerPinV1{Ref: pre.pin.CheckpointSignerRef, Key: pre.pin.CheckpointSigner}, CurrentCheckpointSigner: OwnerFeeSignerPinV1{Ref: cur.pin.CheckpointSignerRef, Key: cur.pin.CheckpointSigner}, OriginalCheckpointManifestSHA256: ownerModeDigestV3(oc), CurrentCheckpointManifestSHA256: ownerModeDigestV3(curCP), ReadApprovalRef: "read-approval", ReadApprovalSignerRef: "read-signer", ReadApprovalKeySHA256: rnTestHash("actual read signer key"), ExpiresUnix: min(cur.checkpoint.ExpiresUnix, now+40)}
		h := scope.Head
		ra := recoveryJSONV3(t, stockUnequalReadApprovalV1{1, scope.ReadApprovalRef, scope.ActionRef, scope.EffectID, scope.PlanSHA256, scope.ProofSHA256, lease, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, scope.LongOwnerID, scope.ShortOwnerID, h, "bitdx_futures_v2_atomic_exit_recovery_reader", scope.ExpiresUnix})
		ras := bytes.Repeat([]byte{99}, 64)
		scope.ReadApprovalSHA256 = ownerModeDigestV3(ra)
		scope.ReadApprovalSignatureSHA256 = ownerModeDigestV3(ras)
		r := StockUnequalOriginalReadbackV1{PlanOriginal: plan, IndependentProofsOriginal: proof, ReceiptOriginal: rec, LongLegOriginal: lr, ShortLegOriginal: sr, PostSourceOriginal: postSource, PostBookOriginal: postBook, EventOriginal: ev, OriginalWriterLeaseDigest: dig(lease), OriginalCheckpointBytes: oc, OriginalCheckpointSignerRef: scope.OriginalCheckpointSigner.Ref, OriginalCheckpointKeyDigest: dig(ownerModeDigestV3(scope.OriginalCheckpointSigner.Key)), OriginalCheckpointSignature: os, CurrentCheckpointBytes: curCP, CurrentCheckpointSignerRef: scope.CurrentCheckpointSigner.Ref, CurrentCheckpointKeyDigest: dig(ownerModeDigestV3(scope.CurrentCheckpointSigner.Key)), CurrentCheckpointSignature: curSig, CurrentSourceBytes: currentSource, CurrentBookBytes: currentBook, PreSourceSeq: p.SourceSequence, PreBookSeq: p.BookSequence, PreSourceDigest: dig(p.SourceSHA256), PreBookDigest: dig(p.BookSHA256), PostSourceSeq: p.SourceSequence + 1, PostBookSeq: p.BookSequence, PostSourceDigest: dig(ownerModeDigestV3(postSource)), PostBookDigest: dig(ownerModeDigestV3(postBook)), ReadApprovalOriginal: ra, ReadApprovalSignerRef: scope.ReadApprovalSignerRef, ReadApprovalKeyDigest: dig(scope.ReadApprovalKeySHA256), ReadApprovalSignature: ras}
		raw, e := EncodeStockUnequalOriginalReadbackV1(r, scope, now)
		if e != nil {
			t.Fatal("thin native exact original", e)
		}
		return StockUnequalOriginalReviewPinV1{Scope: scope, OriginalReadSHA256: ownerModeDigestV3(raw), IndependentReadProofSHA256: rnTestHash("actual independently retained read"), OriginalApprovalRef: p.ApprovalRef, OriginalApprovalSHA256: p.ApprovalSHA256, IndependentOriginalAdmissionProofSHA256: rnTestHash("actual original native admission"), IndependentOriginalNoProtectionProofSHA256: rnTestHash("actual original no active protection mode"), IndependentOriginalSameXIDProofSHA256: rnTestHash("actual independent same XID"), Parties: partyPins}, raw
	}

	retained := func(cur unequalSequenceCheckpointV1) (StockUnequalOriginalReviewPinV1, []byte) {
		return makeRead(source, book, cur.source, book, cur.state, cur.raw, cur.sig)
	}
	verify := func(cur unequalSequenceCheckpointV1) (StockUnequalVerifiedOriginalV1, error) {
		pin, raw := retained(cur)
		return VerifyStockUnequalOriginalV1(raw, pin, pre, cur.state, now)
	}
	return unequalSequenceOriginalV1{p, receipt, rec, ev, verify, retained}, after
}

func TestStockUnequalTwoFiveOriginalReplayAndResidualV1(t *testing.T) {
	for _, mirror := range []bool{false, true} {
		name := "smaller-long"
		if mirror {
			name = "smaller-short"
		}
		t.Run(name, func(t *testing.T) {
			now := time.Now().UTC().Unix()
			p := unequalPlanFixtureV1()
			p.CloseQtyRaw = 2
			p.First.QtyRaw = 2
			if mirror {
				p.First.QtyRaw, p.Second.QtyRaw = 5, 2
				p.First.EntryNotionalRaw, p.Second.EntryNotionalRaw = 13, 7
				p.First.RiskRaw, p.Second.RiskRaw = 10, 9
				p.First.FeeRaw, p.Second.FeeRaw = 3, 2
			}
			p.First.LotID = "origin-long:LONG"
			p.Second.LotID = "origin-short:SHORT"
			other := p.First
			if mirror {
				other = p.Second
			}
			other.OwnerID, other.OrderID, other.LotID, other.CustodyRef, other.InstructionRef = "counter-owner", "counter-order", "counter-order:"+other.Side, "counter-custody", "counter-instruction"
			other.QtyRaw, other.EntryNotionalRaw, other.RiskRaw, other.FeeRaw = 4, 8, 9, 3
			makeCust := func(l AtomicV3ExitLeg) ownerModeRecoveryCustodyV3 {
				return ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256}
			}
			makeLot := func(l AtomicV3ExitLeg) ownerModeRecoveryLotV3 {
				return ownerModeRecoveryLotV3{ID: l.LotID, Account: l.OwnerID, Side: l.Side, QtyRaw: l.QtyRaw, EntryPriceRaw: p.PriceRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(l.EntryNotionalRaw, 10)), RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, Version: l.Version, OriginOrderID: l.OrderID}
			}
			book := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: 1, Orders: recoveryRowsV3(t)})
			f := unequalSequenceFixtureV1{source: ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: 1, BookSequence: 1, BookSHA256: ownerModeDigestV3(book), Custody: recoveryRowsV3(t, makeCust(p.First), makeCust(p.Second), makeCust(other), ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, p.Clearing.Version, p.Clearing.CustodySHA256}), Positions: recoveryRowsV3(t, makeLot(p.First), makeLot(p.Second), makeLot(other)), Effects: recoveryRowsV3(t), Outcomes: recoveryRowsV3(t), Outbox: recoveryRowsV3(t)}, book: book, cash: map[string]int64{}, held: map[string]int64{}, lease: rnTestHash("original lease"), now: now}
			for _, leg := range []AtomicV3ExitLeg{p.First, p.Second, other} {
				f.cash[leg.OwnerID] = 100
				f.held[leg.OwnerID] = leg.RiskRaw + leg.FeeRaw + 4
			}
			pre := unequalSequenceStateV1(t, p, &f, now-20, "before-two-five", 1)
			first, post := unequalSequenceCommitFixtureV1(t, &f, p, pre, now-14, "42", "after-two-five", 2)
			m, e := CalculateStockUnequalPairedV1(first.plan)
			if e != nil {
				t.Fatal(e)
			}
			small, big := m.Long, m.Short
			survivor := p.Second
			if mirror {
				small, big = m.Short, m.Long
				survivor = p.First
			}
			if !small.Terminal || small.VersionAfter != nil || small.QtyAfter != 0 || small.BasisReleased != 7 || small.RiskReleased != 9 || small.FeeReleased != 2 || big.Terminal || big.VersionAfter == nil || big.QtyAfter != 3 || big.BasisReleased != 5 || big.RiskReleased != 4 || big.FeeReleased != 1 || big.BasisAfter != 8 || big.RiskAfter != 6 || big.FeeAfter != 2 {
				t.Fatalf("wrong exact two-five allocations %+v %+v", small, big)
			}
			v, e := first.verify(post)
			if e != nil {
				t.Fatal("actual first synthetic original", e)
			}
			got, ok := v.OriginalReceipt(now)
			if !ok || !bytes.Equal(got, first.raw) {
				t.Fatal("exact original bytes")
			}
			if _, _, ok = v.CurrentBook(now); !ok {
				t.Fatal("actual current post")
			}
			// New independently admitted action uses exact survivor from the
			// verified current lot/custody, never recomputes from original qty5.
			live := post.state.lots[survivor.LotID]
			c := post.state.custody[survivor.OwnerID]
			basis, err := strconv.ParseInt(live.EntryNotionalRaw.String(), 10, 64)
			if err != nil || basis != 8 {
				t.Fatal("verified residual basis", err)
			}
			survivor.QtyRaw, survivor.Version, survivor.EntryNotionalRaw, survivor.RiskRaw, survivor.FeeRaw = live.QtyRaw, live.Version, basis, live.RiskRaw, live.FeeRaw
			survivor.CustodyVersion, survivor.CustodySHA256 = c.Version, c.CustodySHA256
			follow := p
			follow.ActionRef, follow.EffectID, follow.TradeID = "exit-follow-action", "exit-follow-effect", "follow-trade"
			follow.ApprovalRef, follow.ApprovalSHA256 = "follow-approval", rnTestHash("independent follow approval")
			follow.MatchEvidenceRef, follow.MatchEvidenceSHA256 = "follow-match", rnTestHash("independent follow match")
			follow.CloseQtyRaw = 3
			if mirror {
				follow.First, follow.Second = survivor, other
			} else {
				follow.First, follow.Second = other, survivor
			}
			pool := post.state.custody[p.Clearing.OwnerID]
			follow.Clearing.Version, follow.Clearing.CustodySHA256, follow.Clearing.PrincipalRaw, follow.Clearing.SurplusRaw = pool.Version, pool.CustodySHA256, first.receipt.PoolPrincipalAfter, first.receipt.PoolSurplusAfter
			second, final := unequalSequenceCommitFixtureV1(t, &f, follow, post, now-7, "43", "after-final", 3)
			secondMath, e := CalculateStockUnequalPairedV1(second.plan)
			if e != nil {
				t.Fatal(e)
			}
			tail, remaining := secondMath.Short, secondMath.Long
			if mirror {
				tail, remaining = secondMath.Long, secondMath.Short
			}
			if !tail.Terminal || tail.VersionAfter != nil || tail.QtyAfter != 0 || tail.BasisReleased != 8 || tail.RiskReleased != 6 || tail.FeeReleased != 2 || big.BasisReleased+tail.BasisReleased != 13 || big.RiskReleased+tail.RiskReleased != 10 || big.FeeReleased+tail.FeeReleased != 3 || remaining.Terminal || remaining.QtyAfter != 1 {
				t.Fatalf("wrong final residual rounding %+v %+v", tail, remaining)
			}
			if _, e = second.verify(final); e != nil {
				t.Fatal("second independently verified original", e)
			}
			// Recreate the checkpoint verifier from retained raw evidence (new
			// object, no process/DB action); first missing ACK is read-only.
			rebuilt := unequalSequenceStateV1(t, p, &f, now-6, "after-final", 3)
			historical, e := first.verify(rebuilt)
			if e != nil {
				t.Fatal("same historical original", e)
			}
			again, ok := historical.OriginalReceipt(now)
			if !ok || !bytes.Equal(again, first.raw) || len(rebuilt.state.stockHistory.effects) != 2 || rebuilt.state.stockHistory.effects[first.plan.EffectID].ReceiptSHA256 != ownerModeDigestV3(first.raw) || rebuilt.state.stockHistory.effects[second.plan.EffectID].ReceiptSHA256 != ownerModeDigestV3(second.raw) {
				t.Fatal("one immutable effect each; original lost or counted twice")
			}
			if _, _, ok = historical.CurrentBook(now); ok {
				t.Fatal("lost ACK historical image adopted as current")
			}
			if _, ok = rebuilt.state.lots[survivor.LotID]; ok {
				t.Fatal("final terminal lot resurrected")
			}
			if got := f.held[survivor.OwnerID]; got != 4 {
				t.Fatal("unrelated held reservation changed", got)
			}
		})
	}
}
