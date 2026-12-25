package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func unionSealFixtureV1(t *testing.T, r *StockUnionPublicationReviewV1) (StockUnionPublicationReviewPinV1, []byte) {
	t.Helper()
	r.PlanSHA256 = ownerModeDigestV3(r.PlanOriginal)
	r.OutcomeSHA256 = ownerModeDigestV3(r.OutcomeOriginal)
	r.EventSHA256 = ownerModeDigestV3(r.EventOriginal)
	r.PostSourceSHA256 = ownerModeDigestV3(r.PostSourceOriginal)
	r.PostBookSHA256 = ownerModeDigestV3(r.PostBookOriginal)
	r.Head.SourceSHA256 = ownerModeDigestV3(r.CurrentSourceOriginal)
	r.Head.BookSHA256 = ownerModeDigestV3(r.CurrentBookOriginal)
	signer := protectPinV1(2, "current-publication-checkpoint")
	p := StockUnionPublicationReviewPinV1{Head: r.Head, GrantEpoch: r.GrantEpoch, GrantSHA256: r.GrantSHA256, Destination: r.Destination, PreviousDispatch: r.PreviousDispatch, PreviousEventSHA256: r.PreviousEventSHA256, NextDispatch: r.DispatchNo, CurrentCheckpointSigner: signer, ReadApprovalRef: "read-approval", ReadApprovalSignerRef: "review-signer", ReadApprovalKeySHA256: rnTestHash("distinct independent read key"), ExpiresUnix: 115}
	h := p.Head
	cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: h.CheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 105, ExpiresUnix: 120}
	r.CurrentCheckpointOriginal = recoveryJSONV3(t, cp)
	r.CurrentCheckpointSignerRef = signer.Ref
	r.CurrentCheckpointKeySHA256 = ownerModeDigestV3(signer.Key)
	r.CurrentCheckpointSignature = protectSignV1(2, nativeStockCheckpointDomainV1, r.CurrentCheckpointOriginal)
	p.CurrentCheckpointManifestSHA256 = ownerModeDigestV3(r.CurrentCheckpointOriginal)
	r.ReadApprovalOriginal = recoveryJSONV3(t, stockUnionApprovalV1{1, p.ReadApprovalRef, h, p.GrantEpoch, p.GrantSHA256, p.Destination, p.PreviousDispatch, p.PreviousEventSHA256, p.NextDispatch, StockUnionPublicationReviewRoleV1, p.ExpiresUnix})
	r.ReadApprovalSignerRef = p.ReadApprovalSignerRef
	r.ReadApprovalKeySHA256 = p.ReadApprovalKeySHA256
	r.ReadApprovalSignature = bytes.Repeat([]byte{99}, 64)
	p.ReadApprovalSHA256 = ownerModeDigestV3(r.ReadApprovalOriginal)
	p.ReadApprovalSignatureSHA256 = ownerModeDigestV3(r.ReadApprovalSignature)
	return p, recoveryJSONV3(t, r)
}

func unionOldFixtureV1(t *testing.T, actor string, previous bool) (StockUnionPublicationReviewV1, StockUnionPublicationReviewPinV1, []byte) {
	t.Helper()
	var f ownerModeRecoveryReadV3
	var plan []byte
	var effects []StockUnionPublicationEffectV1
	var ref, kind string
	if actor == "OPEN_OWNER" || actor == "OPEN_BOT" {
		x := newRecoveryFixtureV3(t, "post-only")
		f, plan = x.r, x.plan
		pl, e := DecodeOwnerModePlanV3(plan)
		if e != nil {
			t.Fatal(e)
		}
		o, e := DecodeOwnerModeOutcomeV3(mustDecodeRecoveryFixtureV3(f.OutcomeBytes), pl)
		if e != nil {
			t.Fatal(e)
		}
		ref, kind = pl.PlanRef, "owner-mode-outcome"
		add := func(rr *OwnerModeReceiptV3) {
			if rr != nil {
				effects = append(effects, StockUnionPublicationEffectV1{rr.Effect.EffectID, rr.ReceiptBytes})
			}
		}
		add(o.Reserve)
		for j := range o.Fills {
			add(&o.Fills[j])
		}
		add(o.Remainder)
	} else {
		x := newExitRecoveryFixtureV3(t, "CANCEL")
		f, plan = x.r, x.plan
		ref, kind = x.receipt.ActionRef, "owner-exit-outcome"
		effects = []StockUnionPublicationEffectV1{{x.receipt.EffectID, mustDecodeRecoveryFixtureV3(f.OutcomeBytes)}}
	}
	sort.Slice(effects, func(i, j int) bool { return effects[i].EffectID < effects[j].EffectID })
	dest := "fixture-destination"
	event := recoveryJSONV3(t, stockUnionOldEventV1{3, kind, f.ReleaseRef, f.ReleaseEpoch, f.Symbol, dest, f.PlanSHA256, f.OutcomeSHA256, f.WriterID, f.WriterGeneration})
	var src ownerModeRecoverySourceImageV3
	if e := json.Unmarshal(mustDecodeRecoveryFixtureV3(f.PostSourceBytes), &src); e != nil {
		t.Fatal(e)
	}
	src.Outbox = recoveryRowsV3(t, ownerModeRecoveryEventV3{f.PlanSHA256, ownerModeDigestV3(event)})
	seq := int64(1)
	prevSHA := ""
	var previousRaw []byte
	previousActor, previousTx := "", ""
	if previous {
		seq = 2
		prevPlan := rnTestHash("prior actual plan")
		previousRaw = recoveryJSONV3(t, stockUnionOldEventV1{3, "owner-mode-outcome", f.ReleaseRef, f.ReleaseEpoch, f.Symbol, dest, prevPlan, rnTestHash("prior actual outcome"), f.WriterID, f.WriterGeneration})
		prevSHA = ownerModeDigestV3(previousRaw)
		previousActor, previousTx = "OPEN_OWNER", "41"
		src.Outbox = append(recoveryRowsV3(t, ownerModeRecoveryEventV3{prevPlan, prevSHA}), src.Outbox...)
		src.Outcomes = append(src.Outcomes, recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{prevPlan, rnTestHash("prior actual outcome")})...)
		src.Effects = append(src.Effects, recoveryRowsV3(t, ownerModeRecoveryEffectV3{"prior-effect", prevPlan, rnTestHash("prior actual receipt")})...)
	}
	postSource := recoveryJSONV3(t, src)
	postBook := mustDecodeRecoveryFixtureV3(f.PostBookBytes)
	head := ConditionalProtectionHeadV1{f.ReleaseRef, f.ReleaseEpoch, f.Symbol, f.WriterID, f.WriterGeneration, rnTestHash("current lease"), "current-cp", f.PostSourceSequence, f.PostBookSequence, ownerModeDigestV3(postSource), ownerModeDigestV3(postBook)}
	r := StockUnionPublicationReviewV1{Version: 1, ReviewOnly: true, Head: head, GrantEpoch: 2, GrantSHA256: rnTestHash("actual publication grant"), Destination: dest, PreviousDispatch: seq - 1, PreviousEventSHA256: prevSHA, PreviousEventOriginal: previousRaw, PreviousActor: previousActor, PreviousNativeTxID: previousTx, DispatchNo: seq, CurrentDispatch: seq, Actor: actor, ItemRef: ref, NativeTxID: "42", PlanOriginal: plan, OutcomeOriginal: mustDecodeRecoveryFixtureV3(f.OutcomeBytes), EventOriginal: event, Effects: effects,
		PreSourceSequence: f.PreSourceSequence, PreBookSequence: f.PreBookSequence, PreSourceSHA256: f.PreSourceSHA256, PreBookSHA256: f.PreBookSHA256, PostSourceSequence: f.PostSourceSequence, PostBookSequence: f.PostBookSequence, PostSourceOriginal: postSource, PostBookOriginal: postBook, CurrentSourceOriginal: postSource, CurrentBookOriginal: postBook}
	pin, raw := unionSealFixtureV1(t, &r)
	return r, pin, raw
}
func TestStockUnionPublicationReviewV1(t *testing.T) {
	for _, actor := range []string{"OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL"} {
		t.Run(actor, func(t *testing.T) {
			r, p, raw := unionOldFixtureV1(t, actor, actor == "EXIT_OWNER" || actor == "EXIT_BOT_CANCEL")
			got, e := DecodeStockUnionPublicationReviewV1(raw, p, 106)
			if e != nil || got.PublicationAuthorized || !got.ReviewOnly || !bytes.Equal(got.EventOriginal, r.EventOriginal) {
				t.Fatalf("exact raw read: %v", e)
			}
			for name, mutate := range map[string]func(*StockUnionPublicationReviewV1){
				"skip": func(x *StockUnionPublicationReviewV1) { x.DispatchNo++ }, "unknown": func(x *StockUnionPublicationReviewV1) { x.Actor = "HISTORICAL_RELEASE" },
				"publication-claim": func(x *StockUnionPublicationReviewV1) { x.PublicationAuthorized = true }, "different-event": func(x *StockUnionPublicationReviewV1) { x.EventOriginal = []byte("changed") },
				"wrong-prior": func(x *StockUnionPublicationReviewV1) { x.PreviousEventSHA256 = rnTestHash("unrelated") },
				"wrong-receipt": func(x *StockUnionPublicationReviewV1) {
					x.Effects = append([]StockUnionPublicationEffectV1(nil), x.Effects...)
					x.Effects[0].ReceiptOriginal = []byte("changed")
				},
			} {
				t.Run(name, func(t *testing.T) {
					bad := r
					mutate(&bad)
					if _, e := EncodeStockUnionPublicationReviewV1(bad, p, 106); e == nil {
						t.Fatal("accepted")
					}
				})
			}
			if _, e := DecodeStockUnionPublicationReviewV1(raw, p, 115); e == nil {
				t.Fatal("expired")
			}
		})
	}
}

func TestStockUnionPublicationUnequalV1(t *testing.T) {
	p := unequalPlanFixtureV1()
	p.First.LotID = "fixture-long:LONG"
	p.Second.LotID = "fixture-short:SHORT"
	plan, e := EncodeStockUnequalPairedPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeAtomicV3ExitPlan(plan); e == nil {
		t.Fatal("old V3 plan decoder accepted new actor")
	}
	if _, e = DecodeStockUnequalPairedPlanV1(append([]byte(" "), plan...)); e == nil {
		t.Fatal("noncanonical input accepted")
	}
	m, _ := CalculateStockUnequalPairedV1(p)
	raw := func(v any) []byte {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	actual := func(l AtomicV3ExitLeg, a StockUnequalLegAllocationV1) StockUnequalLegOriginalV1 {
		return StockUnequalLegOriginalV1{Version: 1, Type: "STOCK_UNEQUAL_PAIRED_LEG_V1", ActionRef: p.ActionRef, Side: l.Side, OwnerID: l.OwnerID, LotID: l.LotID, LotVersionBefore: a.VersionBefore, LotVersionAfter: a.VersionAfter, Terminal: a.Terminal,
			QtyBeforeRaw: a.QtyBefore, QtyClosedRaw: a.QtyClosed, QtyAfterRaw: a.QtyAfter, BasisBeforeRaw: a.BasisBefore, BasisReleasedRaw: a.BasisReleased, BasisAfterRaw: a.BasisAfter, RiskBeforeRaw: a.RiskBefore, RiskReleasedRaw: a.RiskReleased, RiskAfterRaw: a.RiskAfter, FeeBeforeRaw: a.FeeBefore, FeeReleasedRaw: a.FeeReleased, FeeAfterRaw: a.FeeAfter, PnLRaw: a.PnLRaw,
			CustodyRef: l.CustodyRef, CustodyVersionBefore: l.CustodyVersion, CustodyVersionAfter: l.CustodyVersion + 1, CustodySHA256Before: l.CustodySHA256, CustodySHA256After: strings.Repeat("b", 64), TotalBeforeRaw: "100", TotalAfterRaw: strconv.FormatInt(100+a.PnLRaw, 10), HeldBeforeRaw: "20", HeldAfterRaw: strconv.FormatInt(20-a.RiskReleased-a.FeeReleased, 10), NativeTxID: "42"}
	}
	l, s := actual(p.First, m.Long), actual(p.Second, m.Short)
	lr, sr := raw(l), raw(s)
	r := StockUnequalReceiptV1{Version: 1, Type: p.Type, Kind: p.Kind, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ownerModeDigestV3(plan), Status: "COMMITTED", WriterGeneration: p.WriterGeneration, DecisionUnix: 105, QtyRaw: p.CloseQtyRaw, LongLotID: p.First.LotID, ShortLotID: p.Second.LotID, TradeID: p.TradeID, PriceRaw: p.PriceRaw, LongPnLRaw: m.Long.PnLRaw, ShortPnLRaw: m.Short.PnLRaw, LongHeldReleased: m.Long.RiskReleased + m.Long.FeeReleased, ShortHeldReleased: m.Short.RiskReleased + m.Short.FeeReleased, PoolPrincipalBefore: p.Clearing.PrincipalRaw, PoolPrincipalAfter: m.PoolPrincipalAfter, PoolSurplusBefore: p.Clearing.SurplusRaw, PoolSurplusAfter: m.PoolSurplusAfter, PoolVersionBefore: p.Clearing.Version, PoolVersionAfter: p.Clearing.Version + 1, LongLeg: lr, ShortLeg: sr, LongLegSHA256: ownerModeDigestV3(lr), ShortLegSHA256: ownerModeDigestV3(sr), NativeTxID: "42"}
	rec := raw(r)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, rec, lr, sr); e != nil {
		t.Fatal("exact synthetic original", e)
	}
	if _, e = DecodeAtomicV3ExitReceipt(rec, plan); e == nil {
		t.Fatal("old V3 receipt path accepted new actor")
	}
	ev := raw(stockUnequalNativeEventV1{1, StockUnequalPairedTypeV1, "unequal-paired-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "fixture-destination", ownerModeDigestV3(plan), ownerModeDigestV3(rec), p.WriterID, p.WriterGeneration, r.NativeTxID})
	book := raw(ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: 2, Orders: []json.RawMessage{}})
	cust := recoveryRowsV3(t, ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersionAfter, l.CustodySHA256After}, ownerModeRecoveryCustodyV3{s.OwnerID, s.CustodyRef, s.CustodyVersionAfter, s.CustodySHA256After}, ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, r.PoolVersionAfter, rnTestHash("pool actual after")})
	positions := recoveryRowsV3(t, ownerModeRecoveryLotV3{ID: s.LotID, Account: s.OwnerID, Side: s.Side, QtyRaw: s.QtyAfterRaw, EntryPriceRaw: p.PriceRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(s.BasisAfterRaw, 10)), RiskRaw: s.RiskAfterRaw, FeeRaw: s.FeeAfterRaw, Version: *s.LotVersionAfter, OriginOrderID: p.Second.OrderID})
	src := raw(ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: 2, BookSequence: 2, BookSHA256: ownerModeDigestV3(book), Custody: cust, Positions: positions, Effects: recoveryRowsV3(t, ownerModeRecoveryEffectV3{p.EffectID, ownerModeDigestV3(plan), ownerModeDigestV3(rec)}), Outcomes: recoveryRowsV3(t, ownerModeRecoveryOutcomeV3{ownerModeDigestV3(plan), ownerModeDigestV3(rec)}), Outbox: recoveryRowsV3(t, ownerModeRecoveryEventV3{ownerModeDigestV3(plan), ownerModeDigestV3(ev)})})
	head := ConditionalProtectionHeadV1{p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.WriterID, p.WriterGeneration, rnTestHash("lease"), "current-cp", 2, 2, ownerModeDigestV3(src), ownerModeDigestV3(book)}
	x := StockUnionPublicationReviewV1{Version: 1, ReviewOnly: true, Head: head, GrantEpoch: 2, GrantSHA256: rnTestHash("actual grant"), Destination: "fixture-destination", DispatchNo: 1, CurrentDispatch: 1, Actor: "EXIT_UNEQUAL_PAIRED", ItemRef: p.ActionRef, NativeTxID: "42", PlanOriginal: plan, OutcomeOriginal: rec, EventOriginal: ev, Effects: []StockUnionPublicationEffectV1{{p.EffectID, rec}}, LongLegOriginal: lr, ShortLegOriginal: sr, PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: 2, PostBookSequence: 2, PostSourceOriginal: src, PostBookOriginal: book, CurrentSourceOriginal: src, CurrentBookOriginal: book}
	pin, rr := unionSealFixtureV1(t, &x)
	if got, e := DecodeStockUnionPublicationReviewV1(rr, pin, 106); e != nil || got.Actor != "EXIT_UNEQUAL_PAIRED" {
		t.Fatalf("distinct original: %v", e)
	}
	bad := x
	bad.Actor = "EXIT_OWNER"
	if _, e := EncodeStockUnionPublicationReviewV1(bad, pin, 106); e == nil {
		t.Fatal("old actor accepted distinct unequal")
	}
	bad = x
	bad.ShortLegOriginal = nil
	if _, e := EncodeStockUnionPublicationReviewV1(bad, pin, 106); e == nil {
		t.Fatal("omitted distinct leg")
	}
}

func TestStockUnionPublicationHistoryV1(t *testing.T) {
	r, _, _ := unionOldFixtureV1(t, "EXIT_OWNER", true)
	var src ownerModeRecoverySourceImageV3
	if json.Unmarshal(r.CurrentSourceOriginal, &src) != nil {
		t.Fatal("fixture")
	}
	r.Head.SourceSequence++
	src.SourceSequence++
	r.CurrentSourceOriginal = recoveryJSONV3(t, src)
	pin, raw := unionSealFixtureV1(t, &r)
	if _, e := DecodeStockUnionPublicationReviewV1(raw, pin, 106); e != nil {
		t.Fatal("genuine later unchanged history", e)
	}
	for _, kind := range []string{"receipt", "outcome"} {
		t.Run(kind, func(t *testing.T) {
			bad := r
			var later ownerModeRecoverySourceImageV3
			if json.Unmarshal(r.CurrentSourceOriginal, &later) != nil {
				t.Fatal("fixture")
			}
			if kind == "receipt" {
				var v ownerModeRecoveryEffectV3
				json.Unmarshal(later.Effects[len(later.Effects)-1], &v)
				v.ReceiptSHA256 = rnTestHash("different earlier receipt")
				later.Effects[len(later.Effects)-1] = recoveryJSONV3(t, v)
			} else {
				var v ownerModeRecoveryOutcomeV3
				json.Unmarshal(later.Outcomes[len(later.Outcomes)-1], &v)
				v.OutcomeSHA256 = rnTestHash("different earlier outcome")
				later.Outcomes[len(later.Outcomes)-1] = recoveryJSONV3(t, v)
			}
			bad.CurrentSourceOriginal = recoveryJSONV3(t, later)
			repin, raw := unionSealFixtureV1(t, &bad)
			if _, e := DecodeStockUnionPublicationReviewV1(raw, repin, 106); e == nil {
				t.Fatal("repinned changed unrelated prior " + kind)
			}
		})
	}
}
