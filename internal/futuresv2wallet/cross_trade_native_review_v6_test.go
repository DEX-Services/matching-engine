package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

func cxTradeCurrentFixtureV6(t *testing.T, w CrossCustodyWitnessV1, book []byte, closeOnly bool) CrossNativeTradeCurrentV6 {
	t.Helper()
	cxOpenAttachBookV1(&w, book)
	wr := cxJSON(t, w)
	raw := cxNativeRawV6(t, w)
	var v CrossNativeTradeCurrentV6
	var e error
	if closeOnly {
		v, e = VerifyCrossNativeTradeCloseCurrentV6(raw, wr, book, cxPin(w, wr), "BTC-BI2XUSD", crossNowTestV1)
	} else {
		v, e = VerifyCrossNativeTradeCurrentV6(raw, wr, book, cxPin(w, wr), "BTC-BI2XUSD", crossNowTestV1)
	}
	if e != nil {
		t.Fatal("actual synthetic current logical Book and roster", e)
	}
	return v
}
func cxTradePostWitnessV6(w CrossCustodyWitnessV1, book []byte, bookDelta int64) CrossCustodyWitnessV1 {
	w.Sources = append([]CrossSymbolHeadV1{}, w.Sources...)
	for j := range w.Sources {
		h := &w.Sources[j]
		h.SourceSequence++
		h.SourceSHA256 = cxHash("post-source-" + h.Symbol)
		h.CustodyRevision = w.Revision
		if h.Symbol == "BTC-BI2XUSD" {
			h.BookSequence += bookDelta
			h.BookSHA256 = ownerModeDigestV3(book)
		}
	}
	return w
}
func cxTradeRosterArrayV6(t *testing.T, ws []CrossCustodyWitnessV1) ([]byte, []byte) {
	t.Helper()
	ws = append([]CrossCustodyWitnessV1{}, ws...)
	sort.Slice(ws, func(i, j int) bool { return ws[i].Scope.OwnerID < ws[j].Scope.OwnerID })
	rows := []json.RawMessage{}
	var heads []byte
	for _, w := range ws {
		r := cxNativeRawV6(t, w)
		rows = append(rows, r.RosterBytes)
		heads = r.HeadBytes
	}
	return cxJSON(t, rows), heads
}
func cxTradeOriginalFixtureV6(t *testing.T, p CrossNativePreparedTradeV6, b, a []CrossCustodyWitnessV1, result []byte, clearing string) (CrossNativeTradeOriginalReadV6, CrossNativeTradeOriginalPinV6) {
	t.Helper()
	br, bh := cxTradeRosterArrayV6(t, b)
	ar, ah := cxTradeRosterArrayV6(t, a)
	s := b[0].Scope
	r := crossTradeOriginalEnvelopeV6{Version: 6, Lane: "STOCK_CROSS_V1", Kind: p.kind, ActionRef: p.action, EffectID: p.effect, ReleaseRef: s.ReleaseRef, ReleaseEpoch: s.ReleaseEpoch, Symbol: "BTC-BI2XUSD", PlanSHA256: p.planSHA, NativeTxID: "901", ActualResult: result, BeforeRosterSHA256: ownerModeDigestV3(br), AfterRosterSHA256: ownerModeDigestV3(ar), BeforeHeadsSHA256: ownerModeDigestV3(bh)}
	orig := cxJSON(t, r)
	pin := CrossNativeTradeOriginalPinV6{ownerModeDigestV3(orig), r.BeforeRosterSHA256, r.AfterRosterSHA256, r.BeforeHeadsSHA256, ownerModeDigestV3(ah), cxHash("independent actual same xid proof fixture"), r.NativeTxID, clearing}
	return CrossNativeTradeOriginalReadV6{orig, br, ar, bh, ah}, pin
}
func cxTradeAdmissionResultV6(a CrossMatchAdmissionV1, sha string) crossTradeAdmissionActualV6 {
	return crossTradeAdmissionActualV6{a.OrderID, sha, a.AdmissionNonce, a.ExpectedBookSequence + 1, a.Scope.OwnerID, a.OrderType, a.TimeInForce, a.LimitRaw, a.CeilingRaw, a.PostOnly}
}
func TestCrossNativeTradeV6ActualGTCAdmission(t *testing.T) {
	_, taker, m, a, pin := cxOpenFixtureV1(t)
	book := cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, nil)
	cxOpenAttachBookV1(&taker, book)
	cur := cxTradeCurrentFixtureV6(t, taker, book, false)
	rows, ok := cur.Matchable(crossNowTestV1)
	if !ok || len(rows) != 1 || rows[0].OrderID != m.OrderID {
		t.Fatal("reserved order matched")
	}
	a.BookSHA256 = ownerModeDigestV3(book)
	pin.BookSHA256 = a.BookSHA256
	a.TimeInForce = "GTC"
	a.PostOnly = true
	a.LimitRaw = 9000000000
	raw := cxJSON(t, a)
	pin.OriginalSHA256 = ownerModeDigestV3(raw)
	p, e := PrepareCrossNativeGTCV6(cur, raw, pin, crossNowTestV1)
	if e != nil {
		t.Fatal(e)
	}
	result := cxJSON(t, cxTradeAdmissionResultV6(a, p.planSHA))
	after := cxTradePostWitnessV6(taker, book, 1)
	orig, op := cxTradeOriginalFixtureV6(t, p, []CrossCustodyWitnessV1{taker}, []CrossCustodyWitnessV1{after}, result, "")
	o := taker.Orders[0]
	actual := CrossMatchableOrderV1{OrderID: o.OrderID, Kind: "CROSS_MATCHABLE", OwnerID: taker.Scope.OwnerID, Side: o.Side, MarginMode: o.Mode, QtyRaw: o.RemainingRaw, RemainingRaw: o.RemainingRaw, CeilingRaw: o.CeilingRaw, RiskRaw: o.RiskRaw, PositionFeeRaw: o.PositionFeeRaw, Version: o.Version, PolicyRef: o.PolicyRef, PolicySHA256: o.PolicySHA256, ReserveAction: "taker-reserve", AdmissionAction: a.ActionRef, AdmissionNonce: a.AdmissionNonce, AdmissionSHA256: op.OriginalSHA256, TimeInForce: "GTC", OrderType: "LIMIT", LimitRaw: a.LimitRaw, CreatedNS: a.CreatedNS, FIFOSequence: 5, PostOnly: true}
	postBook := cxJSON(t, CrossTradeBookV1{Version: 6, Lane: "STOCK_CROSS_V1", ReleaseRef: taker.Scope.ReleaseRef, ReleaseEpoch: taker.Scope.ReleaseEpoch, Symbol: "BTC-BI2XUSD", BookSequence: 5, Orders: []json.RawMessage{cxJSON(t, m), cxJSON(t, actual)}})
	after = cxTradePostWitnessV6(taker, postBook, 1)
	// Original receipt does not hash post heads; independently pinned same-XID
	// raw heads contain the actual newly admitted Book with original digest.
	orig, op = cxTradeOriginalFixtureV6(t, p, []CrossCustodyWitnessV1{taker}, []CrossCustodyWitnessV1{after}, result, "")
	if actual.AdmissionSHA256 != op.OriginalSHA256 {
		t.Fatal("original receipt cycle")
	}
	post := cxTradeCurrentFixtureV6(t, after, postBook, false)
	verified, e := VerifyCrossNativeTradeOriginalV6(p, orig, []CrossNativeTradeCurrentV6{post}, op, crossNowTestV1)
	got, ok := verified.Original()
	if e != nil || !ok || !bytes.Equal(got, orig.OriginalBytes) {
		t.Fatal("actual GTC admission original", e)
	}
	// Independently pinned after heads do not excuse an unrelated logical
	// order mutation or different admitted FIFO CreatedNS.
	for _, change := range []func(*CrossMatchableOrderV1, *CrossMatchableOrderV1){
		func(other, newRow *CrossMatchableOrderV1) { other.CreatedNS++ },
		func(other, newRow *CrossMatchableOrderV1) { newRow.CreatedNS++ },
		func(other, newRow *CrossMatchableOrderV1) { newRow.ReserveAction = "wrong-native-reserve" },
	} {
		other, newRow := m, actual
		change(&other, &newRow)
		wrongBook := cxJSON(t, CrossTradeBookV1{Version: 6, Lane: "STOCK_CROSS_V1", ReleaseRef: taker.Scope.ReleaseRef, ReleaseEpoch: taker.Scope.ReleaseEpoch, Symbol: "BTC-BI2XUSD", BookSequence: 5, Orders: []json.RawMessage{cxJSON(t, other), cxJSON(t, newRow)}})
		wrongAfter := cxTradePostWitnessV6(taker, wrongBook, 1)
		wrongPost := cxTradeCurrentFixtureV6(t, wrongAfter, wrongBook, false)
		wrongRaw, wrongPin := cxTradeOriginalFixtureV6(t, p, []CrossCustodyWitnessV1{taker}, []CrossCustodyWitnessV1{wrongAfter}, result, "")
		if _, e = VerifyCrossNativeTradeOriginalV6(p, wrongRaw, []CrossNativeTradeCurrentV6{wrongPost}, wrongPin, crossNowTestV1); e == nil {
			t.Fatal("changed exact admitted or unrelated Book row")
		}
	}
	originalNoChange := orig
	originalNoChange.AfterHeads = originalNoChange.BeforeHeads
	if _, e = VerifyCrossNativeTradeOriginalV6(p, originalNoChange, []CrossNativeTradeCurrentV6{post}, op, crossNowTestV1); e == nil {
		t.Fatal("wrong post heads")
	}
}
func TestCrossNativeTradeV6ActualFullOpen(t *testing.T) {
	maker, taker, m, a, ap := cxOpenFixtureV1(t)
	book := cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, nil)
	cxOpenAttachBookV1(&maker, book)
	cxOpenAttachBookV1(&taker, book)
	a.BookSHA256 = ownerModeDigestV3(book)
	ap.BookSHA256 = a.BookSHA256
	ar := cxJSON(t, a)
	ap.OriginalSHA256 = ownerModeDigestV3(ar)
	plan := CrossFullOpenPlanV1{Version: 1, ActionRef: "actual-open", EffectID: cxTradeEffectV1("actual-open"), MakerOrderID: m.OrderID, TakerOrderID: a.OrderID, MatchProofSHA256: cxHash("actual FIFO synthetic match"), PriceProofSHA256: cxHash("actual price"), PriceBoundsSHA256: cxHash("actual bounds"), MakerOriginalAdmissionSHA256: m.AdmissionSHA256, TakerAdmissionSHA256: ap.OriginalSHA256, QuantityRaw: 100000000, ExecutionPriceRaw: m.LimitRaw, PriceTickRaw: 1, PriceMinRaw: 1, PriceMaxRaw: 20000000000}
	raw := cxJSON(t, plan)
	pin := CrossFullOpenPinV1{OriginalSHA256: ownerModeDigestV3(raw), IndependentMatchProofSHA256: cxHash("independent match"), MatchProofSHA256: plan.MatchProofSHA256, PriceProofSHA256: plan.PriceProofSHA256, PriceBoundsSHA256: plan.PriceBoundsSHA256, MakerOriginalAdmissionSHA256: m.AdmissionSHA256, TakerAdmissionSHA256: plan.TakerAdmissionSHA256, MakerZeroFeePolicySHA256: cxHash("maker zero fee"), MakerReserveRateRaw8: 2000000, MakerMaxLeverage: 100}
	pc, e := PrepareCrossNativeFullOpenV6(cxTradeCurrentFixtureV6(t, taker, book, false), cxTradeCurrentFixtureV6(t, maker, book, false), raw, ar, ap, pin, crossNowTestV1)
	if e != nil {
		t.Fatal(e)
	}
	postBook := cxJSON(t, CrossTradeBookV1{Version: 6, Lane: "STOCK_CROSS_V1", ReleaseRef: taker.Scope.ReleaseRef, ReleaseEpoch: taker.Scope.ReleaseEpoch, Symbol: "BTC-BI2XUSD", BookSequence: 5, Orders: []json.RawMessage{}})
	leg := func(w CrossCustodyWitnessV1, x CrossFullOpenLegV1, role string) (CrossCustodyWitnessV1, crossTradeOpenLegActualV6) {
		post := w
		post.Revision = x.AfterCustodyRevision
		post.CustodySHA256 = cxHash(w.Scope.OwnerID + " after")
		post.CompleteRosterSHA256 = cxHash(w.Scope.OwnerID + " post roster")
		post.TotalRaw = x.AfterTotalRaw
		post.HeldRaw = x.AfterHeldRaw
		o := w.Orders[0]
		id := "cross-lot-v6-" + ownerModeDigestV3([]byte("BITDX_CROSS_V6_OPEN_LOT_V1\n"+plan.EffectID+"\n"+role))
		post.Orders = []CrossOrderHoldV1{}
		post.Lots = []CrossLotHoldV1{{LotID: id, OriginOrderID: o.OrderID, Symbol: o.Symbol, Side: o.Side, Mode: "CROSS", PolicyRef: o.PolicyRef, PolicySHA256: o.PolicySHA256, LotSHA256: cxHash(id), Version: 1, QtyRaw: plan.QuantityRaw, RiskRaw: x.ActualRiskRaw, PositionFeeRaw: x.ActualPositionFeeRaw, EntryNotionalRaw: x.ExecutedNotionalRaw}}
		post = cxTradePostWitnessV6(post, postBook, 1)
		return post, crossTradeOpenLegActualV6{ActionRef: plan.ActionRef, Role: role, OwnerID: w.Scope.OwnerID, OrderID: o.OrderID, LotID: id, QtyRaw: plan.QuantityRaw, PriceRaw: plan.ExecutionPriceRaw, EntryNotionalRaw: x.ExecutedNotionalRaw, RiskRaw: x.ActualRiskRaw, PositionFeeRaw: x.ActualPositionFeeRaw, OriginalRiskRaw: x.OldRiskRaw, OriginalPositionFeeRaw: x.OldPositionFeeRaw, ReleasedExcessRaw: strconv.FormatInt(x.ReleasedExcessRaw, 10), FeeRaw: "0", CustodyBeforeSHA256: w.CustodySHA256, CustodyAfterSHA256: post.CustodySHA256, BeforeRevision: w.Revision, AfterRevision: post.Revision, BeforeTotalRaw: w.TotalRaw, AfterTotalRaw: post.TotalRaw, BeforeHeldRaw: w.HeldRaw, AfterHeldRaw: post.HeldRaw, NativeTxID: "901"}
	}
	ma, ml := leg(maker, pc.openAtoms.Maker, "MAKER")
	ta, tl := leg(taker, pc.openAtoms.Taker, "TAKER")
	result := cxJSON(t, map[string]any{"kind": "MATCH_FULL_OPEN", "qtyRaw": plan.QuantityRaw, "priceRaw": plan.ExecutionPriceRaw, "maker": ml, "taker": tl, "actualTakerAdmission": cxTradeAdmissionResultV6(a, ap.OriginalSHA256)})
	orig, op := cxTradeOriginalFixtureV6(t, pc, []CrossCustodyWitnessV1{maker, taker}, []CrossCustodyWitnessV1{ma, ta}, result, "")
	post := []CrossNativeTradeCurrentV6{cxTradeCurrentFixtureV6(t, ma, postBook, false), cxTradeCurrentFixtureV6(t, ta, postBook, false)}
	bcheck := []CrossNativeTradeCurrentV6{pc.before[1], pc.before[0]}
	if !crossTradeCurrentPairV6(bcheck[0], bcheck[1], crossNowTestV1) || !crossTradeCurrentPairV6(post[0], post[1], crossNowTestV1) {
		t.Fatal("independent exact current pair")
	}
	for j := range bcheck {
		if !crossTradeBeforeAfterV6(bcheck[j], post[j], pc.kind) {
			t.Fatal("actual all-nine transition", j)
		}
	}
	if !crossTradeNativeRostersV6(orig.BeforeRosters, orig.BeforeHeads, bcheck, crossNowTestV1) || !crossTradeNativeRostersV6(orig.AfterRosters, orig.AfterHeads, post, crossNowTestV1) {
		t.Fatal("exact native multi-roster transition")
	}
	var env crossTradeOriginalEnvelopeV6
	_ = json.Unmarshal(orig.OriginalBytes, &env)
	if _, ok := decodeCrossTradeAdmissionActualV6(cxJSON(t, cxTradeAdmissionResultV6(a, ap.OriginalSHA256)), pc.admission, plan.TakerAdmissionSHA256); !ok {
		t.Fatal("actual taker admission")
	}
	for j, q := range []crossTradeOpenLegActualV6{ml, tl} {
		before, after := bcheck[j], post[j]
		if !crossTradeActualCustodyV6(before.witness, after.witness, q.BeforeRevision, q.AfterRevision, q.CustodyBeforeSHA256, q.CustodyAfterSHA256, q.BeforeTotalRaw, q.AfterTotalRaw, q.BeforeHeldRaw, q.AfterHeldRaw) {
			t.Fatal("native custody", j)
		}
		if crossTradeBookHasOrderV6(after, q.OrderID) {
			t.Fatal("terminal order still present", j)
		}
		if len(after.witness.Orders) != 0 || len(after.witness.Lots) != 1 || after.witness.Lots[0].LotID != q.LotID {
			t.Fatal("actual terminal/lot", j)
		}
		var decoded crossTradeOpenLegActualV6
		if !crossTradeReceiptObjectV6(cxJSON(t, q), &decoded, "actionRef", "role", "ownerId", "orderId", "lotId", "qtyRaw", "priceRaw", "entryNotionalRaw", "riskRaw", "positionFeeRaw", "originalRiskRaw", "originalPositionFeeRaw", "releasedExcessRaw", "feeRaw", "custodyBeforeSHA256", "custodyAfterSHA256", "beforeRevision", "afterRevision", "beforeTotalRaw", "afterTotalRaw", "beforeHeldRaw", "afterHeldRaw", "nativeTxID") {
			t.Fatal("exact raw leg shape", j)
		}
	}
	if !verifyCrossFullOpenActualV6(pc, env, bcheck, post) {
		t.Fatal("actual per-leg receipt correlation")
	}
	if v, e := VerifyCrossNativeTradeOriginalV6(pc, orig, post, op, crossNowTestV1); e != nil || len(v.original) == 0 {
		t.Fatal("actual matched native receipt", e)
	}
	other := m
	other.OrderID = "unrelated-matchable"
	other.OwnerID = "other-owner"
	other.AdmissionNonce = "other-admission"
	other.Side = "LONG"
	other.AdmissionSHA256 = cxHash("other original admission")
	otherBook := cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, &other)
	oldMaker, oldTaker := maker, taker
	cxOpenAttachBookV1(&oldMaker, otherBook)
	cxOpenAttachBookV1(&oldTaker, otherBook)
	withOther := pc
	withOther.before = []CrossNativeTradeCurrentV6{cxTradeCurrentFixtureV6(t, oldMaker, otherBook, false), cxTradeCurrentFixtureV6(t, oldTaker, otherBook, false)}
	if crossTradeExactBookDeltaV6(withOther.before[0], post[0], withOther) {
		t.Fatal("full match deleted unrelated native Book row")
	}
	ml.FeeRaw = "1"
	bad := cxJSON(t, map[string]any{"kind": "MATCH_FULL_OPEN", "qtyRaw": plan.QuantityRaw, "priceRaw": plan.ExecutionPriceRaw, "maker": ml, "taker": tl, "actualTakerAdmission": cxTradeAdmissionResultV6(a, ap.OriginalSHA256)})
	orig, op = cxTradeOriginalFixtureV6(t, pc, []CrossCustodyWitnessV1{maker, taker}, []CrossCustodyWitnessV1{ma, ta}, bad, "")
	if _, e := VerifyCrossNativeTradeOriginalV6(pc, orig, post, op, crossNowTestV1); e == nil {
		t.Fatal("nonzero receipt fee accepted")
	}
}

func TestCrossNativeTradeV6ActualPartialCloseMixedHold(t *testing.T) {
	plan, pin, long, short := cxCloseTrialV1(t)
	// Current actual native isolated resting rows remain present but must
	// never become Cross matching candidates or change on paired close.
	fix := func(w *CrossCustodyWitnessV1, client string) json.RawMessage {
		o := &w.Orders[0]
		o.OrderID = OwnerModeOrderIDV3(o.Symbol, w.Scope.ReleaseRef, w.Scope.OwnerID, client)
		return cxJSON(t, crossTradeIsolatedBookV6{OrderID: o.OrderID, Kind: "ISOLATED_RESTING", OwnerID: w.Scope.OwnerID, ClientID: client, Side: o.Side, MarginMode: o.Mode, QtyRaw: o.RemainingRaw, RemainingRaw: o.RemainingRaw, LimitRaw: o.CeilingRaw, CeilingRaw: o.CeilingRaw, CreatedNS: 1, RiskRaw: o.RiskRaw, PositionFeeRaw: o.PositionFeeRaw, OpeningFeeRaw: o.OpeningFeeRaw, Version: o.Version, PolicyRef: o.PolicyRef, PolicySHA256: o.PolicySHA256, FeeTermsSHA256: o.FeeTermsSHA256})
	}
	lrow, srow := fix(&long, "long-isolated"), fix(&short, "short-isolated")
	book := cxJSON(t, CrossTradeBookV1{Version: 6, Lane: "STOCK_CROSS_V1", ReleaseRef: plan.ReleaseRef, ReleaseEpoch: plan.ReleaseEpoch, Symbol: plan.Symbol, BookSequence: 4, Orders: []json.RawMessage{lrow, srow}})
	cxOpenAttachBookV1(&long, book)
	cxOpenAttachBookV1(&short, book)
	l, s := cxTradeCurrentFixtureV6(t, long, book, true), cxTradeCurrentFixtureV6(t, short, book, true)
	if _, ok := l.Matchable(crossNowTestV1); ok {
		t.Fatal("mixed close-only Book exposed matching")
	}
	raw := cxJSON(t, plan)
	pin.OriginalPlanSHA256 = ownerModeDigestV3(raw)
	p, e := PrepareCrossNativeCloseV6(l, s, raw, pin, crossNowTestV1)
	if e != nil {
		t.Fatal(e)
	}
	leg := func(w CrossCustodyWitnessV1, x CrossPairedCloseLegV1, role string) (CrossCustodyWitnessV1, crossTradeCloseLegActualV6) {
		post := w
		post.Revision = x.AfterCustodyVersion
		post.CustodySHA256 = cxHash(w.Scope.OwnerID + " close after")
		post.CompleteRosterSHA256 = cxHash(w.Scope.OwnerID + " post close roster")
		post.TotalRaw = x.AfterTotalRaw
		post.HeldRaw = x.AfterHeldRaw
		post.Lots = append([]CrossLotHoldV1{}, w.Lots...)
		for j, z := range post.Lots {
			if z.LotID == x.LotID {
				z.Version = x.AfterLotVersion
				z.QtyRaw = x.AfterQtyRaw
				z.EntryNotionalRaw = x.AfterEntryRaw
				z.RiskRaw = x.AfterRiskRaw
				z.PositionFeeRaw = x.AfterPositionFeeRaw
				z.LotSHA256 = cxHash(z.LotID + " residual")
				post.Lots[j] = z
			}
		}
		post = cxTradePostWitnessV6(post, book, 0)
		return post, crossTradeCloseLegActualV6{ActionRef: plan.ActionRef, Role: role, OwnerID: x.OwnerID, LotID: x.LotID, QtyRaw: x.QuantityRaw, PriceRaw: plan.ExecutionPriceRaw, EntryReleasedRaw: x.EntryReleasedRaw, RiskReleasedRaw: x.RiskReleasedRaw, PositionFeeReleasedRaw: x.PositionFeeReleasedRaw, RealizedPnLRaw: x.RealizedPnLRaw, FeeRaw: "0", LotVersionBefore: x.BeforeLotVersion, LotVersionAfter: x.AfterLotVersion, AfterQtyRaw: x.AfterQtyRaw, AfterEntryRaw: x.AfterEntryRaw, AfterRiskRaw: x.AfterRiskRaw, AfterPositionFeeRaw: x.AfterPositionFeeRaw, CustodyBeforeSHA256: w.CustodySHA256, CustodyAfterSHA256: post.CustodySHA256, BeforeRevision: w.Revision, AfterRevision: post.Revision, BeforeTotalRaw: w.TotalRaw, AfterTotalRaw: post.TotalRaw, BeforeHeldRaw: w.HeldRaw, AfterHeldRaw: post.HeldRaw, NativeTxID: "901"}
	}
	la, ll := leg(long, p.closeAtoms.Long, "LONG")
	sa, sl := leg(short, p.closeAtoms.Short, "SHORT")
	ca := cxHash("actual post clearing independent proof")
	result := func() []byte {
		return cxJSON(t, map[string]any{"kind": plan.Kind, "qtyRaw": plan.QuantityRaw, "priceRaw": plan.ExecutionPriceRaw, "long": ll, "short": sl, "ordinaryTimingNetRaw": p.closeAtoms.OrdinaryTimingNetRaw, "clearingBeforeSHA256": plan.Clearing.CustodySHA256, "clearingAfterSHA256": ca, "clearingBeforeVersion": plan.Clearing.Version, "clearingAfterVersion": p.closeAtoms.ClearingAfterVersion, "clearingPrincipalBeforeRaw": plan.Clearing.PrincipalRaw, "clearingPrincipalAfterRaw": p.closeAtoms.ClearingPrincipalAfterRaw, "clearingSurplusBeforeRaw": plan.Clearing.SurplusRaw, "clearingSurplusAfterRaw": p.closeAtoms.ClearingSurplusAfterRaw})
	}
	orig, op := cxTradeOriginalFixtureV6(t, p, []CrossCustodyWitnessV1{long, short}, []CrossCustodyWitnessV1{la, sa}, result(), ca)
	post := []CrossNativeTradeCurrentV6{cxTradeCurrentFixtureV6(t, la, book, true), cxTradeCurrentFixtureV6(t, sa, book, true)}
	if v, e := VerifyCrossNativeTradeOriginalV6(p, orig, post, op, crossNowTestV1); e != nil || len(v.original) == 0 {
		t.Fatal("actual native partial close original", e)
	}
	ll.AfterQtyRaw++
	orig, op = cxTradeOriginalFixtureV6(t, p, []CrossCustodyWitnessV1{long, short}, []CrossCustodyWitnessV1{la, sa}, result(), ca)
	if _, e := VerifyCrossNativeTradeOriginalV6(p, orig, post, op, crossNowTestV1); e == nil {
		t.Fatal("one atom extra residual")
	}
}
