package futuresv2wallet

import (
	"encoding/json"
	"math"
	"testing"
)

func cxOpenWitnessV1(t *testing.T, owner, side, order string) CrossCustodyWitnessV1 {
	w := cxWitness(t, "STOCK_NINE", true)
	w.Scope.OwnerID = owner
	w.Scope.CustodyRef = owner + "-custody"
	w.Scope.FundingEvidenceRef = owner + "-funding"
	w.Scope.FundingEvidenceSHA256 = cxHash(owner + " funding")
	w.Scope.CustodySourceSHA256 = cxHash(owner + " source")
	w.CustodySHA256 = cxHash(owner + " custody")
	w.CompleteRosterSHA256 = cxHash(owner + " roster")
	w.Orders = []CrossOrderHoldV1{{order, "BTC-BI2XUSD", side, "CROSS", "policy-BTC-BI2XUSD", cxHash("policy-BTC-BI2XUSD"), "", 1, 100000000, 12000000000, 10, 12000000, 2400000, 0}}
	w.Lots = []CrossLotHoldV1{}
	w.FundingHolds = []CrossFundingHoldV1{}
	w.HeldRaw = "14400000"
	return w
}
func cxOpenBookV1(t *testing.T, m CrossMatchableOrderV1, taker CrossOrderHoldV1, takerOwner string, matchable bool, other *CrossMatchableOrderV1) []byte {
	t.Helper()
	tr := crossReservedBookV1{OrderID: taker.OrderID, Kind: "CROSS_RESERVED_ONLY", OwnerID: takerOwner, Side: taker.Side, MarginMode: taker.Mode, QtyRaw: taker.RemainingRaw, RemainingRaw: taker.RemainingRaw, CeilingRaw: taker.CeilingRaw, RiskRaw: taker.RiskRaw, PositionFeeRaw: taker.PositionFeeRaw, OpeningFeeRaw: taker.OpeningFeeRaw, Version: taker.Version, PolicyRef: taker.PolicyRef, PolicySHA256: taker.PolicySHA256, FeeTermsSHA256: taker.FeeTermsSHA256, ReserveAction: "taker-reserve"}
	rows := []json.RawMessage{cxJSON(t, tr)}
	if matchable {
		rows = append(rows, cxJSON(t, m))
	} else {
		rows = append(rows, cxJSON(t, crossReservedBookV1{OrderID: m.OrderID, Kind: "CROSS_RESERVED_ONLY", OwnerID: m.OwnerID, Side: m.Side, MarginMode: m.MarginMode, QtyRaw: m.QtyRaw, RemainingRaw: m.RemainingRaw, CeilingRaw: m.CeilingRaw, RiskRaw: m.RiskRaw, PositionFeeRaw: m.PositionFeeRaw, OpeningFeeRaw: m.OpeningFeeRaw, Version: m.Version, PolicyRef: m.PolicyRef, PolicySHA256: m.PolicySHA256, FeeTermsSHA256: m.FeeTermsSHA256, ReserveAction: m.ReserveAction}))
	}
	if other != nil {
		rows = append(rows, cxJSON(t, *other))
	}
	return cxJSON(t, CrossTradeBookV1{Version: 6, Lane: "STOCK_CROSS_V1", ReleaseRef: "rel", ReleaseEpoch: 7, Symbol: "BTC-BI2XUSD", BookSequence: 4, Orders: rows})
}
func cxOpenAttachBookV1(w *CrossCustodyWitnessV1, raw []byte) {
	for k := range w.Sources {
		if w.Sources[k].Symbol == "BTC-BI2XUSD" {
			w.Sources[k].BookSHA256 = ownerModeDigestV3(raw)
		}
	}
}
func cxOpenFixtureV1(t *testing.T) (CrossCustodyWitnessV1, CrossCustodyWitnessV1, CrossMatchableOrderV1, CrossMatchAdmissionV1, CrossMatchAdmissionPinV1) {
	maker := cxOpenWitnessV1(t, "maker", "SHORT", "maker-order")
	taker := cxOpenWitnessV1(t, "taker", "LONG", "taker-order")
	o := maker.Orders[0]
	m := CrossMatchableOrderV1{OrderID: o.OrderID, Kind: "CROSS_MATCHABLE", OwnerID: maker.Scope.OwnerID, Side: o.Side, MarginMode: o.Mode, QtyRaw: o.RemainingRaw, RemainingRaw: o.RemainingRaw, CeilingRaw: o.CeilingRaw, RiskRaw: o.RiskRaw, PositionFeeRaw: o.PositionFeeRaw, OpeningFeeRaw: o.OpeningFeeRaw, Version: o.Version, PolicyRef: o.PolicyRef, PolicySHA256: o.PolicySHA256, FeeTermsSHA256: o.FeeTermsSHA256, ReserveAction: "maker-reserve", AdmissionAction: "maker-admission", AdmissionNonce: "maker-nonce", AdmissionSHA256: cxHash("actual maker admission"), TimeInForce: "GTC", OrderType: "LIMIT", LimitRaw: 10000000000, CreatedNS: 1, FIFOSequence: 3, PostOnly: true}
	a := CrossMatchAdmissionV1{Version: 1, Scope: taker.Scope, ActionRef: "taker-admission", OrderID: taker.Orders[0].OrderID, AdmissionNonce: "taker-nonce", OriginalReserveReceiptSHA256: cxHash("actual original taker reserve"), OwnerProofSHA256: cxHash("actual taker owner"), PolicyProofSHA256: cxHash("actual taker policy"), FeePolicySHA256: cxHash("actual taker zero fee"), OrderType: "LIMIT", TimeInForce: "FOK", LimitRaw: 11000000000, CeilingRaw: 12000000000, CreatedNS: 2, ExpectedBookSequence: 4, CurrentRevision: 1, ObservedMS: 99600, ExpiresMS: 100900}
	p := CrossMatchAdmissionPinV1{VerifiedAdmissionProofSHA256: cxHash("actual independent admission proof"), OriginalReserveReceiptSHA256: a.OriginalReserveReceiptSHA256, OwnerProofSHA256: a.OwnerProofSHA256, PolicyProofSHA256: a.PolicyProofSHA256, FeePolicySHA256: a.FeePolicySHA256, AllowIOC: true, AllowFOK: true, AllowPostOnly: true, AllowMarket: true, MaxLeverage: 100, ReserveRateRaw8: 2000000, DecisionMS: crossNowTestV1, ExpiresMS: 101000, Scope: taker.Scope, Symbol: "BTC-BI2XUSD"}
	return maker, taker, m, a, p
}
func cxOpenCalcV1(t *testing.T, maker, taker CrossCustodyWitnessV1, m CrossMatchableOrderV1, a CrossMatchAdmissionV1, p CrossMatchAdmissionPinV1, book []byte) (CrossFullOpenAtomsV1, error) {
	t.Helper()
	cxOpenAttachBookV1(&maker, book)
	cxOpenAttachBookV1(&taker, book)
	a.BookSHA256 = ownerModeDigestV3(book)
	p.BookSHA256 = a.BookSHA256
	ar := cxJSON(t, a)
	p.OriginalSHA256 = ownerModeDigestV3(ar)
	mr, tr := cxJSON(t, maker), cxJSON(t, taker)
	plan := CrossFullOpenPlanV1{Version: 1, ActionRef: "actual-open", EffectID: cxTradeEffectV1("actual-open"), MakerOrderID: m.OrderID, TakerOrderID: a.OrderID, MatchProofSHA256: cxHash("actual FIFO synthetic match"), PriceProofSHA256: cxHash("actual price"), PriceBoundsSHA256: cxHash("actual bounds"), MakerOriginalAdmissionSHA256: m.AdmissionSHA256, TakerAdmissionSHA256: p.OriginalSHA256, QuantityRaw: 100000000, ExecutionPriceRaw: m.LimitRaw, PriceTickRaw: 1, PriceMinRaw: 1, PriceMaxRaw: 20000000000}
	raw := cxJSON(t, plan)
	pin := CrossFullOpenPinV1{OriginalSHA256: ownerModeDigestV3(raw), IndependentMatchProofSHA256: cxHash("actual independent matching proof"), MatchProofSHA256: plan.MatchProofSHA256, PriceProofSHA256: plan.PriceProofSHA256, PriceBoundsSHA256: plan.PriceBoundsSHA256, MakerOriginalAdmissionSHA256: plan.MakerOriginalAdmissionSHA256, TakerAdmissionSHA256: plan.TakerAdmissionSHA256, MakerZeroFeePolicySHA256: cxHash("actual maker exact zero fee"), MakerReserveRateRaw8: 2000000, MakerMaxLeverage: 100}
	return CalculateCrossFullOpeningV1(raw, ar, tr, mr, book, cxPin(taker, tr), cxPin(maker, mr), p, pin)
}
func TestCrossExplicitAdmissionAndActualFullFIFOOpening(t *testing.T) {
	maker, taker, m, a, p := cxOpenFixtureV1(t)
	book := cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, nil)
	got, err := cxOpenCalcV1(t, maker, taker, m, a, p, book)
	if err != nil || got.Maker.ActualRiskRaw != 10000000 || got.Taker.ActualPositionFeeRaw != 2000000 || got.Maker.ReleasedExcessRaw != 2400000 || got.Taker.AfterHeldRaw != "12000000" || got.Maker.AfterTotalRaw != "50000000" {
		t.Fatal(got, err)
	}
	book = cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, false, nil)
	if _, e := cxOpenCalcV1(t, maker, taker, m, a, p, book); e == nil {
		t.Fatal("reserved-only maker was matched")
	}
	older := m
	older.OrderID = "earlier-maker"
	older.AdmissionNonce = "older-nonce"
	older.AdmissionSHA256 = cxHash("earlier actual admission")
	older.CreatedNS = 1
	m.CreatedNS = 2
	a.CreatedNS = 3
	book = cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, &older)
	if _, e := cxOpenCalcV1(t, maker, taker, m, a, p, book); e == nil {
		t.Fatal("earlier equal-price maker bypassed")
	}
}
func TestCrossMatchableNoncrossingGTCAndPostOnly(t *testing.T) {
	_, taker, m, a, p := cxOpenFixtureV1(t)
	book := cxOpenBookV1(t, m, taker.Orders[0], taker.Scope.OwnerID, true, nil)
	cxOpenAttachBookV1(&taker, book)
	a.BookSHA256 = ownerModeDigestV3(book)
	p.BookSHA256 = a.BookSHA256
	a.TimeInForce = "GTC"
	a.PostOnly = true
	a.LimitRaw = 9000000000
	wr := cxJSON(t, taker)
	raw := cxJSON(t, a)
	p.OriginalSHA256 = ownerModeDigestV3(raw)
	out, e := VerifyCrossMatchableAdmissionV1(raw, wr, book, cxPin(taker, wr), p)
	if e != nil || out.OrderID != a.OrderID || out.FIFOSequence != 5 || !out.PostOnly {
		t.Fatal(out, e)
	}
	a.LimitRaw = 11000000000
	raw = cxJSON(t, a)
	p.OriginalSHA256 = ownerModeDigestV3(raw)
	if _, e = VerifyCrossMatchableAdmissionV1(raw, wr, book, cxPin(taker, wr), p); e == nil {
		t.Fatal("crossing post-only admitted")
	}
}

func TestCrossOpenRejectsNativeEntryOverflow(t *testing.T) {
	w := cxOpenWitnessV1(t, "owner", "LONG", "order")
	o := w.Orders[0]
	o.RemainingRaw = 20000000000
	o.Leverage = 100
	o.RiskRaw = math.MaxInt64
	o.PositionFeeRaw = 0
	w.TotalRaw = "100000000000000000000"
	w.HeldRaw = "9223372036854775807"
	n := crossFloor(crossI(o.RemainingRaw), crossI(math.MaxInt64), crossDenV1)
	if n.IsInt64() {
		t.Fatal("fixture must exceed native signed entry bound")
	}
	if _, ok := cxOpenLegV1(w, o, o.RemainingRaw, math.MaxInt64, 0); ok {
		t.Fatal("positive pure proposal beyond native entry bound")
	}
}
func TestCrossMatchAdmissionRejectsOversizedBookBeforeParsing(t *testing.T) {
	_, w, _, a, p := cxOpenFixtureV1(t)
	raw := cxJSON(t, a)
	wr := cxJSON(t, w)
	if _, _, _, _, ok := cxMatchAdmissionV1(raw, wr, make([]byte, 524289), cxPin(w, wr), p); ok {
		t.Fatal("oversized Book accepted")
	}
}
