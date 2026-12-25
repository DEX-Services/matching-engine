package futuresv2wallet

import (
	"encoding/json"
	"testing"
)

const crossNowTestV1 int64 = 100000

func cxHash(s string) string { return ownerModeDigestV3([]byte(s)) }
func cxJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func cxPin(w CrossCustodyWitnessV1, b []byte) CrossWitnessPinV1 {
	return CrossWitnessPinV1{ownerModeDigestV3(b), w.CompleteRosterSHA256, w.CustodySHA256, w.Scope, w.Revision, w.ExpiresMS}
}
func cxCheck(t *testing.T, w CrossCustodyWitnessV1) (CrossEquityV1, error) {
	t.Helper()
	raw := cxJSON(t, w)
	_, out, e := VerifyCrossCustodyWitnessV1(raw, cxPin(w, raw), crossNowTestV1)
	return out, e
}
func cxWitness(t *testing.T, lane string, withMarket bool) CrossCustodyWitnessV1 {
	t.Helper()
	sc := CrossScopeV1{"rel", lane, "BI2XUSD", "fixture-owner", "custody", "funding-ref", cxHash("funding"), cxHash("immutable funding source"), 7}
	w := CrossCustodyWitnessV1{Version: 1, Scope: sc, CustodySHA256: cxHash("custody 1"), CompleteRosterSHA256: cxHash("complete 1"), Revision: 1, ObservedMS: 99500, ExpiresMS: 101000, TotalRaw: "50000000", HeldRaw: "29000000",
		Sources: []CrossSymbolHeadV1{}, Orders: []CrossOrderHoldV1{}, Lots: []CrossLotHoldV1{}, FundingHolds: []CrossFundingHoldV1{}}
	symbol := "BTC-BI2XUSD"
	if lane == "BI2X_ONLY" {
		symbol = "BI2X-BI2XUSD"
	}
	for _, sym := range crossSymbolsV1(lane) {
		m := CrossSymbolHeadV1{Symbol: sym, WriterID: "writer", CheckpointRef: "cp-" + sym, SourceSHA256: cxHash("source-" + sym), BookSHA256: cxHash("book-" + sym),
			LeaseSHA256: cxHash("lease-" + sym), PolicyRef: "policy-" + sym, PolicySHA256: cxHash("policy-" + sym), WriterGeneration: 2, SourceSequence: 3, BookSequence: 4, CustodyRevision: 1}
		if withMarket && sym == symbol {
			m.MarkFrameSHA256 = cxHash("mark-frame-" + sym)
			m.MarkProofSHA256 = cxHash("mark-proof-" + sym)
			m.PriceRaw = 12000000000
			m.MaintenanceRateRaw8 = 1000000
			m.SourceMS = 99000
			m.ObservedMS = 99400
			m.ExpiresMS = 101000
		}
		w.Sources = append(w.Sources, m)
	}
	pr := "policy-" + symbol
	pd := cxHash(pr)
	w.Orders = append(w.Orders, CrossOrderHoldV1{"isolated-order", symbol, "SHORT", "ISOLATED", pr, pd, "", 3, 50000000, 10000000000, 10, 5000000, 2000000, 0})
	w.Lots = append(w.Lots, CrossLotHoldV1{"cross-lot", "old-cross-order", symbol, "LONG", "CROSS", pr, pd, cxHash("cross lot"), 3, 100000000, 10000000, 2000000, "100000000"},
		CrossLotHoldV1{"isolated-lot", "old-isolated-order", symbol, "LONG", "ISOLATED", pr, pd, cxHash("isolated lot"), 2, 50000000, 6000000, 1000000, "75000000"})
	w.FundingHolds = append(w.FundingHolds, CrossFundingHoldV1{"funding-hold", cxHash("other actual hold"), 2, "3000000"})
	return w
}
func TestCrossCustodyCompleteAndDisjointV1(t *testing.T) {
	w := cxWitness(t, "STOCK_NINE", true)
	out, e := cxCheck(t, w)
	if e != nil || out.FreeRaw != "21000000" || out.CrossRiskRaw != "10000000" || out.CrossEquityRaw != "51000000" || out.MaintenanceRaw != "1200000" || out.Trigger {
		t.Fatal(out, e)
	}
	// Isolated loss/risk/fee, open orders and explicit funding holds cannot
	// enter Cross equity; missing one atom or incomplete foreign row refuses.
	w.HeldRaw = "28999999"
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("unreconciled one atom")
	}
	w = cxWitness(t, "STOCK_NINE", true)
	w.FundingHolds = nil
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("missing complete funding roster")
	}
	w = cxWitness(t, "STOCK_NINE", true)
	w.Lots[0].Symbol = "BI2X-BI2XUSD"
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("BI2X custody joined stock")
	}
	w = cxWitness(t, "BI2X_ONLY", true)
	w.Lots[0].Symbol = "BTC-BI2XUSD"
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("stock custody joined BI2X")
	}
	w = cxWitness(t, "STOCK_NINE", true)
	w.Sources = w.Sources[:3]
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("incomplete symbol source roster")
	}
	w = cxWitness(t, "STOCK_NINE", true)
	for i := range w.Sources {
		if w.Sources[i].Symbol == "BTC-BI2XUSD" {
			w.Sources[i].SourceMS = 96000
		}
	}
	if _, e = cxCheck(t, w); e == nil {
		t.Fatal("stale source mark")
	}
}
func TestCrossGroupMMRAndStrictBoundaryV1(t *testing.T) {
	w := cxWitness(t, "BI2X_ONLY", true)
	w.Orders = []CrossOrderHoldV1{}
	w.FundingHolds = []CrossFundingHoldV1{}
	w.Sources[0].PriceRaw = 6000000000
	w.Sources[0].MaintenanceRateRaw8 = 50000000
	a := w.Lots[0]
	a.QtyRaw = 2
	a.EntryNotionalRaw = "2"
	a.RiskRaw = 1
	a.PositionFeeRaw = 0
	b := a
	b.LotID = "later-lot"
	b.LotSHA256 = cxHash("second")
	w.Lots = []CrossLotHoldV1{a, b}
	w.HeldRaw = "2"
	w.TotalRaw = "3"
	// Each marked lot floors to 1; grouped marked floor(4*0.6)=2.
	// Aggregate MMR ceil(2*50%)=1, not per-lot two. Cross equity 1 exact.
	out, e := cxCheck(t, w)
	if e != nil || out.CrossEquityRaw != "1" || out.MaintenanceRaw != "1" || out.Trigger {
		t.Fatal(out, e)
	}
	w.TotalRaw = "2"
	out, e = cxCheck(t, w)
	if e != nil || out.CrossEquityRaw != "0" || !out.Trigger || out.FirstLotID != a.LotID {
		t.Fatal(out, e)
	}
}

type cxTrialV1 struct {
	a, b       CrossCustodyWitnessV1
	p          CrossReserveCancelPlanV1
	terms      []byte
	historical *CrossHistoricalReleaseV1
}

func cxTrial(t *testing.T, lane, kind string, fee bool) cxTrialV1 {
	t.Helper()
	a := cxWitness(t, lane, kind != "CANCEL")
	b := a
	b.Orders = append([]CrossOrderHoldV1{}, a.Orders...)
	b.Sources = append([]CrossSymbolHeadV1{}, a.Sources...)
	sym := a.Lots[0].Symbol
	policy := a.Lots[0].PolicyRef
	pd := a.Lots[0].PolicySHA256
	o := CrossOrderHoldV1{"new-cross-order", sym, "LONG", "CROSS", policy, pd, "", 1, 100000000, 10000000000, 10, 10000000, 2000000, 0}
	p := CrossReserveCancelPlanV1{Version: 1, Scope: a.Scope, ActionRef: "act", Kind: kind, Symbol: sym, PlanSHA256: cxHash("independent inner plan"), PolicyRef: policy, PolicySHA256: pd,
		FeeKind: "EXACT_ZERO", OwnerProofSHA256: cxHash("owner consent"), PolicyProofSHA256: cxHash("policy proof"), CurrentRevision: 1, MaxLeverage: crossMaxLeverageV1(lane), ReserveRateRaw8: 2000000, ObservedMS: 99600, ExpiresMS: 101000, Order: o}
	var terms []byte
	if fee {
		pp := modeFixturePlanV3(t)
		pp.Intent.ReleaseRef = a.Scope.ReleaseRef
		pp.Intent.ReleaseEpoch = a.Scope.ReleaseEpoch
		pp.Intent.Symbol = sym
		pp.Intent.OwnerID = a.Scope.OwnerID
		term := feeTermsFixtureV1(pp, a.Scope.OwnerID, policy, pd)
		var e error
		terms, e = EncodeOwnerFeeTermsV1(term)
		if e != nil {
			t.Fatal(e)
		}
		p.FeeKind = "STOCK_FEE_V1"
		p.FeeTermsSHA256 = ownerModeDigestV3(terms)
		p.FeeProofSHA256 = cxHash("actual synthetic terms proof")
		p.Order.FeeTermsSHA256 = p.FeeTermsSHA256
		p.Order.OpeningFeeRaw = 45000
		p.MakerRateRaw8 = 22500
		p.TakerRateRaw8 = 45000
	}
	b.Revision = 2
	b.CustodySHA256 = cxHash("custody 2")
	b.CompleteRosterSHA256 = cxHash("complete 2")
	b.ObservedMS = 99700
	for i := range b.Sources {
		m := &b.Sources[i]
		m.CustodyRevision = 2
		m.SourceSequence++
		m.SourceSHA256 = cxHash("new-source-" + m.Symbol)
		m.CheckpointRef = "new-" + m.CheckpointRef
		if m.Symbol == sym {
			m.BookSequence++
			m.BookSHA256 = cxHash("new-book-" + m.Symbol)
		}
	}
	if kind == "RESERVE" {
		b.Orders = append(b.Orders, p.Order)
		b.HeldRaw = "41000000"
		if fee {
			b.HeldRaw = "41045000"
		}
	} else {
		a.Orders = append(a.Orders, p.Order)
		a.HeldRaw = "41000000"
		if fee {
			a.HeldRaw = "41045000"
		}
	}
	return cxTrialV1{a, b, p, terms, nil}
}
func (f cxTrialV1) verify(t *testing.T, edit func(*CrossReserveCancelReceiptV1)) error {
	t.Helper()
	a, b, pr := cxJSON(t, f.a), cxJSON(t, f.b), cxJSON(t, f.p)
	p, o := f.p, f.p.Order
	ob, oe := int64(0), o.Version
	if p.Kind == "CANCEL" {
		ob, oe = o.Version, o.Version+1
	}
	r := CrossReserveCancelReceiptV1{p.Version, p.Scope.Lane, p.Scope.ReleaseRef, p.Scope.ReleaseEpoch, p.Scope.OwnerID, p.Scope.Asset, p.Scope.CustodyRef, p.ActionRef, ownerModeDigestV3(pr), p.Kind, p.Symbol, o.OrderID, ob, oe,
		f.a.Revision, f.b.Revision, f.a.CustodySHA256, f.b.CustodySHA256, f.a.TotalRaw, f.b.TotalRaw, f.a.HeldRaw, f.b.HeldRaw, o.RemainingRaw, o.RiskRaw, o.PositionFeeRaw, o.OpeningFeeRaw, 0, p.HistoricalRelease}
	if edit != nil {
		edit(&r)
	}
	original := cxJSON(t, r)
	pin := CrossTransitionPinV1{ownerModeDigestV3(pr), ownerModeDigestV3(original), p.OwnerProofSHA256, p.PolicyProofSHA256, p.FeeProofSHA256, p.Scope, f.historical}
	return ValidateCrossReserveCancelV1(pr, f.terms, a, b, original, pin, cxPin(f.a, a), cxPin(f.b, b), crossNowTestV1)
}
func TestCrossReserveFreeCashAndFeeComponentV1(t *testing.T) {
	for _, fee := range []bool{false, true} {
		f := cxTrial(t, "STOCK_NINE", "RESERVE", fee)
		if e := f.verify(t, nil); e != nil {
			t.Fatal(e)
		}
		// One atom short in FREE cash even though unrealized PnL is positive.
		f.a.TotalRaw = "40999999"
		if fee {
			f.a.TotalRaw = "41044999"
		}
		f.b.TotalRaw = f.a.TotalRaw
		if e := f.verify(t, nil); e == nil {
			t.Fatal("one atom borrowed from unrealized or another hold")
		}
	}
	f := cxTrial(t, "STOCK_NINE", "RESERVE", true)
	// Fee reserve cannot borrow one position-fee atom while total held stays same.
	f.p.Order.PositionFeeRaw++
	f.p.Order.OpeningFeeRaw--
	f.b.Orders[1] = f.p.Order
	if e := f.verify(t, nil); e == nil {
		t.Fatal("one fee atom borrowed")
	}
	f = cxTrial(t, "STOCK_NINE", "RESERVE", false)
	f.b.Sources[0] = f.a.Sources[0]
	if e := f.verify(t, nil); e == nil {
		t.Fatal("stale other-symbol account checkpoint")
	}
	f = cxTrial(t, "BI2X_ONLY", "RESERVE", false)
	if e := f.verify(t, nil); e != nil {
		t.Fatal(e)
	}
	f.p.MaxLeverage = 51
	if e := f.verify(t, nil); e == nil {
		t.Fatal("BI2X native leverage ceiling widened")
	}
	f = cxTrial(t, "BI2X_ONLY", "RESERVE", false)
	f.p.Order.Leverage = 51
	f.b.Orders[1] = f.p.Order
	if e := f.verify(t, nil); e == nil {
		t.Fatal("BI2X above admitted leverage")
	}
}
func TestCrossMarkFreeCancelActualHoldAndNoRevenueV1(t *testing.T) {
	for _, x := range []struct {
		lane string
		fee  bool
	}{{"BI2X_ONLY", false}, {"STOCK_NINE", true}} {
		f := cxTrial(t, x.lane, "CANCEL", x.fee)
		if e := f.verify(t, nil); e != nil {
			t.Fatal("safety cancel without any mark", e)
		}
		if e := f.verify(t, func(r *CrossReserveCancelReceiptV1) { r.RevenueRaw = 1 }); e == nil {
			t.Fatal("cancel generated revenue")
		}
		f.b.HeldRaw = "28999999"
		if e := f.verify(t, nil); e == nil {
			t.Fatal("cancel released one unrelated atom")
		}
	}
	f := cxTrial(t, "BI2X_ONLY", "CANCEL", false)
	f.b.Lots = append([]CrossLotHoldV1{}, f.b.Lots...)
	f.b.Lots[0].Mode = "ISOLATED"
	if e := f.verify(t, nil); e == nil {
		t.Fatal("cancel changed preexisting lot mode")
	}
	f = cxTrial(t, "BI2X_ONLY", "CANCEL", false)
	f.b.Revision = 1
	if e := f.verify(t, nil); e == nil {
		t.Fatal("cancel bypassed custody CAS")
	}
}

func cxHistoricalTrialV2(t *testing.T, fee bool) cxTrialV1 {
	t.Helper()
	f := cxTrial(t, "STOCK_NINE", "CANCEL", fee)
	if fee {
		terms, e := DecodeOwnerFeeTermsV1(f.terms)
		if e != nil {
			t.Fatal(e)
		}
		// Actual historical original terms expired, the separately approved current
		// release-only scope remains current; no rate is used to release the hold.
		terms.ObservedUnix = 90
		terms.ExpiresUnix = 99
		f.terms, e = EncodeOwnerFeeTermsV1(terms)
		if e != nil {
			t.Fatal(e)
		}
		f.p.FeeTermsSHA256 = ownerModeDigestV3(f.terms)
		f.p.Order.FeeTermsSHA256 = f.p.FeeTermsSHA256
		f.a.Orders[1] = f.p.Order
	}
	h := CrossHistoricalReleaseV1{"current-release-only-grant", cxHash("current independent release-only approval"),
		f.p.Order.PolicyRef, f.p.Order.PolicySHA256, f.p.Order.FeeTermsSHA256, cxHash("independently pinned original reserve receipt"), ownerModeDigestV3(cxJSON(t, f.p.Order))}
	f.historical = &h
	actual := h
	f.p.HistoricalRelease = &actual
	f.p.Version = 2
	f.a.Version = 2
	f.b.Version = 2
	f.p.PolicyRef = h.GrantRef
	f.p.PolicySHA256 = h.GrantSHA256
	f.p.MaxLeverage = 0
	f.p.ReserveRateRaw8 = 0
	f.p.MakerRateRaw8 = 0
	f.p.TakerRateRaw8 = 0
	// A new actual independently authenticated release-only writer/lease, not
	// the expired trading role. All complete head checkpoints use this scope.
	for _, w := range []*CrossCustodyWitnessV1{&f.a, &f.b} {
		for i := range w.Sources {
			m := &w.Sources[i]
			m.WriterID = "release-only-writer"
			m.WriterGeneration = 3
			m.LeaseSHA256 = cxHash("current release-only lease " + m.Symbol)
			m.PolicyRef = ""
			m.PolicySHA256 = ""
			m.ReleaseAuthorityRef = h.GrantRef
			m.ReleaseAuthoritySHA256 = h.GrantSHA256
		}
	}
	return f
}
func TestCrossHistoricalReleaseOnlyV2(t *testing.T) {
	for _, fee := range []bool{false, true} {
		f := cxHistoricalTrialV2(t, fee)
		if e := f.verify(t, nil); e != nil {
			t.Fatal("exact current release-only of historical original hold", e)
		}
		// Pure proof repeated is deterministic original evidence, not a new effect.
		if e := f.verify(t, nil); e != nil {
			t.Fatal("original proof replay", e)
		}
		if e := f.verify(t, func(r *CrossReserveCancelReceiptV1) {
			h := *r.HistoricalRelease
			h.OriginalReserveReceiptSHA256 = cxHash("wrong original")
			r.HistoricalRelease = &h
		}); e == nil {
			t.Fatal("wrong original native receipt accepted")
		}
		f.b.HeldRaw = "28999999"
		if e := f.verify(t, nil); e == nil {
			t.Fatal("one unrelated held atom released")
		}
	}
	f := cxHistoricalTrialV2(t, true)
	f.p.MakerRateRaw8 = 1
	if e := f.verify(t, nil); e == nil {
		t.Fatal("historical release rerated")
	}
	f = cxHistoricalTrialV2(t, true)
	f.p.Kind = "RESERVE"
	if e := f.verify(t, nil); e == nil {
		t.Fatal("historical authority authorized new reserve")
	}
	f = cxHistoricalTrialV2(t, true)
	f.p.HistoricalRelease.GrantSHA256 = cxHash("wrong independent grant")
	if e := f.verify(t, nil); e == nil {
		t.Fatal("wrong release grant pin accepted")
	}
	f = cxHistoricalTrialV2(t, false)
	f.b.Sources[0].ReleaseAuthoritySHA256 = cxHash("foreign current grant")
	if e := f.verify(t, nil); e == nil {
		t.Fatal("wrong whole-lane release authority accepted")
	}
	f = cxHistoricalTrialV2(t, false)
	f.a.ExpiresMS = crossNowTestV1
	if e := f.verify(t, nil); e == nil {
		t.Fatal("expired current authority accepted")
	}
	f = cxHistoricalTrialV2(t, false)
	f.p.Order.Version++
	if e := f.verify(t, nil); e == nil {
		t.Fatal("wrong actual current order hold version accepted")
	}
	f = cxHistoricalTrialV2(t, false)
	f.p.Scope.OwnerID = "another-owner"
	if e := f.verify(t, nil); e == nil {
		t.Fatal("historical original used by another owner")
	}
	// Version2 release-only witnesses never pass ordinary current trading/risk entry.
	f = cxHistoricalTrialV2(t, false)
	raw := cxJSON(t, f.a)
	if _, _, e := VerifyCrossCustodyWitnessV1(raw, cxPin(f.a, raw), crossNowTestV1); e == nil {
		t.Fatal("historical authority used as current risk")
	}
	if _, e := VerifyCrossReleaseCustodyWitnessV2(raw, cxPin(f.a, raw), crossNowTestV1); e != nil {
		t.Fatal(e)
	}
}
