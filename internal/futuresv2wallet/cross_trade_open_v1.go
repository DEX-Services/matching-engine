package futuresv2wallet

// Actual fresh V6 Cross matchable order admission and one full matched
// opening arithmetic. Existing reserve-only entries are NEVER matched.
// Current actual independent native Book, custody, owner order/nonce and
// price evidence are authenticated by protected adapter before these pins.
// No trade execution, original receipt, authority or caller-derived grant.
import (
	"bytes"
	"encoding/json"
	"math"
	"sort"
)

type CrossMatchableOrderV1 struct {
	OrderID         string `json:"orderId"`
	Kind            string `json:"kind"`
	OwnerID         string `json:"ownerId"`
	Side            string `json:"side"`
	MarginMode      string `json:"marginMode"`
	QtyRaw          int64  `json:"qtyRaw"`
	RemainingRaw    int64  `json:"remainingRaw"`
	CeilingRaw      int64  `json:"ceilingRaw"`
	RiskRaw         int64  `json:"riskRaw"`
	PositionFeeRaw  int64  `json:"positionFeeRaw"`
	OpeningFeeRaw   int64  `json:"openingFeeRaw"`
	Version         int64  `json:"version"`
	PolicyRef       string `json:"policyRef"`
	PolicySHA256    string `json:"policySha256"`
	FeeTermsSHA256  string `json:"feeTermsSha256"`
	ReserveAction   string `json:"reserveAction"`
	AdmissionAction string `json:"admissionAction"`
	AdmissionNonce  string `json:"admissionNonce"`
	AdmissionSHA256 string `json:"admissionSha256"`
	TimeInForce     string `json:"timeInForce"`
	OrderType       string `json:"orderType"`
	LimitRaw        int64  `json:"limitRaw"`
	CreatedNS       int64  `json:"createdNS"`
	FIFOSequence    int64  `json:"fifoSequence"`
	PostOnly        bool   `json:"postOnly"`
}
type CrossTradeBookV1 struct {
	Version      int               `json:"version"`
	Lane         string            `json:"lane"`
	ReleaseRef   string            `json:"releaseRef"`
	ReleaseEpoch int64             `json:"releaseEpoch"`
	Symbol       string            `json:"symbol"`
	BookSequence int64             `json:"bookSequence"`
	Orders       []json.RawMessage `json:"orders"`
}
type CrossMatchAdmissionV1 struct {
	Version                                                                                                                            int
	Scope                                                                                                                              CrossScopeV1
	ActionRef, OrderID, AdmissionNonce, OriginalReserveReceiptSHA256, OwnerProofSHA256, BookSHA256, PolicyProofSHA256, FeePolicySHA256 string
	OrderType, TimeInForce                                                                                                             string
	PostOnly                                                                                                                           bool
	LimitRaw, CeilingRaw, CreatedNS, ExpectedBookSequence, CurrentRevision, ObservedMS, ExpiresMS                                      int64
}
type CrossMatchAdmissionPinV1 struct {
	OriginalSHA256, VerifiedAdmissionProofSHA256, OriginalReserveReceiptSHA256, OwnerProofSHA256, BookSHA256, PolicyProofSHA256, FeePolicySHA256 string
	AllowIOC, AllowFOK, AllowPostOnly, AllowMarket                                                                                               bool
	MaxLeverage, ReserveRateRaw8, MakerRateRaw8, TakerRateRaw8, DecisionMS, ExpiresMS                                                            int64
	Scope                                                                                                                                        CrossScopeV1
	Symbol                                                                                                                                       string
}

func cxTradeBookV1(raw []byte, scope CrossScopeV1, sym, sha string, seq int64) ([]CrossMatchableOrderV1, bool) {
	if len(raw) == 0 || len(raw) > 524288 {
		return nil, false
	}
	raw = bytes.Clone(raw)
	var b CrossTradeBookV1
	if !rnDecodeV1(raw, &b, 524288) || ownerModeDigestV3(raw) != sha || b.Version != 6 || b.Lane != "STOCK_CROSS_V1" || b.ReleaseRef != scope.ReleaseRef || b.ReleaseEpoch != scope.ReleaseEpoch || b.Symbol != sym || b.BookSequence != seq || b.Orders == nil || len(b.Orders) > 512 {
		return nil, false
	}
	seen := map[string]bool{}
	nonces := map[string]bool{}
	out := []CrossMatchableOrderV1{}
	for _, x := range b.Orders {
		var key struct {
			OrderID string `json:"orderId"`
			Kind    string `json:"kind"`
		}
		if json.Unmarshal(x, &key) != nil || !ownerModeIDsV3(key.OrderID) || seen[key.OrderID] {
			return nil, false
		}
		seen[key.OrderID] = true
		if key.Kind == "CROSS_RESERVED_ONLY" {
			continue
		} // never a matching order
		if key.Kind != "CROSS_MATCHABLE" {
			return nil, false
		} // actual mixed older Book outside this positive native subset
		var r CrossMatchableOrderV1
		if !rnDecodeV1(x, &r, 16384) || r.OrderID != key.OrderID || r.MarginMode != "CROSS" || !crossSideV1(r.Side) || !ownerModeIDsV3(r.OwnerID, r.PolicyRef, r.ReserveAction, r.AdmissionAction, r.AdmissionNonce) ||
			!ownerModeDigestsV3(r.PolicySHA256, r.AdmissionSHA256) || r.FeeTermsSHA256 != "" || r.OpeningFeeRaw != 0 || r.QtyRaw <= 0 || r.RemainingRaw != r.QtyRaw || r.RiskRaw <= 0 || r.PositionFeeRaw < 0 ||
			r.Version != 1 || r.TimeInForce != "GTC" || r.OrderType != "LIMIT" || r.LimitRaw <= 0 || r.CeilingRaw < r.LimitRaw || r.CreatedNS <= 0 || r.FIFOSequence <= 0 || r.FIFOSequence > seq || nonces[r.AdmissionNonce] {
			return nil, false
		}
		nonces[r.AdmissionNonce] = true
		out = append(out, r)
	}
	return out, true
}

// Original reservation remains an exact nonmatchable Book row before a
// separate current owner admission. Require exact actual hold projection;
// actual original reserve receipt itself is independently verified by pin.
type crossReservedBookV1 struct {
	OrderID        string `json:"orderId"`
	Kind           string `json:"kind"`
	OwnerID        string `json:"ownerId"`
	Side           string `json:"side"`
	MarginMode     string `json:"marginMode"`
	QtyRaw         int64  `json:"qtyRaw"`
	RemainingRaw   int64  `json:"remainingRaw"`
	CeilingRaw     int64  `json:"ceilingRaw"`
	RiskRaw        int64  `json:"riskRaw"`
	PositionFeeRaw int64  `json:"positionFeeRaw"`
	OpeningFeeRaw  int64  `json:"openingFeeRaw"`
	Version        int64  `json:"version"`
	PolicyRef      string `json:"policyRef"`
	PolicySHA256   string `json:"policySha256"`
	FeeTermsSHA256 string `json:"feeTermsSha256"`
	ReserveAction  string `json:"reserveAction"`
}

func cxExactReservedBookV1(raw []byte, o CrossOrderHoldV1, owner string) bool {
	var b CrossTradeBookV1
	if !rnDecodeV1(raw, &b, 524288) {
		return false
	}
	for _, x := range b.Orders {
		var k struct {
			OrderID string `json:"orderId"`
		}
		if json.Unmarshal(x, &k) != nil {
			return false
		}
		if k.OrderID != o.OrderID {
			continue
		}
		var r crossReservedBookV1
		return rnDecodeV1(x, &r, 16384) && r.Kind == "CROSS_RESERVED_ONLY" && r.OrderID == o.OrderID && r.OwnerID == owner && r.Side == o.Side && r.MarginMode == o.Mode && r.QtyRaw == o.RemainingRaw && r.RemainingRaw == o.RemainingRaw && r.CeilingRaw == o.CeilingRaw && r.RiskRaw == o.RiskRaw && r.PositionFeeRaw == o.PositionFeeRaw && r.OpeningFeeRaw == o.OpeningFeeRaw && r.Version == o.Version && r.PolicyRef == o.PolicyRef && r.PolicySHA256 == o.PolicySHA256 && r.FeeTermsSHA256 == o.FeeTermsSHA256 && ownerModeIDsV3(r.ReserveAction)
	}
	return false
}
func cxBestOppositeV1(rows []CrossMatchableOrderV1, side string) *CrossMatchableOrderV1 {
	var b *CrossMatchableOrderV1
	for _, r := range rows {
		if r.Side == side {
			continue
		}
		if b == nil || (side == "LONG" && r.LimitRaw < b.LimitRaw || side == "SHORT" && r.LimitRaw > b.LimitRaw) || r.LimitRaw == b.LimitRaw && (r.CreatedNS < b.CreatedNS || r.CreatedNS == b.CreatedNS && r.OrderID < b.OrderID) {
			copy := r
			b = &copy
		}
	}
	return b
}
func cxMatchAdmissionV1(raw, wraw, book []byte, wPin CrossWitnessPinV1, pin CrossMatchAdmissionPinV1) (CrossMatchAdmissionV1, CrossOrderHoldV1, CrossCustodyWitnessV1, []CrossMatchableOrderV1, bool) {
	var a CrossMatchAdmissionV1
	var o CrossOrderHoldV1
	var w CrossCustodyWitnessV1
	if len(raw) == 0 || len(raw) > 16384 || len(wraw) == 0 || len(wraw) > crossBytesV1 || len(book) == 0 || len(book) > 524288 {
		return a, o, w, nil, false
	}
	raw = bytes.Clone(raw)
	wraw = bytes.Clone(wraw)
	book = bytes.Clone(book)
	if !rnDecodeV1(raw, &a, 16384) || ownerModeDigestV3(raw) != pin.OriginalSHA256 || a.Version != 1 || a.Scope != pin.Scope || a.Scope.Lane != "STOCK_NINE" || !ownerModeStockV3(pin.Symbol) ||
		!ownerModeIDsV3(a.ActionRef, a.OrderID, a.AdmissionNonce) || !ownerModeDigestsV3(pin.VerifiedAdmissionProofSHA256, a.OriginalReserveReceiptSHA256, a.OwnerProofSHA256, a.BookSHA256, a.PolicyProofSHA256, a.FeePolicySHA256) ||
		a.OriginalReserveReceiptSHA256 != pin.OriginalReserveReceiptSHA256 || a.OwnerProofSHA256 != pin.OwnerProofSHA256 || a.BookSHA256 != pin.BookSHA256 || a.PolicyProofSHA256 != pin.PolicyProofSHA256 || a.FeePolicySHA256 != pin.FeePolicySHA256 ||
		pin.MakerRateRaw8 != 0 || pin.TakerRateRaw8 != 0 || pin.MaxLeverage <= 0 || pin.MaxLeverage > 100 || pin.ReserveRateRaw8 < 0 || pin.ReserveRateRaw8 > crossRateV1 ||
		a.ObservedMS <= 0 || a.ObservedMS > pin.DecisionMS || a.ExpiresMS <= pin.DecisionMS || a.ExpiresMS > pin.ExpiresMS || a.ExpectedBookSequence <= 0 || a.ExpectedBookSequence == math.MaxInt64 || a.CreatedNS <= 0 ||
		a.OrderType != "LIMIT" && a.OrderType != "MARKET" || a.TimeInForce != "GTC" && a.TimeInForce != "IOC" && a.TimeInForce != "FOK" || a.CeilingRaw <= 0 || a.LimitRaw < 0 || a.OrderType == "LIMIT" && (a.LimitRaw <= 0 || a.LimitRaw > a.CeilingRaw) || a.OrderType == "MARKET" && (a.LimitRaw != 0 || !pin.AllowMarket || a.TimeInForce != "IOC") ||
		a.TimeInForce == "IOC" && !pin.AllowIOC || a.TimeInForce == "FOK" && !pin.AllowFOK || a.PostOnly && (!pin.AllowPostOnly || a.TimeInForce != "GTC" || a.OrderType != "LIMIT") {
		return a, o, w, nil, false
	}
	var eq CrossEquityV1
	var e error
	w, eq, e = VerifyCrossCustodyWitnessV1(wraw, wPin, pin.DecisionMS)
	if e != nil || eq.Trigger || w.Scope != a.Scope || w.Revision != a.CurrentRevision || a.ObservedMS < w.ObservedMS || a.ExpiresMS > w.ExpiresMS {
		return a, o, w, nil, false
	}
	found := false
	for _, x := range w.Orders {
		if x.OrderID == a.OrderID {
			o = x
			found = true
			break
		}
	}
	if !found || o.Mode != "CROSS" || o.Symbol != pin.Symbol || o.Version != 1 || o.FeeTermsSHA256 != "" || o.OpeningFeeRaw != 0 || o.CeilingRaw != a.CeilingRaw || o.Leverage > pin.MaxLeverage {
		return a, o, w, nil, false
	}
	var head *CrossSymbolHeadV1
	for k := range w.Sources {
		if w.Sources[k].Symbol == pin.Symbol {
			head = &w.Sources[k]
			break
		}
	}
	if head == nil || head.BookSequence != a.ExpectedBookSequence || head.BookSHA256 != a.BookSHA256 || head.MarkProofSHA256 == "" {
		return a, o, w, nil, false
	}
	rows, ok := cxTradeBookV1(book, a.Scope, pin.Symbol, a.BookSHA256, a.ExpectedBookSequence)
	if !ok {
		return a, o, w, nil, false
	}
	if !cxExactReservedBookV1(book, o, a.Scope.OwnerID) {
		return a, o, w, nil, false
	}
	for _, x := range rows {
		if x.OrderID == a.OrderID || x.AdmissionNonce == a.AdmissionNonce || x.CreatedNS > a.CreatedNS {
			return a, o, w, nil, false
		}
	}
	return a, o, w, rows, true
}

type CrossMatchAdmissionProposalV1 struct {
	OrderID, AdmissionNonce, OwnerID, TimeInForce, OrderType string
	LimitRaw, CeilingRaw, CreatedNS, FIFOSequence            int64
	PostOnly                                                 bool
}

func VerifyCrossMatchableAdmissionV1(raw, wraw, book []byte, wPin CrossWitnessPinV1, pin CrossMatchAdmissionPinV1) (CrossMatchAdmissionProposalV1, error) {
	var z CrossMatchAdmissionProposalV1
	a, o, _, rows, ok := cxMatchAdmissionV1(raw, wraw, book, wPin, pin)
	if !ok || a.TimeInForce != "GTC" || a.OrderType != "LIMIT" {
		return z, ErrCrossPairedCloseV1
	}
	best := cxBestOppositeV1(rows, o.Side)
	if best != nil && (o.Side == "LONG" && a.LimitRaw >= best.LimitRaw || o.Side == "SHORT" && a.LimitRaw <= best.LimitRaw) {
		return z, ErrCrossPairedCloseV1
	}
	return CrossMatchAdmissionProposalV1{a.OrderID, a.AdmissionNonce, a.Scope.OwnerID, a.TimeInForce, a.OrderType, a.LimitRaw, a.CeilingRaw, a.CreatedNS, a.ExpectedBookSequence + 1, a.PostOnly}, nil
}

func cxTradeEffectV1(action string) string {
	return "cross-trade-v6-" + ownerModeDigestV3([]byte("BITDX_FUTURES_CROSS_TRADE_V6_ACTION_V1\n"+action))
}

type CrossFullOpenPlanV1 struct {
	Version                                                                                                                                                    int
	ActionRef, EffectID, MakerOrderID, TakerOrderID, MatchProofSHA256, PriceProofSHA256, PriceBoundsSHA256, MakerOriginalAdmissionSHA256, TakerAdmissionSHA256 string
	QuantityRaw, ExecutionPriceRaw, PriceTickRaw, PriceMinRaw, PriceMaxRaw                                                                                     int64
}
type CrossFullOpenPinV1 struct {
	OriginalSHA256, IndependentMatchProofSHA256, MatchProofSHA256, PriceProofSHA256, PriceBoundsSHA256, MakerOriginalAdmissionSHA256, TakerAdmissionSHA256, MakerZeroFeePolicySHA256 string
	MakerReserveRateRaw8, MakerMaxLeverage, MakerRateRaw8, TakerRateRaw8                                                                                                             int64
}
type CrossFullOpenLegV1 struct {
	OwnerID, OrderID, ExecutedNotionalRaw, AfterTotalRaw, AfterHeldRaw                                                                 string
	BeforeCustodyRevision, AfterCustodyRevision, OldRiskRaw, OldPositionFeeRaw, ActualRiskRaw, ActualPositionFeeRaw, ReleasedExcessRaw int64
}
type CrossFullOpenAtomsV1 struct{ Maker, Taker CrossFullOpenLegV1 }

func cxOpenLegV1(w CrossCustodyWitnessV1, o CrossOrderHoldV1, q, px, rate int64) (CrossFullOpenLegV1, bool) {
	var z CrossFullOpenLegV1
	if q != o.RemainingRaw || w.Revision == math.MaxInt64 || o.Leverage <= 0 || rate < 0 || rate > crossRateV1 {
		return z, false
	}
	n := crossFloor(crossI(q), crossI(px), crossDenV1)
	r := crossCeil(n, crossI(1), o.Leverage)
	f := crossCeil(n, crossI(rate), crossRateV1)
	if n.Sign() <= 0 || !n.IsInt64() || r.Sign() <= 0 || !r.IsInt64() || !f.IsInt64() || r.Int64() > o.RiskRaw || f.Int64() > o.PositionFeeRaw {
		return z, false
	}
	t, tok := crossAmtV1(w.TotalRaw)
	h, hok := crossAmtV1(w.HeldRaw)
	if !tok || !hok {
		return z, false
	}
	released := crossSub(crossAdd(crossI(o.RiskRaw), crossI(o.PositionFeeRaw)), crossAdd(r, f))
	afterH := crossSub(h, released)
	if released.Sign() < 0 || !released.IsInt64() || afterH.Sign() < 0 || afterH.Cmp(t) > 0 {
		return z, false
	}
	// Hypothetical after arithmetic only, not a current signed post
	// snapshot: exact grouped current mark/MMR across all Cross positions.
	groups := map[string]*crossGroupV1{}
	marks := map[string]CrossSymbolHeadV1{}
	for _, m := range w.Sources {
		marks[m.Symbol] = m
	}
	add := func(l CrossLotHoldV1) bool {
		m := marks[l.Symbol]
		if m.PriceRaw <= 0 || m.MarkProofSHA256 == "" {
			return false
		}
		key := l.Symbol + "\n" + l.Side
		g := groups[key]
		if g == nil {
			g = &crossGroupV1{crossI(0), crossI(0), crossI(0), m, l.Side}
			groups[key] = g
		}
		e, ok := crossAmtV1(l.EntryNotionalRaw)
		if !ok {
			return false
		}
		g.qty.Add(g.qty, crossI(l.QtyRaw))
		g.entry.Add(g.entry, e)
		g.risk.Add(g.risk, crossI(l.RiskRaw))
		return true
	}
	for _, l := range w.Lots {
		if l.Mode == "CROSS" && !add(l) {
			return z, false
		}
	}
	if !add(CrossLotHoldV1{Symbol: o.Symbol, Side: o.Side, QtyRaw: q, EntryNotionalRaw: n.String(), RiskRaw: r.Int64()}) {
		return z, false
	}
	equity := crossSub(t, afterH)
	mmr := crossI(0)
	for _, g := range groups {
		mark := crossFloor(g.qty, crossI(g.mark.PriceRaw), crossDenV1)
		equity.Add(equity, crossAdd(g.risk, crossPnlV1(g.side, mark, g.entry)))
		mmr.Add(mmr, crossCeil(mark, crossI(g.mark.MaintenanceRateRaw8), crossRateV1))
	}
	if equity.Cmp(mmr) < 0 {
		return z, false
	}
	return CrossFullOpenLegV1{w.Scope.OwnerID, o.OrderID, n.String(), t.String(), afterH.String(), w.Revision, w.Revision + 1, o.RiskRaw, o.PositionFeeRaw, r.Int64(), f.Int64(), released.Int64()}, true
}

// A fresh explicit taker admission and actual existing matchable maker.
// Scope intentionally full one-maker fill only; unmatched/partial/multi-
// maker cases need their own real atomic remainder release and receipts.
func CalculateCrossFullOpeningV1(raw, takerAdmission, takerWitness, makerWitness, book []byte, takerPin, makerPin CrossWitnessPinV1, admissionPin CrossMatchAdmissionPinV1, pin CrossFullOpenPinV1) (CrossFullOpenAtomsV1, error) {
	var z CrossFullOpenAtomsV1
	var p CrossFullOpenPlanV1
	if len(raw) == 0 || len(raw) > 16384 {
		return z, ErrCrossPairedCloseV1
	}
	raw = bytes.Clone(raw)
	if !rnDecodeV1(raw, &p, 16384) || ownerModeDigestV3(raw) != pin.OriginalSHA256 || p.Version != 1 || !ownerModeIDsV3(p.ActionRef, p.EffectID, p.MakerOrderID, p.TakerOrderID) || p.EffectID != cxTradeEffectV1(p.ActionRef) ||
		!ownerModeDigestsV3(pin.IndependentMatchProofSHA256, p.MatchProofSHA256, p.PriceProofSHA256, p.PriceBoundsSHA256, p.MakerOriginalAdmissionSHA256, p.TakerAdmissionSHA256, pin.MakerZeroFeePolicySHA256) ||
		p.MatchProofSHA256 != pin.MatchProofSHA256 || p.PriceProofSHA256 != pin.PriceProofSHA256 || p.PriceBoundsSHA256 != pin.PriceBoundsSHA256 || p.MakerOriginalAdmissionSHA256 != pin.MakerOriginalAdmissionSHA256 || p.TakerAdmissionSHA256 != pin.TakerAdmissionSHA256 ||
		p.TakerAdmissionSHA256 != admissionPin.OriginalSHA256 || p.QuantityRaw <= 0 || p.ExecutionPriceRaw <= 0 || p.PriceTickRaw <= 0 || p.PriceMinRaw <= 0 || p.PriceMaxRaw < p.PriceMinRaw || p.ExecutionPriceRaw < p.PriceMinRaw || p.ExecutionPriceRaw > p.PriceMaxRaw || p.ExecutionPriceRaw%p.PriceTickRaw != 0 ||
		pin.MakerRateRaw8 != 0 || pin.TakerRateRaw8 != 0 || pin.MakerMaxLeverage <= 0 || pin.MakerMaxLeverage > 100 || pin.MakerReserveRateRaw8 < 0 || pin.MakerReserveRateRaw8 > crossRateV1 {
		return z, ErrCrossPairedCloseV1
	}
	a, t, to, rows, ok := cxMatchAdmissionV1(takerAdmission, takerWitness, book, takerPin, admissionPin)
	if !ok || a.PostOnly || a.TimeInForce == "GTC" || p.TakerOrderID != t.OrderID || p.QuantityRaw != t.RemainingRaw || p.ExecutionPriceRaw > a.CeilingRaw || a.OrderType == "LIMIT" && (t.Side == "LONG" && p.ExecutionPriceRaw > a.LimitRaw || t.Side == "SHORT" && p.ExecutionPriceRaw < a.LimitRaw) {
		return z, ErrCrossPairedCloseV1
	}
	best := cxBestOppositeV1(rows, t.Side)
	if best == nil || best.OrderID != p.MakerOrderID || best.AdmissionSHA256 != p.MakerOriginalAdmissionSHA256 || best.OwnerID == to.Scope.OwnerID || best.RemainingRaw != p.QuantityRaw || best.LimitRaw != p.ExecutionPriceRaw || best.CeilingRaw < p.ExecutionPriceRaw {
		return z, ErrCrossPairedCloseV1
	}
	mw, eq, err := VerifyCrossCustodyWitnessV1(makerWitness, makerPin, admissionPin.DecisionMS)
	if err != nil || eq.Trigger || mw.Scope.OwnerID != best.OwnerID || mw.Scope.ReleaseRef != to.Scope.ReleaseRef || mw.Scope.ReleaseEpoch != to.Scope.ReleaseEpoch || mw.Scope.Lane != to.Scope.Lane || mw.Scope.CustodyRef == to.Scope.CustodyRef || mw.Scope.FundingEvidenceRef == to.Scope.FundingEvidenceRef || mw.Scope.FundingEvidenceSHA256 == to.Scope.FundingEvidenceSHA256 || mw.Scope.CustodySourceSHA256 == to.Scope.CustodySourceSHA256 {
		return z, ErrCrossPairedCloseV1
	}
	for k, m := range mw.Sources {
		v := to.Sources[k]
		m.CustodyRevision = 0
		v.CustodyRevision = 0
		if m != v {
			return z, ErrCrossPairedCloseV1
		}
	}
	var mo *CrossOrderHoldV1
	for k := range mw.Orders {
		if mw.Orders[k].OrderID == best.OrderID {
			mo = &mw.Orders[k]
			break
		}
	}
	if mo == nil || mo.Mode != "CROSS" || mo.Version != best.Version || mo.Symbol != t.Symbol || mo.Side != best.Side || mo.RemainingRaw != best.RemainingRaw || mo.CeilingRaw != best.CeilingRaw || mo.RiskRaw != best.RiskRaw || mo.PositionFeeRaw != best.PositionFeeRaw || mo.OpeningFeeRaw != 0 || mo.FeeTermsSHA256 != "" || mo.PolicyRef != best.PolicyRef || mo.PolicySHA256 != best.PolicySHA256 || mo.Leverage > pin.MakerMaxLeverage {
		return z, ErrCrossPairedCloseV1
	}
	m, mok := cxOpenLegV1(mw, *mo, p.QuantityRaw, p.ExecutionPriceRaw, pin.MakerReserveRateRaw8)
	v, vok := cxOpenLegV1(to, t, p.QuantityRaw, p.ExecutionPriceRaw, admissionPin.ReserveRateRaw8)
	if !mok || !vok {
		return z, ErrCrossPairedCloseV1
	}
	return CrossFullOpenAtomsV1{m, v}, nil
}

// Ensure any future matcher source uses exact deterministic Book sort;
// native selection above verifies actual matching against that order.
func CrossSortMatchableBookV1(rows []CrossMatchableOrderV1) []CrossMatchableOrderV1 {
	copyRows := append([]CrossMatchableOrderV1(nil), rows...)
	sort.Slice(copyRows, func(i, j int) bool {
		a, b := copyRows[i], copyRows[j]
		if a.Side != b.Side {
			return a.Side < b.Side
		}
		if a.LimitRaw != b.LimitRaw {
			if a.Side == "LONG" {
				return a.LimitRaw > b.LimitRaw
			}
			return a.LimitRaw < b.LimitRaw
		}
		if a.CreatedNS != b.CreatedNS {
			return a.CreatedNS < b.CreatedNS
		}
		return a.OrderID < b.OrderID
	})
	return copyRows
}
