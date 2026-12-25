package futuresv2wallet

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func unequalPlanFixtureV1() StockUnequalPairedPlanV1 {
	h := strings.Repeat("a", 64)
	leg := func(owner, side string, q, basis, risk, fee int64) AtomicV3ExitLeg {
		return AtomicV3ExitLeg{OwnerID: owner, OrderID: "order-" + owner, LotID: "lot-" + owner, Side: side, Version: 4, QtyRaw: q, RiskRaw: risk, FeeRaw: fee, EntryNotionalRaw: basis, CustodyRef: "custody-" + owner, CustodyVersion: 7, CustodySHA256: h, PolicyRef: "policy-" + owner, PolicySHA256: h, InstructionRef: "instruction-" + owner, LimitRaw: 10000000000}
	}
	return StockUnequalPairedPlanV1{Version: 1, Type: StockUnequalPairedTypeV1, Kind: "UNEQUAL_PAIRED_CLOSE", ActionRef: "exit-unequal", EffectID: "exit-effect", ReleaseRef: "release", ReleaseEpoch: 1, Symbol: "BTC-BI2XUSD", WriterID: "writer", WriterGeneration: 1, ApprovalRef: "approval", ApprovalSHA256: h, CheckpointRef: "checkpoint", SourceSequence: 1, BookSequence: 1, SourceSHA256: h, BookSHA256: h, ObservedUnix: 100, ExpiresUnix: 110, First: leg("long", "LONG", 3, 7, 9, 2), Second: leg("short", "SHORT", 5, 13, 10, 3), Clearing: AtomicV3ExitClearing{OwnerID: "clearing", CustodyRef: "pool", Version: 1, CustodySHA256: h, FundedRaw: 10, PrincipalRaw: 10}, PriceRaw: 10000000000, MakerSide: "LONG", TradeID: "trade", MatchEvidenceRef: "evidence", MatchEvidenceSHA256: h, CloseQtyRaw: 3}
}

func TestStockUnequalPairedIndependentRemaindersV1(t *testing.T) {
	p := unequalPlanFixtureV1()
	m, e := CalculateStockUnequalPairedV1(p)
	if e != nil || !m.Long.Terminal || m.Long.VersionAfter != nil || m.Long.QtyAfter != 0 || m.Long.BasisReleased != 7 || m.Long.RiskReleased != 9 || m.Long.FeeReleased != 2 ||
		m.Short.Terminal || m.Short.VersionAfter == nil || *m.Short.VersionAfter != 5 || m.Short.QtyAfter != 2 || m.Short.BasisReleased != 7 || m.Short.BasisAfter != 6 || m.Short.RiskReleased != 6 || m.Short.RiskAfter != 4 || m.Short.FeeReleased != 1 || m.Short.FeeAfter != 2 || m.Long.PnLRaw != -4 || m.Short.PnLRaw != 4 || m.PoolPrincipalAfter != 10 {
		t.Fatalf("exact independent full/partial result %+v %v", m, e)
	}
	p.CloseQtyRaw = 2
	m, e = CalculateStockUnequalPairedV1(p)
	if e != nil || m.Long.Terminal || m.Short.Terminal || m.Long.BasisReleased != 4 || m.Short.BasisReleased != 5 || m.Long.QtyAfter != 1 || m.Short.QtyAfter != 3 || m.PoolPrincipalAfter != 9 {
		t.Fatalf("both independent partial %+v %v", m, e)
	}
	p = unequalPlanFixtureV1()
	p.First.QtyRaw, p.Second.QtyRaw = 5, 3
	p.First.EntryNotionalRaw, p.Second.EntryNotionalRaw = 13, 7
	p.First.RiskRaw, p.Second.RiskRaw = 10, 9
	p.First.FeeRaw, p.Second.FeeRaw = 3, 2
	m, e = CalculateStockUnequalPairedV1(p)
	if e != nil || m.Long.Terminal || !m.Short.Terminal || m.Long.QtyAfter != 2 || m.Short.QtyAfter != 0 {
		t.Fatal("mirror exact own final and partial", e)
	}
	p = unequalPlanFixtureV1()
	p.CloseQtyRaw = 4
	if _, e = CalculateStockUnequalPairedV1(p); e == nil {
		t.Fatal("one-atom over smaller residual admitted")
	}
	p = unequalPlanFixtureV1()
	p.First.RiskRaw = 3
	if _, e = CalculateStockUnequalPairedV1(p); e == nil {
		t.Fatal("one-atom losing leg insufficient risk admitted")
	}
	p = unequalPlanFixtureV1()
	p.CloseQtyRaw = 2
	p.Clearing.PrincipalRaw = 0
	if _, e = CalculateStockUnequalPairedV1(p); e == nil {
		t.Fatal("one-atom unfunded ordinary pool admitted")
	}
	p = unequalPlanFixtureV1()
	p.Second.QtyRaw = p.First.QtyRaw
	if _, e = CalculateStockUnequalPairedV1(p); e == nil {
		t.Fatal("equal-lot old route widened")
	}
}

func TestStockUnequalPairedOriginalByteProofV1(t *testing.T) {
	p := unequalPlanFixtureV1()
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
	// Terminal native lotVersionAfter must be explicit null, not omitted or
	// replaced with a made-up final version, even when rehashed.
	var terminalMap map[string]json.RawMessage
	if json.Unmarshal(lr, &terminalMap) != nil {
		t.Fatal("fixture terminal raw")
	}
	delete(terminalMap, "lotVersionAfter")
	omitted := raw(terminalMap)
	badReceipt := r
	badReceipt.LongLeg = omitted
	badReceipt.LongLegSHA256 = ownerModeDigestV3(omitted)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, raw(badReceipt), omitted, sr); e == nil {
		t.Fatal("omitted terminal after-version accepted")
	}
	terminalMap["lotVersionAfter"] = json.RawMessage("5")
	wrongVersion := raw(terminalMap)
	badReceipt = r
	badReceipt.LongLeg = wrongVersion
	badReceipt.LongLegSHA256 = ownerModeDigestV3(wrongVersion)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, raw(badReceipt), wrongVersion, sr); e == nil {
		t.Fatal("nonnull terminal after-version accepted")
	}
	forged := s
	forged.BasisReleasedRaw++
	forged.BasisAfterRaw--
	bad := raw(forged)
	r.ShortLeg = bad
	r.ShortLegSHA256 = ownerModeDigestV3(bad)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, raw(r), lr, bad); e == nil {
		t.Fatal("valid hash of forged allocation admitted")
	}
	forged = s
	forged.HeldAfterRaw = "0"
	bad = raw(forged)
	r.ShortLeg = bad
	r.ShortLegSHA256 = ownerModeDigestV3(bad)
	if _, e = DecodeStockUnequalPairedOriginalV1(plan, raw(r), lr, bad); e == nil {
		t.Fatal("unrelated hold release admitted")
	}
	p = unequalPlanFixtureV1()
	p.First.QtyRaw, p.Second.QtyRaw = 5, 3
	p.First.EntryNotionalRaw, p.Second.EntryNotionalRaw = 13, 7
	p.First.RiskRaw, p.Second.RiskRaw = 10, 9
	p.First.FeeRaw, p.Second.FeeRaw = 3, 2
	m, e = CalculateStockUnequalPairedV1(p)
	if e != nil {
		t.Fatal(e)
	}
	mirror := actual(p.Second, m.Short)
	if _, ok := decodeUnequalLegV1(raw(mirror), p, p.Second, m.Short, "42"); !ok || mirror.LotVersionAfter != nil {
		t.Fatal("mirror explicit terminal after-version null refused")
	}
}
