package futuresv2wallet

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func bi2xFixtureMarkedPlan(t *testing.T) (BI2XAtomicPlanV1, BI2XStandingObservationV1, ed25519.PublicKey) {
	t.Helper()
	x := modeFixturePlanV3(t)
	x.Version = 4
	x.Intent.Version = 4
	x.Intent.Symbol = bi2xAtomicSymbol
	x.Intent.OrderID = OwnerModeOrderIDV3(x.Intent.Symbol, x.Intent.ReleaseRef, x.Intent.OwnerID, x.Intent.ClientID)
	x.ObservedUnix = 1700000000
	x.ExpiresUnix = 1700000003
	x.Intent.NotBeforeUnix = 1699999999
	x.Intent.ExpiresUnix = 1700000004
	var e error
	x.IntentSHA256, e = BI2XAtomicIntentDigestV1(x.Intent)
	if e != nil {
		t.Fatal(e)
	}
	h := strings.Repeat("a", 64)
	m := BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Symbol: bi2xAtomicSymbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X",
		HostRef: "fixture-host", ReleaseRef: x.Intent.ReleaseRef, ReleaseEpoch: x.Intent.ReleaseEpoch, WriterID: x.WriterID, WriterGeneration: x.WriterGeneration, CheckpointRef: x.CheckpointRef, SourceSequence: x.CheckpointSequence,
		BookSequence: x.BookSequence, SourceHeadSHA256: x.SourceHeadSHA256, BookHeadSHA256: x.BookHeadSHA256, PriceRaw: 100, OriginalTimestampMillis: 1700000000000, ReadAtMillis: 1700000000100,
		ExpiresMillis: 1700000003900, RawFrameSHA256: h, ReaderPolicySHA256: h, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: 1699999999000, ReaderLeaseEndMillis: 1700000010000, MarkSignerRef: "fixture-mark"}
	k := ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", ed25519.SeedSize)))
	b, e := BI2XAtomicMarkSignBytesV1(m)
	if e != nil {
		t.Fatal(e)
	}
	p := BI2XAtomicPlanV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Plan: x, Mark: m, MarkSHA256: ownerModeDigestV3(b), MarkSignature: ed25519.Sign(k, b)}
	o := BI2XStandingObservationV1{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, ReaderLeaseGeneration: m.ReaderLeaseGeneration, ReaderLeaseStartMillis: m.ReaderLeaseStartMillis, ReaderLeaseEndMillis: m.ReaderLeaseEndMillis, PriceRaw: m.PriceRaw, SourceTimestampMillis: m.OriginalTimestampMillis, ReadAtMillis: m.ReadAtMillis, RawFrameSHA256: m.RawFrameSHA256}
	return p, o, k.Public().(ed25519.PublicKey)
}
func bindBI2XIntent(t *testing.T, p *BI2XAtomicPlanV1) {
	t.Helper()
	d, e := BI2XAtomicIntentDigestV1(p.Plan.Intent)
	if e != nil {
		t.Fatal(e)
	}
	p.Plan.IntentSHA256 = d
}
func TestBI2XAtomicMarkedPlanV1ScopeAndModes(t *testing.T) {
	p, o, key := bi2xFixtureMarkedPlan(t)
	raw, e := EncodeBI2XAtomicPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeBI2XAtomicPlanV1(raw); e != nil {
		t.Fatal(e)
	}
	if _, e := EncodeOwnerModePlanV3(p.Plan); e == nil {
		t.Fatal("BI2X inner cannot pass stock")
	}
	if e := VerifyBI2XAtomicMarkV1(p, o, p.Mark.MarkSignerRef, p.Mark.HostRef, p.Mark.ReaderPolicySHA256, key, time.UnixMilli(1700000000200)); e != nil {
		t.Fatal("exact mark fixture", e)
	}
	if e := VerifyBI2XAtomicMarkV1(p, o, p.Mark.MarkSignerRef, p.Mark.HostRef, p.Mark.ReaderPolicySHA256, key, time.UnixMilli(p.Mark.ExpiresMillis)); e == nil {
		t.Fatal("expired exact deadline")
	}
	changed := o
	changed.PriceRaw++
	if e := VerifyBI2XAtomicMarkV1(p, changed, p.Mark.MarkSignerRef, p.Mark.HostRef, p.Mark.ReaderPolicySHA256, key, time.UnixMilli(1700000000200)); e == nil {
		t.Fatal("wrong observation")
	}
	stock := p
	stock.Plan = modeFixturePlanV3(t)
	if _, e := EncodeBI2XAtomicPlanV1(stock); e == nil {
		t.Fatal("stock cannot pass BI2X")
	}
	market, _, _ := bi2xFixtureMarkedPlan(t)
	market.Plan.Intent.OrderType = "MARKET"
	market.Plan.Intent.LimitPriceRaw = 0
	market.Plan.Intent.MarketWorstPriceRaw = 100
	bindBI2XIntent(t, &market)
	if _, e := EncodeBI2XAtomicPlanV1(market); e != nil {
		t.Fatal("capped MARKET IOC", e)
	}
	fok, _, _ := bi2xFixtureMarkedPlan(t)
	fok.Plan.Intent.TimeInForce = "FOK"
	fok.Plan.RefusalReason = "FOK_UNFILLABLE"
	fok.Plan.Reserve = nil
	fok.Plan.Fills = []OwnerModeFillV3{}
	fok.Plan.Remainder = nil
	bindBI2XIntent(t, &fok)
	if _, e := EncodeBI2XAtomicPlanV1(fok); e != nil {
		t.Fatal("exact FOK refusal", e)
	}
	rest, _, _ := bi2xFixtureMarkedPlan(t)
	rest.Plan.Intent.TimeInForce = "GTC"
	rest.Plan.Fills = []OwnerModeFillV3{}
	rest.Plan.MatchableQtyRaw = 0
	rest.Plan.BestOpposingPriceRaw = 101
	rest.Plan.Remainder = nil
	bindBI2XIntent(t, &rest)
	if _, e := EncodeBI2XAtomicPlanV1(rest); e != nil {
		t.Fatal("noncrossing GTC", e)
	}
	rest.Plan.BestOpposingPriceRaw = 100
	if _, e := EncodeBI2XAtomicPlanV1(rest); e == nil {
		t.Fatal("ordinary GTC crossing")
	}
	rest.Plan.Intent.PostOnly = true
	rest.Plan.RefusalReason = "POST_ONLY_CROSS"
	rest.Plan.Reserve = nil
	bindBI2XIntent(t, &rest)
	if _, e := EncodeBI2XAtomicPlanV1(rest); e != nil {
		t.Fatal("post only crossing durable refusal", e)
	}
}
func TestBI2XAtomicOutcomeV1OriginalReceipt(t *testing.T) {
	p, _, _ := bi2xFixtureMarkedPlan(t)
	d, e := BI2XAtomicPlanDigestV1(p)
	if e != nil {
		t.Fatal(e)
	}
	mk := func(spec *OwnerModeEffectV3, kind, evidence string, q int64) OwnerModeReceiptV3 {
		r := OwnerModeStoredReceiptV3{Version: 4, EffectID: spec.EffectID, Kind: kind, Symbol: bi2xAtomicSymbol, EvidenceID: evidence, PlanSHA256: d, CommandSHA256: spec.CommandSHA256, WriterGeneration: p.Plan.WriterGeneration, QtyRaw: q, ReceiptVersion: 1, Status: "applied"}
		raw, _ := json.Marshal(r)
		return OwnerModeReceiptV3{Effect: *spec, ReceiptBytes: raw, ReceiptSHA256: ownerModeDigestV3(raw), WriterGeneration: p.Plan.WriterGeneration, QtyRaw: q}
	}
	reserve := mk(p.Plan.Reserve, "reserve", "", p.Plan.Intent.QtyRaw)
	f := p.Plan.Fills[0]
	fill := mk(&f.Effect, "execute", f.EvidenceID, f.QtyRaw)
	remainder := mk(p.Plan.Remainder, "cancel", "", p.Plan.Intent.QtyRaw-f.QtyRaw)
	out := BI2XAtomicOutcomeV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Outcome: OwnerModeOutcomeV3{Version: 4, PlanSHA256: d, Outcome: "COMMITTED", DecisionUnix: p.Plan.ObservedUnix, WriterGeneration: p.Plan.WriterGeneration, FilledRaw: f.QtyRaw, CanceledRaw: p.Plan.Intent.QtyRaw - f.QtyRaw, Reserve: &reserve, Fills: []OwnerModeReceiptV3{fill}, Remainder: &remainder, AtomicCommitRef: "fixture-atomic-commit", DecisionEvidenceSHA256: strings.Repeat("b", 64)}}
	raw, e := EncodeBI2XAtomicOutcomeV1(out, p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeBI2XAtomicOutcomeV1(raw, p); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeOwnerModeStoredReceiptV3(fill.ReceiptBytes); e == nil {
		t.Fatal("inner BI2X receipt cannot be stock")
	}
	var r OwnerModeStoredReceiptV3
	_ = json.Unmarshal(fill.ReceiptBytes, &r)
	r.RevenueRaw = 1
	fill.ReceiptBytes, _ = json.Marshal(r)
	fill.ReceiptSHA256 = ownerModeDigestV3(fill.ReceiptBytes)
	out.Outcome.Fills[0] = fill
	if _, e := EncodeBI2XAtomicOutcomeV1(out, p); e == nil {
		t.Fatal("unapproved nonzero execution fee")
	}
}
