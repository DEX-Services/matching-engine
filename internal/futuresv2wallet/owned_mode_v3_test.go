package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Synthetic typed-wire examples only: no signed consent, native wallet,
// market, matching effect, database or actual authority is created here.
func modeFixtureHashV3(x string) string { return strings.Repeat(x, 64) }
func modeFixtureEffectV3(id string) *OwnerModeEffectV3 {
	return &OwnerModeEffectV3{EffectID: id, CommandSHA256: modeFixtureHashV3("d")}
}
func modeFixtureBindIntentV3(t *testing.T, p *OwnerModePlanV3) {
	t.Helper()
	d, e := OwnerModeIntentDigestV3(p.Intent)
	if e != nil {
		t.Fatal("invalid synthetic intent", e)
	}
	p.IntentSHA256 = d
}
func modeFixturePlanV3(t *testing.T) OwnerModePlanV3 {
	t.Helper()
	p := OwnerModePlanV3{
		Version: 3, PlanRef: "fixture-plan", ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"),
		WriterID: "fixture-writer", WriterGeneration: 7, CheckpointRef: "fixture-checkpoint", CheckpointSequence: 4,
		SourceHeadSHA256: modeFixtureHashV3("b"), BookHeadSHA256: modeFixtureHashV3("c"), BookSequence: 6,
		ObservedUnix: 100, ExpiresUnix: 120, MatchableQtyRaw: 3,
		Intent: OwnerModeIntentV3{Version: 3, Symbol: "BTC-BI2XUSD", ReleaseRef: "fixture-release", ReleaseEpoch: 9,
			OwnerID: "fixture-owner", ClientID: "fixture-client", OrderID: "fixture-order", IntentRef: "fixture-intent",
			PolicyRef: "fixture-policy", PolicySHA256: modeFixtureHashV3("a"), CustodyRef: "fixture-custody", CustodyVersion: 2,
			CustodySHA256: modeFixtureHashV3("b"), Side: "LONG", OrderType: "LIMIT", TimeInForce: "IOC", MarginMode: "ISOLATED",
			QtyRaw: 5, Leverage: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, NotBeforeUnix: 99, ExpiresUnix: 130},
		Reserve: modeFixtureEffectV3("fixture-reserve"),
		Fills: []OwnerModeFillV3{{
			MakerOrderID: "fixture-maker-order", MakerOwnerID: "fixture-maker", MakerOrderVersion: 2, MakerCustodyVersion: 3,
			MakerCustodySHA256: modeFixtureHashV3("a"), MakerPolicySHA256: modeFixtureHashV3("b"),
			MakerSide: "SHORT", MakerAvailableQtyRaw: 3, TradeID: "fixture-trade", EvidenceID: "fixture-evidence",
			EvidenceSHA256: modeFixtureHashV3("c"), Effect: *modeFixtureEffectV3("fixture-fill"), PriceRaw: 99, QtyRaw: 3,
		}},
		Remainder: modeFixtureEffectV3("fixture-remainder"),
	}
	p.Intent.OrderID = OwnerModeOrderIDV3(p.Intent.Symbol, p.Intent.ReleaseRef, p.Intent.OwnerID, p.Intent.ClientID)
	modeFixtureBindIntentV3(t, &p)
	return p
}
func modeFixtureReceiptV3(t *testing.T, p OwnerModePlanV3, spec *OwnerModeEffectV3, kind, evidence string, qty int64) *OwnerModeReceiptV3 {
	t.Helper()
	if spec == nil {
		return nil
	}
	d, e := OwnerModePlanDigestV3(p)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := EncodeOwnerModeStoredReceiptV3(OwnerModeStoredReceiptV3{Version: 3, EffectID: spec.EffectID, Kind: kind,
		Symbol: p.Intent.Symbol, EvidenceID: evidence, Status: "applied", ReceiptVersion: 1, PlanSHA256: d,
		CommandSHA256: spec.CommandSHA256, WriterGeneration: p.WriterGeneration, QtyRaw: qty})
	if e != nil {
		t.Fatal(e)
	}
	return &OwnerModeReceiptV3{Effect: *spec, ReceiptBytes: raw, ReceiptSHA256: ownerModeDigestV3(raw), QtyRaw: qty, WriterGeneration: p.WriterGeneration}
}
func modeFixtureOutcomeV3(t *testing.T, p OwnerModePlanV3) OwnerModeOutcomeV3 {
	t.Helper()
	d, e := OwnerModePlanDigestV3(p)
	if e != nil {
		t.Fatal("invalid synthetic plan", e)
	}
	o := OwnerModeOutcomeV3{Version: 3, PlanSHA256: d, DecisionUnix: p.ObservedUnix, WriterGeneration: p.WriterGeneration,
		DecisionEvidenceSHA256: modeFixtureHashV3("e"), Fills: []OwnerModeReceiptV3{}}
	if p.RefusalReason != "" {
		o.Outcome = "REFUSED"
		o.RefusalReason = p.RefusalReason
	} else {
		o.Outcome = "COMMITTED"
		o.AtomicCommitRef = "fixture-commit"
		o.Reserve = modeFixtureReceiptV3(t, p, p.Reserve, "reserve", "", p.Intent.QtyRaw)
		for _, f := range p.Fills {
			o.FilledRaw += f.QtyRaw
			o.Fills = append(o.Fills, *modeFixtureReceiptV3(t, p, &f.Effect, "execute", f.EvidenceID, f.QtyRaw))
		}
		if p.Intent.PostOnly {
			o.RestingRaw = p.Intent.QtyRaw
		} else {
			o.CanceledRaw = p.Intent.QtyRaw - o.FilledRaw
		}
		o.Remainder = modeFixtureReceiptV3(t, p, p.Remainder, "cancel", "", o.CanceledRaw)
	}
	if p.Intent.ReduceOnly {
		o.Lot = &OwnerModeLotOutcomeV3{LotID: p.Intent.LotID, VersionAfter: p.Intent.LotVersion, QtyAfterRaw: p.Intent.LotQtyRaw - o.FilledRaw, SideAfter: p.Intent.LotSide}
		if o.FilledRaw > 0 {
			o.Lot.VersionAfter++
		}
		if o.Lot.QtyAfterRaw == 0 {
			o.Lot.SideAfter = ""
		}
	}
	return o
}
func TestOwnerModeV3CanonicalWireShapes(t *testing.T) {
	for _, mode := range []string{"ioc-partial", "ioc-full", "ioc-zero", "fok-full", "fok-refusal", "post-rest", "post-cross", "market-long", "market-short", "reduce-only"} {
		t.Run(mode, func(t *testing.T) {
			p := modeFixturePlanV3(t)
			switch mode {
			case "ioc-full":
				p.Fills[0].QtyRaw = p.Intent.QtyRaw
				p.Fills[0].MakerAvailableQtyRaw = p.Intent.QtyRaw
				p.MatchableQtyRaw = p.Intent.QtyRaw
				p.Remainder = nil
			case "ioc-zero":
				p.Fills = []OwnerModeFillV3{}
				p.MatchableQtyRaw = 0
			case "fok-full":
				p.Intent.TimeInForce = "FOK"
				p.Fills[0].QtyRaw = p.Intent.QtyRaw
				p.Fills[0].MakerAvailableQtyRaw = p.Intent.QtyRaw
				p.MatchableQtyRaw = p.Intent.QtyRaw
				p.Remainder = nil
			case "fok-refusal":
				p.Intent.TimeInForce = "FOK"
				p.Fills = []OwnerModeFillV3{}
				p.RefusalReason = "FOK_UNFILLABLE"
				p.Reserve = nil
				p.Remainder = nil
			case "post-rest", "post-cross":
				p.Intent.TimeInForce = "GTC"
				p.Intent.PostOnly = true
				p.Fills = []OwnerModeFillV3{}
				p.MatchableQtyRaw = 0
				p.Remainder = nil
				p.BestOpposingPriceRaw = 101
				if mode == "post-cross" {
					p.BestOpposingPriceRaw = 100
					p.RefusalReason = "POST_ONLY_CROSS"
					p.Reserve = nil
				}
			case "market-long":
				p.Intent.OrderType = "MARKET"
				p.Intent.LimitPriceRaw = 0
				p.Intent.MarketWorstPriceRaw = 100
			case "market-short":
				p.Intent.Side = "SHORT"
				p.Intent.OrderType = "MARKET"
				p.Intent.LimitPriceRaw = 0
				p.Intent.MarketWorstPriceRaw = 95
				p.Intent.MaxPriceRaw = 105
				p.Fills[0].PriceRaw = 102
				p.Fills[0].MakerSide = "LONG"
			case "reduce-only":
				p.Intent.ReduceOnly = true
				p.Intent.LotID = "fixture-lot"
				p.Intent.LotVersion = 4
				p.Intent.LotSide = "SHORT"
				p.Intent.LotQtyRaw = 6
				p.Reserve = nil
			}
			modeFixtureBindIntentV3(t, &p)
			i, e := EncodeOwnerModeIntentV3(p.Intent)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = DecodeOwnerModeIntentV3(i); e != nil {
				t.Fatal(e)
			}
			raw, e := EncodeOwnerModePlanV3(p)
			if e != nil {
				t.Fatal(e)
			}
			decoded, e := DecodeOwnerModePlanV3(raw)
			if e != nil {
				t.Fatal(e)
			}
			again, e := EncodeOwnerModePlanV3(decoded)
			if e != nil || !bytes.Equal(raw, again) {
				t.Fatal("canonical plan changed")
			}
			o := modeFixtureOutcomeV3(t, p)
			out, e := EncodeOwnerModeOutcomeV3(o, p)
			if e != nil {
				t.Fatal(e)
			}
			got, e := DecodeOwnerModeOutcomeV3(out, p)
			if e != nil {
				t.Fatal(e)
			}
			again, e = EncodeOwnerModeOutcomeV3(got, p)
			if e != nil || !bytes.Equal(out, again) {
				t.Fatal("canonical outcome changed")
			}
		})
	}
}
func TestOwnerModeV3RejectsInconsistentPlan(t *testing.T) {
	for _, name := range []string{"wrong-intent-digest", "wrong-order-id", "missing-source", "oversized-source-digest", "self-trade", "bad-maker-version", "maker-short-qty", "skip-maker-residue", "overfill", "outside-limit", "duplicate-effect", "missing-remainder", "fok-partial", "zero-fill-open", "excess-fills", "cross-margin", "reduce-growth", "crossing-post", "market-no-bound", "sell-above-cap", "wrong-contract"} {
		t.Run(name, func(t *testing.T) {
			p := modeFixturePlanV3(t)
			switch name {
			case "wrong-intent-digest":
				p.IntentSHA256 = modeFixtureHashV3("f")
			case "wrong-order-id":
				p.Intent.OrderID = "v3-different-order-namespace"
			case "missing-source":
				p.SourceHeadSHA256 = ""
			case "oversized-source-digest":
				p.SourceHeadSHA256 = strings.Repeat("a", 65)
			case "self-trade":
				p.Fills[0].MakerOwnerID = p.Intent.OwnerID
			case "bad-maker-version":
				p.Fills[0].MakerOrderVersion = 0
			case "maker-short-qty":
				p.Fills[0].MakerAvailableQtyRaw = 2
			case "skip-maker-residue":
				p.Fills[0].MakerAvailableQtyRaw = 4
			case "overfill":
				p.Fills[0].QtyRaw = 6
				p.Fills[0].MakerAvailableQtyRaw = 6
			case "outside-limit":
				p.Fills[0].PriceRaw = 101
			case "duplicate-effect":
				p.Fills[0].Effect = *p.Reserve
			case "missing-remainder":
				p.Remainder = nil
			case "fok-partial":
				p.Intent.TimeInForce = "FOK"
				p.Remainder = nil
			case "zero-fill-open":
				p.Fills = nil
			case "excess-fills":
				p.Fills = make([]OwnerModeFillV3, 65)
			case "cross-margin":
				p.Intent.MarginMode = "CROSS"
			case "reduce-growth":
				p.Intent.ReduceOnly = true
				p.Intent.LotID = "fixture-lot"
				p.Intent.LotVersion = 1
				p.Intent.LotSide = "SHORT"
				p.Intent.LotQtyRaw = 4
				p.Reserve = nil
			case "crossing-post":
				p.Intent.PostOnly = true
				p.Intent.TimeInForce = "GTC"
				p.BestOpposingPriceRaw = 100
				p.Fills = []OwnerModeFillV3{}
				p.MatchableQtyRaw = 0
				p.Remainder = nil
			case "market-no-bound":
				p.Intent.OrderType = "MARKET"
				p.Intent.LimitPriceRaw = 0
			case "sell-above-cap":
				p.Intent.Side = "SHORT"
				p.Fills[0].MakerSide = "LONG"
				p.Fills[0].PriceRaw = 101
			case "wrong-contract":
				p.Intent.Symbol = "BI2X-BI2XUSD"
			}
			if name != "wrong-intent-digest" {
				if d, e := OwnerModeIntentDigestV3(p.Intent); e == nil {
					p.IntentSHA256 = d
				}
			}
			if _, e := EncodeOwnerModePlanV3(p); e == nil {
				t.Fatal("invalid plan accepted")
			}
		})
	}
}
func TestOwnerModeV3RejectsInconsistentOutcomeAndNoncanonicalBytes(t *testing.T) {
	p := modeFixturePlanV3(t)
	raw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{
		append([]byte(" "), raw...), append(append([]byte{}, raw...), byte('\n')),
		append([]byte(`{"version":3,`), raw[1:]...),
		append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"unknown":true}`)...),
	} {
		if _, e = DecodeOwnerModePlanV3(bad); e == nil {
			t.Fatal("noncanonical plan accepted")
		}
	}
	for _, name := range []string{"wrong-plan", "fake-atomic-ref", "missing-remainder", "wrong-filled", "resting-ioc", "wrong-receipt-evidence", "wrong-inner-command", "wrong-inner-generation", "wrong-inner-plan", "wrong-inner-qty", "wrong-receipt-hash", "oversized-receipt", "reserve-revenue", "cancel-treasury", "wrong-generation", "replayed-receipt", "unfunded-receipt", "expired-decision"} {
		t.Run(name, func(t *testing.T) {
			o := modeFixtureOutcomeV3(t, p)
			switch name {
			case "wrong-plan":
				o.PlanSHA256 = modeFixtureHashV3("f")
			case "fake-atomic-ref":
				o.AtomicCommitRef = ""
			case "missing-remainder":
				o.Remainder = nil
			case "wrong-filled":
				o.FilledRaw++
			case "resting-ioc":
				o.RestingRaw = 1
			case "wrong-receipt-evidence", "wrong-inner-command", "wrong-inner-generation", "wrong-inner-plan", "wrong-inner-qty", "replayed-receipt", "unfunded-receipt":
				var r OwnerModeStoredReceiptV3
				if e = json.Unmarshal(o.Fills[0].ReceiptBytes, &r); e != nil {
					t.Fatal(e)
				}
				if name == "wrong-receipt-evidence" {
					r.EvidenceID = "wrong-evidence"
				} else if name == "wrong-inner-command" {
					r.CommandSHA256 = modeFixtureHashV3("f")
				} else if name == "wrong-inner-generation" {
					r.WriterGeneration++
				} else if name == "wrong-inner-plan" {
					r.PlanSHA256 = modeFixtureHashV3("f")
				} else if name == "wrong-inner-qty" {
					r.QtyRaw++
				} else if name == "replayed-receipt" {
					r.Replayed = true
				} else {
					r.UnfundedRaw = 1
				}
				o.Fills[0].ReceiptBytes, _ = json.Marshal(r)
				o.Fills[0].ReceiptSHA256 = ownerModeDigestV3(o.Fills[0].ReceiptBytes)
			case "wrong-receipt-hash":
				o.Fills[0].ReceiptSHA256 = modeFixtureHashV3("f")
			case "oversized-receipt":
				o.Fills[0].ReceiptBytes = bytes.Repeat([]byte("x"), ownerModeMaxReceiptBytesV3+1)
				o.Fills[0].ReceiptSHA256 = ownerModeDigestV3(o.Fills[0].ReceiptBytes)
			case "reserve-revenue", "cancel-treasury":
				rp := o.Reserve
				if name == "cancel-treasury" {
					rp = o.Remainder
				}
				var r OwnerModeStoredReceiptV3
				if e = json.Unmarshal(rp.ReceiptBytes, &r); e != nil {
					t.Fatal(e)
				}
				if name == "reserve-revenue" {
					r.RevenueRaw = 1
				} else {
					r.TreasuryRaw = 1
				}
				rp.ReceiptBytes, _ = json.Marshal(r)
				rp.ReceiptSHA256 = ownerModeDigestV3(rp.ReceiptBytes)
			case "wrong-generation":
				o.Fills[0].WriterGeneration++
			case "expired-decision":
				o.DecisionUnix = p.ExpiresUnix
			}
			if _, e := EncodeOwnerModeOutcomeV3(o, p); e == nil {
				t.Fatal("invalid outcome accepted")
			}
		})
	}
	o := modeFixtureOutcomeV3(t, p)
	out, e := EncodeOwnerModeOutcomeV3(o, p)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = DecodeOwnerModeOutcomeV3(append([]byte(" "), out...), p); e == nil {
		t.Fatal("noncanonical outcome accepted")
	}
}
func TestOwnerModeV3NoEffectFOKAndReduceOnlyNoFlip(t *testing.T) {
	p := modeFixturePlanV3(t)
	p.Intent.TimeInForce = "FOK"
	p.RefusalReason = "FOK_UNFILLABLE"
	p.Fills = []OwnerModeFillV3{}
	p.Reserve = nil
	p.Remainder = nil
	modeFixtureBindIntentV3(t, &p)
	o := modeFixtureOutcomeV3(t, p)
	o.CanceledRaw = p.Intent.QtyRaw
	if _, e := EncodeOwnerModeOutcomeV3(o, p); e == nil {
		t.Fatal("refused FOK claimed committed cancellation")
	}
	p = modeFixturePlanV3(t)
	p.Intent.ReduceOnly = true
	p.Intent.LotID = "fixture-lot"
	p.Intent.LotVersion = 4
	p.Intent.LotSide = "SHORT"
	p.Intent.LotQtyRaw = 6
	p.Reserve = nil
	modeFixtureBindIntentV3(t, &p)
	o = modeFixtureOutcomeV3(t, p)
	o.Lot.SideAfter = "LONG"
	if _, e := EncodeOwnerModeOutcomeV3(o, p); e == nil {
		t.Fatal("reduce-only flipped lot")
	}
	o = modeFixtureOutcomeV3(t, p)
	o.Lot.QtyAfterRaw++
	if _, e := EncodeOwnerModeOutcomeV3(o, p); e == nil {
		t.Fatal("reduce-only grew lot")
	}
}
