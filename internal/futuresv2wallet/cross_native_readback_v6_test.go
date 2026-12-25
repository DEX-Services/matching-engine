package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"testing"
)

// Synthetic native-style byte objects only, not PostgreSQL JSONB digest
// reproduction or confirmation of the actual independent reader role.
func cxNativeRawV6(t *testing.T, w CrossCustodyWitnessV1) CrossNativeReadbackV6 {
	t.Helper()
	heads := []crossNativeHeadV6{}
	for _, h := range w.Sources {
		heads = append(heads, crossNativeHeadProjectionV6(h))
	}
	return CrossNativeReadbackV6{RosterBytes: cxJSON(t, map[string]any{"Version": 1, "Scope": w.Scope, "CustodySHA256": w.CustodySHA256, "CompleteRosterSHA256": w.CompleteRosterSHA256, "Revision": w.Revision, "TotalRaw": w.TotalRaw, "HeldRaw": w.HeldRaw, "Orders": w.Orders, "Lots": w.Lots, "FundingHolds": w.FundingHolds}), HeadBytes: cxJSON(t, heads)}
}
func TestCrossNativeCurrentNineReadbackV6(t *testing.T) {
	w := cxWitness(t, "STOCK_NINE", true)
	raw := cxNativeRawV6(t, w)
	signed := cxJSON(t, w)
	pin := cxPin(w, signed)
	v, e := VerifyCrossNativeCurrentReadbackV6(raw, signed, pin, "BTC-BI2XUSD", CrossNativeReservePurposeV6, crossNowTestV1)
	if e != nil {
		t.Fatal("exact native-style complete readback", e)
	}
	eq, ok := v.ReserveEquity()
	if !ok || eq.CrossEquityRaw != "51000000" {
		t.Fatal("actual signed projected equity", eq)
	}
	own, ok := v.Witness()
	if !ok || len(own.Sources) != 9 {
		t.Fatal("complete current heads")
	}
	own.Sources[0].SourceSequence++
	again, _ := v.Witness()
	if again.Sources[0].SourceSequence != w.Sources[0].SourceSequence {
		t.Fatal("immutable result changed")
	}
	for _, mode := range []string{"one atom", "missing head", "wrong head", "extra key", "duplicate key", "reordered heads"} {
		t.Run(mode, func(t *testing.T) {
			q := cxNativeRawV6(t, w)
			switch mode {
			case "one atom":
				var x map[string]any
				if json.Unmarshal(q.RosterBytes, &x) != nil {
					t.Fatal("fixture")
				}
				x["HeldRaw"] = "28999999"
				q.RosterBytes = cxJSON(t, x)
			case "missing head", "wrong head", "reordered heads":
				var rows []crossNativeHeadV6
				if json.Unmarshal(q.HeadBytes, &rows) != nil {
					t.Fatal("fixture")
				}
				if mode == "missing head" {
					rows = rows[:8]
				} else if mode == "wrong head" {
					rows[0].LeaseSHA256 = cxHash("wrong lease")
				} else {
					rows[0], rows[1] = rows[1], rows[0]
				}
				q.HeadBytes = cxJSON(t, rows)
			case "extra key":
				q.RosterBytes = append(append(bytes.Clone(q.RosterBytes[:len(q.RosterBytes)-1]), []byte(`,"Other":0`)...), '}')
			case "duplicate key":
				q.RosterBytes = append(append(bytes.Clone(q.RosterBytes[:len(q.RosterBytes)-1]), []byte(`,"Version":1`)...), '}')
			}
			if _, e := VerifyCrossNativeCurrentReadbackV6(q, signed, pin, "BTC-BI2XUSD", CrossNativeReservePurposeV6, crossNowTestV1); e == nil {
				t.Fatal("mismatching raw native proof accepted")
			}
		})
	}
	if _, e = VerifyCrossNativeCurrentReadbackV6(raw, signed, pin, "ETH-BI2XUSD", CrossNativeReservePurposeV6, crossNowTestV1); e == nil {
		t.Fatal("target without actual mark accepted")
	}
	if _, e = VerifyCrossNativeCurrentReadbackV6(raw, signed, pin, "BTC-BI2XUSD", CrossNativeCancelPurposeV6, crossNowTestV1); e == nil {
		t.Fatal("market input entered safety cancel")
	}
	release := cxHistoricalTrialV2(t, false).a
	signed = cxJSON(t, release)
	v, e = VerifyCrossNativeCurrentReadbackV6(cxNativeRawV6(t, release), signed, cxPin(release, signed), "BTC-BI2XUSD", CrossNativeHistoricalCancelPurposeV6, crossNowTestV1)
	if e != nil {
		t.Fatal("exact release-only current custody", e)
	}
	if _, ok = v.ReserveEquity(); ok {
		t.Fatal("release-only equity supplied")
	}
	bi := cxWitness(t, "BI2X_ONLY", true)
	signed = cxJSON(t, bi)
	if _, e = VerifyCrossNativeCurrentReadbackV6(cxNativeRawV6(t, bi), signed, cxPin(bi, signed), "BI2X-BI2XUSD", CrossNativeReservePurposeV6, crossNowTestV1); e == nil {
		t.Fatal("stock-nine native role accepted BI2X")
	}
}
func cxNativeTransitionV6(t *testing.T, f cxTrialV1) ([]byte, []byte, []byte, CrossNativeOriginalReadbackV6, CrossTransitionPinV1, CrossWitnessPinV1, CrossWitnessPinV1) {
	t.Helper()
	a, b, plan := cxJSON(t, f.a), cxJSON(t, f.b), cxJSON(t, f.p)
	p, o := f.p, f.p.Order
	ob, oe := int64(0), o.Version
	if p.Kind == "CANCEL" {
		ob, oe = o.Version, o.Version+1
	}
	r := CrossReserveCancelReceiptV1{p.Version, p.Scope.Lane, p.Scope.ReleaseRef, p.Scope.ReleaseEpoch, p.Scope.OwnerID, p.Scope.Asset, p.Scope.CustodyRef, p.ActionRef, ownerModeDigestV3(plan), p.Kind, p.Symbol, o.OrderID, ob, oe, f.a.Revision, f.b.Revision, f.a.CustodySHA256, f.b.CustodySHA256, f.a.TotalRaw, f.b.TotalRaw, f.a.HeldRaw, f.b.HeldRaw, o.RemainingRaw, o.RiskRaw, o.PositionFeeRaw, o.OpeningFeeRaw, 0, p.HistoricalRelease}
	orig := cxJSON(t, r)
	ap, bp := cxNativeRawV6(t, f.a), cxNativeRawV6(t, f.b)
	return plan, a, b, CrossNativeOriginalReadbackV6{orig, ap.RosterBytes, bp.RosterBytes, ap.HeadBytes, bp.HeadBytes}, CrossTransitionPinV1{ownerModeDigestV3(plan), ownerModeDigestV3(orig), p.OwnerProofSHA256, p.PolicyProofSHA256, p.FeeProofSHA256, p.Scope, f.historical}, cxPin(f.a, a), cxPin(f.b, b)
}
func TestCrossNativeOriginalPendingReadbackV6(t *testing.T) {
	for _, f := range []cxTrialV1{cxTrial(t, "STOCK_NINE", "RESERVE", true), cxTrial(t, "STOCK_NINE", "CANCEL", true), cxHistoricalTrialV2(t, true)} {
		plan, a, b, raw, p, ap, bp := cxNativeTransitionV6(t, f)
		if e := VerifyCrossNativeReserveCancelReadbackV6(plan, f.terms, a, b, raw, p, ap, bp, crossNowTestV1); e != nil {
			t.Fatal("actual original + projection", e)
		}
		raw.AfterHeads = raw.BeforeHeads
		if e := VerifyCrossNativeReserveCancelReadbackV6(plan, f.terms, a, b, raw, p, ap, bp, crossNowTestV1); e == nil {
			t.Fatal("prior source used as current")
		}
	}
	f := cxTrial(t, "STOCK_NINE", "RESERVE", false)
	f.b.Sources[0].SourceSequence++
	plan, a, b, raw, p, ap, bp := cxNativeTransitionV6(t, f)
	if e := ValidateCrossReserveCancelV1(plan, f.terms, a, b, raw.OriginalBytes, p, ap, bp, crossNowTestV1); e != nil {
		t.Fatal("fixture should satisfy existing abstract transition", e)
	}
	if e := VerifyCrossNativeReserveCancelReadbackV6(plan, f.terms, a, b, raw, p, ap, bp, crossNowTestV1); e == nil {
		t.Fatal("native must increment exactly once all-nine")
	}
	f = cxTrial(t, "STOCK_NINE", "CANCEL", false)
	plan, a, b, raw, p, ap, bp = cxNativeTransitionV6(t, f)
	if e := VerifyCrossNativeReserveCancelReadbackV6(plan, f.terms, a, b, raw, p, ap, bp, f.a.ExpiresMS); e == nil {
		t.Fatal("old original as current without fresh proof")
	}
}
