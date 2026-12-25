package futuresv2wallet

import (
	"encoding/json"
	"testing"
)

func bi2xFeeImageFixtureV8(t *testing.T) (bi2xFeeNativeSourceV8, bi2xFeeNativeBookV8, BI2XFeeCheckpointV8) {
	t.Helper()
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, "BI2X_ONLY", "fresh-release", 2, "BI2X-BI2XUSD", 2}
	c := bi2xFeeNativeCustodyV8{"owner", "owner-custody", 2, rnTestHash("actual custody"), "1000", "12"}
	outer := rnTestHash("original outer")
	o := bi2xFeeNativeOrderV8{ID: OwnerModeOrderIDV3(scope.Symbol, scope.ReleaseRef, c.OwnerID, "client"), ReleaseRef: scope.ReleaseRef, ReleaseEpoch: scope.ReleaseEpoch, Symbol: scope.Symbol, OwnerID: c.OwnerID, ClientID: "client", Side: "LONG", PlanRef: "original-plan", PolicyRef: "policy", PolicyDigest: "\\x" + rnTestHash("policy"), TermsDigest: "\\x" + rnTestHash("terms"), OrderType: "LIMIT", TimeInForce: "GTC", LimitRaw: 10, CeilingRaw: 10, Leverage: 2, QtyRaw: 4, RemainingRaw: 4, RiskRaw: 10, PositionFeeRaw: 1, OpeningFeeRaw: 1, Version: 1, CreatedNS: 100, State: "OPEN"}
	s := bi2xFeeNativeSourceV8{bi2xFeeImageScopeV8: scope, WriterID: "writer", WriterGeneration: 2, SourceSequence: 2, Custody: []bi2xFeeNativeCustodyV8{c}, Identities: []bi2xFeeNativeIdentityV8{{o.ID, c.OwnerID, o.ClientID, outer}}, Orders: []bi2xFeeNativeOrderV8{o}, Positions: []bi2xFeeNativeLotV8{}, FeeRecipients: []bi2xFeeNativeRecipientV8{}, Clearing: []bi2xFeeNativeClearingV8{}, Effects: []bi2xFeeNativeEffectV8{{"reserve", "OWNER", outer, rnTestHash("original reserve")}}, FeePostings: []bi2xFeeNativePostingV8{}, Outcomes: []bi2xFeeNativeOutcomeHeadV8{{outer, rnTestHash("outcome")}}, Outbox: []bi2xFeeNativeOutboxV8{{outer, 1, rnTestHash("event")}}}
	b := bi2xFeeNativeBookV8{scope, []bi2xFeeNativeBookRowV8{{o, c.Revision, c.CustodySHA256}}}
	p := BI2XFeeCheckpointV8{Version: 8, Lane: scope.Lane, CustodyLane: scope.CustodyLane, ReleaseRef: scope.ReleaseRef, ReleaseEpoch: scope.ReleaseEpoch, Symbol: scope.Symbol, BookSequence: scope.BookSequence, SourceSequence: s.SourceSequence, WriterID: s.WriterID, WriterGeneration: s.WriterGeneration}
	return s, b, p
}
func bi2xFeeImageBytesV8(t *testing.T, s bi2xFeeNativeSourceV8, b bi2xFeeNativeBookV8, p BI2XFeeCheckpointV8) ([]byte, []byte, BI2XFeeCheckpointV8) {
	t.Helper()
	bb := rnTestJSON(t, b)
	p.BookSHA256 = ownerModeDigestV3(bb)
	s.BookSHA256 = p.BookSHA256
	sb := rnTestJSON(t, s)
	p.SourceSHA256 = ownerModeDigestV3(sb)
	return sb, bb, p
}
func TestBI2XFeeNativeImagesV8(t *testing.T) {
	s, b, p := bi2xFeeImageFixtureV8(t)
	sb, bb, p := bi2xFeeImageBytesV8(t, s, b, p)
	v, ok := parseBI2XFeeNativeImagesV8(sb, bb, p)
	if !ok || len(v.projection) != 1 || v.projection[0].ID != s.Orders[0].ID || v.projection[0].HeldRaw != "12" || v.projection[0].HeldRiskRaw != 10 || v.projection[0].HeldFeeRaw != 1 {
		t.Fatal("exact native three-hold resting projection refused")
	}
	check := func(label string, s bi2xFeeNativeSourceV8, b bi2xFeeNativeBookV8) {
		t.Helper()
		sb, bb, p := bi2xFeeImageBytesV8(t, s, b, p)
		if _, ok := parseBI2XFeeNativeImagesV8(sb, bb, p); ok {
			t.Fatal(label)
		}
	}
	ss, bs, _ := bi2xFeeImageFixtureV8(t)
	bs.Orders = []bi2xFeeNativeBookRowV8{}
	check("complete source open order missing from signed Book", ss, bs)
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	bs.Orders[0].Order.CreatedNS++
	check("wrong native FIFO", ss, bs)
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	ss.Custody[0].HeldRaw = "11"
	check("one atom lost opening escrow", ss, bs)
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	ss.Custody[0].TotalRaw = "9223372036854775808"
	check("one atom beyond exact native custody total", ss, bs)
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	ss.Identities[0].OuterPlanSHA256 = rnTestHash("unknown original")
	check("identity no native original", ss, bs)
	ss, bs, gapPin := bi2xFeeImageFixtureV8(t)
	ss.SourceSequence++
	ss.BookSequence++
	bs.BookSequence++
	gapPin.SourceSequence, gapPin.BookSequence = ss.SourceSequence, ss.BookSequence
	gapSource, gapBook, gapPin := bi2xFeeImageBytesV8(t, ss, bs, gapPin)
	if _, ok := parseBI2XFeeNativeImagesV8(gapSource, gapBook, gapPin); ok {
		t.Fatal("missing native decision/outbox history")
	}
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	ss.Outbox[0].DispatchNo = 2
	check("gap in native outbox", ss, bs)
	ss, bs, _ = bi2xFeeImageFixtureV8(t)
	bs.Orders[0].CustodyVersion++
	check("incorrect current maker custody revision", ss, bs)
	// Native source holds literal strings, Book order money literal bigint.
	// Reject even independently pinned alternate JSON types.
	var raw map[string]any
	if json.Unmarshal(sb, &raw) != nil {
		t.Fatal("test fixture")
	}
	raw["custodyLane"] = "STOCK_NINE"
	altered := rnTestJSON(t, raw)
	p.SourceSHA256 = ownerModeDigestV3(altered)
	if _, ok := parseBI2XFeeNativeImagesV8(altered, bb, p); ok {
		t.Fatal("cross-lane source")
	}
}
