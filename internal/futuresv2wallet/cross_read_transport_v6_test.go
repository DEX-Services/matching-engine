package futuresv2wallet

import "testing"

func TestCrossV6UnsignedProtectedReadScope(t *testing.T) {
	w := cxWitness(t, "STOCK_NINE", true)
	target := "BTC-BI2XUSD"
	s := CrossV6ReadScope{ReleaseRef: w.Scope.ReleaseRef, ReleaseEpoch: w.Scope.ReleaseEpoch, Symbol: target, OwnerID: w.Scope.OwnerID, CustodyRef: w.Scope.CustodyRef}
	var h CrossSymbolHeadV1
	for _, x := range w.Sources {
		if x.Symbol == target {
			h = x
		}
	}
	r := cxNativeRawV6(t, w)
	raw := CrossV6CurrentReadReply{r.RosterBytes, r.HeadBytes}
	if !ValidateCrossV6CurrentReadScope(raw, s, h.WriterID, h.LeaseSHA256, h.WriterGeneration) {
		t.Fatal("exact native current read denied")
	}
	q := s
	q.OwnerID = "different-owner"
	if ValidateCrossV6CurrentReadScope(raw, q, h.WriterID, h.LeaseSHA256, h.WriterGeneration) {
		t.Fatal("other owner data")
	}
	if ValidateCrossV6CurrentReadScope(raw, s, h.WriterID, cxHash("wrong"), h.WriterGeneration) {
		t.Fatal("wrong current lease")
	}
	for _, f := range []cxTrialV1{cxTrial(t, "STOCK_NINE", "RESERVE", true), cxTrial(t, "STOCK_NINE", "CANCEL", true), cxHistoricalTrialV2(t, true)} {
		_, _, _, o, p, _, _ := cxNativeTransitionV6(t, f)
		s = CrossV6ReadScope{ReleaseRef: f.p.Scope.ReleaseRef, ReleaseEpoch: f.p.Scope.ReleaseEpoch, Symbol: f.p.Symbol, OwnerID: f.p.Scope.OwnerID, CustodyRef: f.p.Scope.CustodyRef}
		v := CrossV6OriginalReadReply{o.OriginalBytes, o.BeforeRoster, o.AfterRoster, o.BeforeHeads, o.AfterHeads}
		if !ValidateCrossV6OriginalReadScope(v, s, f.p.ActionRef, p.PlanSHA256) {
			t.Fatal("exact original scope")
		}
		if ValidateCrossV6OriginalReadScope(v, s, "other-action", p.PlanSHA256) || ValidateCrossV6OriginalReadScope(v, s, f.p.ActionRef, cxHash("wrong plan")) {
			t.Fatal("unknown original allowed")
		}
		v.AfterRoster = v.BeforeRoster
		if ValidateCrossV6OriginalReadScope(v, s, f.p.ActionRef, p.PlanSHA256) {
			t.Fatal("wrong custody revision accepted")
		}
	}
}
