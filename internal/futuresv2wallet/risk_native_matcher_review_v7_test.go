package futuresv2wallet

import "testing"

func TestRiskNativeMatcherReviewActualOnlyV7(t *testing.T) {
	f := rnTrial(t)
	entries, pin := f.inputs(t, 2)
	rank := *f.ranks[2]
	raw := rnTestJSON(t, rank)
	debtor := rnTestJSON(t, f.facts[2].Debtor.Before)
	proof := RiskNativeProposalPinV1{Scope: f.start.Scope, OriginalRankSHA256: ownerModeDigestV3(raw), IndependentRankProofSHA256: rnTestHash("actual independent current rank signature proof"), VerifiedRankSourceProofSHA256: rank.RankSourceProofSHA256, CurrentCheckpointProofSHA256: rnTestHash("actual current signed checkpoint"), CurrentDebtorSHA256: ownerModeDigestV3(debtor), CurrentDebtorProofSHA256: rnTestHash("actual current debtor native row"), CurrentLedgerProofSHA256: pin.CurrentIndependentLedgerProofSHA256, DecisionMS: f.receipts[2].DecisionMS}
	actual, p, e := ReviewRiskNativeMatcherProposalV7(f.startRaw, entries, pin, raw, debtor, proof, "ADL", proof.DecisionMS)
	before, ok := actual.Incident()
	d, u, valid := actual.ActualDeficit()
	if e != nil || !ok || !valid || before.RemainingQtyRaw != 3 || d != "350" || u == "" || p.QuantityRaw != 2 || p.SelectedLotID != "eligible-lot" {
		t.Fatal("verified original projection and prospective cursor", e)
	}
	if len(before.Consumed) != 0 || len(before.Losses) != 2 {
		t.Fatal("proposal counted as actual receipt")
	}
	// Actual immutable projection is returned as an owned copy.
	before.Starts[0].QtyRaw = 999
	again, q, e := ReviewRiskNativeMatcherProposalV7(f.startRaw, entries, pin, raw, debtor, proof, "ADL", proof.DecisionMS)
	same, _ := again.Incident()
	if e != nil || q != p || same.Starts[0].QtyRaw == 999 || same.RemainingQtyRaw != 3 {
		t.Fatal("prospective request advanced ledger")
	}
	// A real next receipt is the only way the remaining qty advances.
	more, nextPin := f.inputs(t, 3)
	committed, e := VerifyRiskNativeMatcherActualV7(f.startRaw, more, nextPin)
	after, ok := committed.Incident()
	if e != nil || !ok || after.RemainingQtyRaw != 1 || len(after.Consumed) != 1 || after.Consumed[0].QtyRaw != 2 {
		t.Fatal("actual receipt not applied", e)
	}
	if _, _, e = ReviewRiskNativeMatcherProposalV7(f.startRaw, entries, pin, raw, debtor, proof, "ADL", rank.Head.ExpiresMS); e == nil {
		t.Fatal("historic rank became live proposal")
	}
	rank.ExecutionCursor = nil
	bad := rnTestJSON(t, rank)
	proof.OriginalRankSHA256 = ownerModeDigestV3(bad)
	held, denied, e := ReviewRiskNativeMatcherProposalV7(f.startRaw, entries, pin, bad, debtor, proof, "ADL", proof.DecisionMS)
	h, ok := held.Incident()
	if e == nil || denied.Kind != "" || !ok || h.RemainingQtyRaw != 3 || len(h.Consumed) != 0 {
		t.Fatal("missing price proof mutated actual ledger")
	}
}
