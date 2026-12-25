package futuresv2wallet

import (
	"encoding/json"
	"testing"
)

func feeExitTermsFixtureV1(p AtomicV3ExitPlan, l AtomicV3ExitLeg) OwnerFeeTermsV1 {
	h := modeFixtureHashV3("a")
	return OwnerFeeTermsV1{Version: 1, Lane: OwnerFeeLaneV1, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, OwnerID: l.OwnerID, PolicyRef: l.PolicyRef, PolicySHA256: l.PolicySHA256,
		ConfigurationRef: "fee-config", ConfigurationSHA256: h, GlobalMakerRateRaw8: 45000, GlobalTakerRateRaw8: 90000, AccountClass: "NORMAL", AccountClassRef: "class", AccountClassSHA256: h, DiscountRaw8: 50000000, DiscountRef: "discount", DiscountSHA256: h,
		ReferralRef: "no-referral", ReferralSHA256: h, Treasury: OwnerFeeRecipientV1{RecipientID: "treasury", CustodyRef: "treasury-custody", CustodyVersion: 1, CustodySHA256: h, ApprovalRef: "approval", ApprovalSHA256: h}, ObservedUnix: 99, ExpiresUnix: 130}
}
func TestFeeExitV1PartialFinalAndOneAtom(t *testing.T) {
	for _, kind := range []string{"WHOLE_PAIRED_CLOSE", "PARTIAL_PAIRED_CLOSE", "FINAL_AFTER_TWO_PARTIALS"} {
		f := newExitRecoveryFixtureV3(t, kind)
		i, e := DecodeAtomicV3ExitPlan(f.plan)
		if e != nil {
			t.Fatal(e)
		}
		a, b := feeExitTermsFixtureV1(i, i.First), feeExitTermsFixtureV1(i, *i.Second)
		fa, sa, ok := ComputeOwnerFeeExitAllocationsV1(i, a, b)
		if !ok || fa.Role != "MAKER" || sa.Role != "TAKER" {
			t.Fatal(kind, fa, sa)
		}
		if kind == "PARTIAL_PAIRED_CLOSE" && (fa.EntryNotionalRaw != 100000000 || fa.RiskReleasedRaw != 10000000 || fa.PositionFeeReleasedRaw != 2000000) {
			t.Fatal("partial residual math", fa)
		}
		if kind == "FINAL_AFTER_TWO_PARTIALS" && (fa.EntryNotionalRaw != 100000001 || fa.RiskReleasedRaw != 10000001 || fa.PositionFeeReleasedRaw != 2000001) {
			t.Fatal("final exact carry", fa)
		}
		ab, e := EncodeOwnerFeeTermsV1(a)
		if e != nil {
			t.Fatal(e)
		}
		bb, e := EncodeOwnerFeeTermsV1(b)
		if e != nil {
			t.Fatal(e)
		}
		p := OwnerFeeExitPlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), FirstTerms: ab, FirstTermsSHA256: ownerModeDigestV3(ab), SecondTerms: bb, SecondTermsSHA256: ownerModeDigestV3(bb), FirstAllocation: &fa, SecondAllocation: &sa}
		raw, e := EncodeOwnerFeeExitPlanV1(p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = DecodeOwnerFeeExitPlanV1(raw); e != nil {
			t.Fatal(e)
		}
		p.SecondAllocation.Fee.TreasuryRaw++
		if p.Validate() {
			t.Fatal("one atom minted treasury")
		}
	}
	a := OwnerFeeExitAllocationV1{RiskReleasedRaw: 10000000, PositionFeeReleasedRaw: 49499, PnLRaw: -10000000, Fee: OwnerFeeAllocationV1{FeeRaw: 49500}}
	if _, _, ok := OwnerFeeExitPostingV1("11049499", "11049499", a); ok {
		t.Fatal("borrowed unrelated held one atom")
	}
	a.PositionFeeReleasedRaw++
	if total, held, ok := OwnerFeeExitPostingV1("11049500", "11049500", a); !ok || total != "1000000" || held != "1000000" {
		t.Fatal(total, held, ok)
	}
	a.PnLRaw--
	if _, _, ok := OwnerFeeExitPostingV1("11049500", "11049500", a); ok {
		t.Fatal("loss beyond isolated principal")
	}
}
func TestFeeExitV1CancelReleasesOnlyThreeRecordedComponents(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "CANCEL")
	i, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	p := OwnerFeeExitPlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), CancelOriginalTermsSHA256: modeFixtureHashV3("b"), CancelOpeningFeeRaw: 1000}
	if _, e = EncodeOwnerFeeExitPlanV1(p); e != nil {
		t.Fatal(e)
	}
	// All unrelated locked atoms must stay locked; no fee or price required.
	if total, held, ok := OwnerFeeExitCancelPostingV1("50000000", "37001002", i.First, p.CancelOpeningFeeRaw); !ok || total != "50000000" || held != "1000000" {
		t.Fatal(total, held, ok)
	}
	if _, _, ok := OwnerFeeExitCancelPostingV1("50000000", "36001001", i.First, p.CancelOpeningFeeRaw); ok {
		t.Fatal("one atom missing order hold")
	}
	p.FirstTerms = []byte{}
	if p.Validate() {
		t.Fatal("cancel must have no closing fee terms")
	}
}

func TestFeeExitOriginalCancelReceiptV1(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "CANCEL")
	i, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	p := OwnerFeeExitPlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), CancelOriginalTermsSHA256: modeFixtureHashV3("b"), CancelOpeningFeeRaw: 1000}
	raw, e := EncodeOwnerFeeExitPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	total, held, ok := OwnerFeeExitCancelPostingV1("50000000", "37001002", i.First, p.CancelOpeningFeeRaw)
	if !ok {
		t.Fatal("fixture")
	}
	leg := OwnerFeeExitLegReceiptV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: ownerModeDigestV3(raw), ActionRef: i.ActionRef, EffectID: i.EffectID, OwnerID: i.First.OwnerID, OrderID: i.First.OrderID, Role: "CANCEL", TermsSHA256: p.CancelOriginalTermsSHA256, QtyRaw: i.First.QtyRaw, RiskReleasedRaw: i.First.RiskRaw, PositionFeeReleasedRaw: i.First.FeeRaw, OpeningFeeReleasedRaw: p.CancelOpeningFeeRaw, CustodyRef: i.First.CustodyRef, CustodyVersionBefore: i.First.CustodyVersion, CustodyVersionAfter: i.First.CustodyVersion + 1, CustodySHA256Before: i.First.CustodySHA256, CustodySHA256After: modeFixtureHashV3("9"), TotalBeforeRaw: "50000000", TotalAfterRaw: total, HeldBeforeRaw: "37001002", HeldAfterRaw: held}
	lb, _ := json.Marshal(leg)
	r := OwnerFeeExitReceiptV1{Version: 1, Lane: OwnerFeeLaneV1, Kind: i.Kind, ActionRef: i.ActionRef, EffectID: i.EffectID, OuterPlanSHA256: ownerModeDigestV3(raw), InnerPlanSHA256: p.InnerExitPlanSHA256, Status: "COMMITTED", WriterGeneration: i.WriterGeneration, DecisionUnix: i.ObservedUnix, QtyRaw: i.First.QtyRaw, CanceledOrderID: i.First.OrderID, CanceledVersion: i.First.Version + 1, CancelHeldReleased: i.First.RiskRaw + i.First.FeeRaw + p.CancelOpeningFeeRaw, Legs: []OwnerFeeOriginalV1{{lb, ownerModeDigestV3(lb)}}, Postings: []OwnerFeeOriginalV1{}}
	original, _ := json.Marshal(r)
	if _, e := DecodeOwnerFeeExitReceiptV1(original, raw, nil); e != nil {
		t.Fatal(e)
	}
	leg.HeldAfterRaw = "999999"
	lb, _ = json.Marshal(leg)
	r.Legs[0] = OwnerFeeOriginalV1{lb, ownerModeDigestV3(lb)}
	bad, _ := json.Marshal(r)
	if _, e := DecodeOwnerFeeExitReceiptV1(bad, raw, nil); e == nil {
		t.Fatal("unrelated one atom release accepted")
	}
}
