package futuresv2wallet

import (
	"encoding/json"
	"testing"
)

func TestStockFeeOrderedReviewCompleteImmutableHistoryV1(t *testing.T) {
	raw := func(v any) json.RawMessage {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	d := func(v string) string { return ownerModeDigestV3([]byte(v)) }
	r := StockFeeOrderedReviewV1{DispatchNo: 2, CurrentDispatch: 3, PreviousDispatch: 1, PreviousEventSHA256: d("prior event"), OuterPlanOriginal: []byte("selected outer original"), EventOriginal: []byte("selected event original")}
	ph, eh := ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.EventOriginal)
	prior := stockFeeOrderedEventV1{OuterPlanSHA256: d("prior outer")}
	p, c := ownerFeeRecoverySourceV5{}, ownerFeeRecoverySourceV5{}
	p.Outbox = []json.RawMessage{raw(ownerFeeImageEventV5{prior.OuterPlanSHA256, r.PreviousEventSHA256}), raw(ownerFeeImageEventV5{ph, eh})}
	c.Outbox = append(append([]json.RawMessage(nil), p.Outbox...), raw(ownerFeeImageEventV5{d("later outer"), d("later event")}))
	out := ownerFeeImageOutcomeV5{prior.OuterPlanSHA256, d("prior outcome")}
	p.Outcomes = []json.RawMessage{raw(out)}
	c.Outcomes = append([]json.RawMessage(nil), p.Outcomes...)
	effect := ownerFeeImageEffectV5{"prior-effect", "execute", "MAKER", prior.OuterPlanSHA256, d("prior receipt")}
	posting := ownerFeeImagePostingV5{EffectID: "prior-effect", Role: "MAKER", Kind: "TREASURY", OuterPlanSHA256: prior.OuterPlanSHA256, PostingSHA256: d("prior posting")}
	pv := &ownerFeeImagesV5{effects: map[string]ownerFeeImageEffectV5{effect.key(): effect}, postings: map[string]ownerFeeImagePostingV5{posting.key(): posting}}
	cv := &ownerFeeImagesV5{effects: map[string]ownerFeeImageEffectV5{effect.key(): effect}, postings: map[string]ownerFeeImagePostingV5{posting.key(): posting}}
	if !feeOrderedHistoryV1(p, c, pv, cv, r, prior) {
		t.Fatal("exact retained original prefix and all histories denied")
	}
	bad := c
	bad.Outbox = append([]json.RawMessage(nil), c.Outbox...)
	bad.Outbox[0] = raw(ownerFeeImageEventV5{prior.OuterPlanSHA256, d("alternate preceding event")})
	if feeOrderedHistoryV1(p, bad, pv, cv, r, prior) {
		t.Fatal("same selected original with prior event fork accepted")
	}
	bad = c
	bad.Outcomes = []json.RawMessage{raw(ownerFeeImageOutcomeV5{prior.OuterPlanSHA256, d("changed outcome")})}
	if feeOrderedHistoryV1(p, bad, pv, cv, r, prior) {
		t.Fatal("prior immutable outcome replacement accepted")
	}
	delete(cv.effects, effect.key())
	if feeOrderedHistoryV1(p, c, pv, cv, r, prior) {
		t.Fatal("missing prior effect accepted")
	}
	cv.effects[effect.key()] = effect
	delete(cv.postings, posting.key())
	if feeOrderedHistoryV1(p, c, pv, cv, r, prior) {
		t.Fatal("missing prior posting accepted")
	}
	if !feeOrderedConsumeFactsV1([][]byte{[]byte("{\"a\": 1}")}, []json.RawMessage{json.RawMessage("{\"a\":1}")}) || feeOrderedConsumeFactsV1([][]byte{[]byte("{\"a\":1,\"a\":1}")}, []json.RawMessage{json.RawMessage("{\"a\":1}")}) {
		t.Fatal("exact semantic fact/duplicate behavior")
	}
}

func TestStockFeeOrderedReviewOpenPostingFactAndDecisionHorizonV1(t *testing.T) {
	raw := func(v any) json.RawMessage {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	d := func(v string) string { return ownerModeDigestV3([]byte(v)) }
	p := OwnerFeeRecipientPostingV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: d("outer"), EffectID: "actual-paid-effect", Role: "MAKER", Kind: "TREASURY", RecipientID: "treasury", CustodyRef: "treasury-custody", ApprovalRef: "recipient-approval", ApprovalSHA256: d("approval"), CustodyVersionBefore: 3, CustodyVersionAfter: 4, CustodySHA256Before: d("before"), CustodySHA256After: d("after"), CreditedBeforeRaw: "5", CreditedAfterRaw: "7", CreditRaw: 2}
	original := raw(p)
	oh := ownerModeDigestV3(original)
	before := map[string]any{"recipient": OwnerFeeRecipientV1{p.RecipientID, p.CustodyRef, p.CustodyVersionBefore, p.CustodySHA256Before, p.ApprovalRef, p.ApprovalSHA256}, "creditedRaw": p.CreditedBeforeRaw}
	after := map[string]any{"recipient": OwnerFeeRecipientV1{p.RecipientID, p.CustodyRef, p.CustodyVersionAfter, p.CustodySHA256After, p.ApprovalRef, p.ApprovalSHA256}, "creditedRaw": p.CreditedAfterRaw}
	fdoc := map[string]any{"originalSha256": oh, "recipientBefore": before, "recipientAfter": after}
	fact := raw(fdoc)
	f := stockFeeOrderedOpenFactV1{p.EffectID, p.Role, p.Kind, oh, ownerModeDigestV3(fact), fact}
	po := stockFeeOrderedOriginalV1{p.EffectID, p.Kind, p.Role, oh, original}
	summary := raw(map[string]string{"originalSha256": oh})
	if !feeOrderedOpenPostingFactsV1([]stockFeeOrderedOpenFactV1{f}, []stockFeeOrderedOriginalV1{po}, []json.RawMessage{summary}) {
		t.Fatal("actual paid original full fact and digest-only summary refused")
	}
	wrong := raw(map[string]string{"originalSha256": d("different original")})
	if feeOrderedOpenPostingFactsV1([]stockFeeOrderedOpenFactV1{f}, []stockFeeOrderedOriginalV1{po}, []json.RawMessage{wrong}) {
		t.Fatal("different original digest summary accepted")
	}
	after["creditedRaw"] = "8"
	bad := f
	bad.FactBytes = raw(fdoc)
	bad.FactSHA256 = ownerModeDigestV3(bad.FactBytes)
	if feeOrderedOpenPostingFactsV1([]stockFeeOrderedOpenFactV1{bad}, []stockFeeOrderedOriginalV1{po}, []json.RawMessage{summary}) {
		t.Fatal("one-atom changed fact accepted despite recomputed fact digest")
	}
	actualDecision := raw(map[string]any{"decisionUnix": 105})
	if !feeOrderedDecisionHorizonV1(actualDecision, 105) || !feeOrderedDecisionHorizonV1(actualDecision, 106) || feeOrderedDecisionHorizonV1(actualDecision, 104) || feeOrderedDecisionHorizonV1(raw(map[string]any{"decisionUnix": 0}), 106) {
		t.Fatal("current signed checkpoint observation horizon must cover actual original decision")
	}
}
