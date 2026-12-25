package futuresv2wallet

import (
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

func v8RawTest(t *testing.T, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func v8OriginalTest(t *testing.T, v any) OwnerFeeOriginalV1 {
	b := v8RawTest(t, v)
	return OwnerFeeOriginalV1{b, ownerModeDigestV3(b)}
}
func v8ResultTest(p bi2xFeePlanContextV1, outer []byte, ref, kind string, qty, filled, canceled, resting int64, refusal string) BI2XFeeNativeOutcomeV8 {
	disp := "COMMITTED"
	if refusal != "" {
		disp = "REFUSED"
	}
	return BI2XFeeNativeOutcomeV8{8, BI2XFeeLaneV1, ownerModeDigestV3(outer), p.innerSHA, ref, kind, disp, refusal, qty, filled, canceled, resting, p.observed, p.release, p.epoch, p.symbol, p.writer, p.generation, p.sourceSeq + 1, p.bookSeq + 1, []BI2XFeeNativeLegOriginalV8{}, []BI2XFeeNativePostingOriginalV8{}, nil}
}
func v8LegMapTest(e v8ExpectLeg, outer string, b, a int64, d1, d2, tot1, tot2, held1, held2 string) map[string]any {
	return map[string]any{"version": 8, "lane": BI2XFeeLaneV1, "outerPlanSha256": outer, "effectId": e.effect, "role": e.role, "kind": e.kind, "ownerId": e.owner, "orderId": e.order, "termsSha256": e.terms, "qtyRaw": e.qty, "custodyVersionBefore": b, "custodyVersionAfter": a, "custodySha256Before": d1, "custodySha256After": d2, "totalBeforeRaw": tot1, "totalAfterRaw": tot2, "heldBeforeRaw": held1, "heldAfterRaw": held2, "feeRaw": e.fee.FeeRaw, "referralRaw": e.fee.ReferralRaw, "treasuryRaw": e.fee.TreasuryRaw}
}
func TestBI2XFeeNativeOutcomeV8ExactCancelAndRefusal(t *testing.T) {
	f := newBI2XExitRecoveryFixtureV1(t, "CANCEL")
	m, e := DecodeBI2XAtomicExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	p := AtomicV3ExitPlan(m.Plan)
	fee := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), CancelOriginalTermsSHA256: modeFixtureHashV3("a"), CancelOpeningFeeRaw: 1000}
	outer, e := EncodeBI2XFeeExitPlanV1(fee)
	if e != nil {
		t.Fatal(e)
	}
	ctx := bi2xFeePlanContextV1{purpose: "CANCEL", innerSHA: fee.InnerExitPlanSHA256, release: p.ReleaseRef, symbol: p.Symbol, writer: p.WriterID, checkpoint: p.CheckpointRef, sourceHash: p.SourceSHA256, bookHash: p.BookSHA256, epoch: p.ReleaseEpoch, generation: p.WriterGeneration, sourceSeq: p.SourceSequence, bookSeq: p.BookSequence, observed: p.ObservedUnix, expires: p.ExpiresUnix}
	z := v8ResultTest(ctx, outer, p.ActionRef, "CANCEL", p.First.QtyRaw, 0, p.First.QtyRaw, 0, "")
	b := v8NativeOrder{ID: p.First.OrderID, Release: p.ReleaseRef, Epoch: p.ReleaseEpoch, Symbol: p.Symbol, Owner: p.First.OwnerID, Client: "long", Side: p.First.Side, Plan: "original-order-plan", Policy: p.First.PolicyRef, PolicyDigest: "\\x" + p.First.PolicySHA256, TermsDigest: "\\x" + fee.CancelOriginalTermsSHA256, Type: "LIMIT", TIF: "GTC", Limit: 10000000000, Ceiling: 10000000000, Leverage: 10, Qty: p.First.QtyRaw + 100000000, Filled: 100000000, Remaining: p.First.QtyRaw, Risk: p.First.RiskRaw, PositionFee: p.First.FeeRaw, OpeningFee: fee.CancelOpeningFeeRaw, Version: p.First.Version, Created: 1, State: "OPEN"}
	a := b
	a.Remaining = 0
	a.Canceled = b.Remaining
	a.Risk = 0
	a.PositionFee = 0
	a.OpeningFee = 0
	a.Version++
	a.State = "CANCELED"
	leg := v8ExpectLeg{effect: p.EffectID, role: "OWNER", kind: "CANCEL", owner: p.First.OwnerID, order: p.First.OrderID, terms: fee.CancelOriginalTermsSHA256, qty: p.First.QtyRaw}
	body := v8LegMapTest(leg, z.OuterPlanSHA256, p.First.CustodyVersion, p.First.CustodyVersion+1, p.First.CustodySHA256, modeFixtureHashV3("b"), "100000000", "100000000", "46001002", "10000000")
	body["beforeOrder"] = b
	body["afterOrder"] = a
	z.Receipts = []BI2XFeeNativeLegOriginalV8{{leg.effect, leg.role, v8OriginalTest(t, body)}}
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), outer, "CANCEL"); e != nil {
		t.Fatal("actual exact cancel fixture", e)
	}
	body["heldAfterRaw"] = "9999999"
	z.Receipts[0].OwnerFeeOriginalV1 = v8OriginalTest(t, body)
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), outer, "CANCEL"); e == nil {
		t.Fatal("one atom unrelated release")
	}
	body["heldAfterRaw"] = "10000000"
	b.Side = "SHORT"
	a.Side = "SHORT"
	b.Policy = "unrelated"
	a.Policy = "unrelated"
	body["beforeOrder"] = b
	body["afterOrder"] = a
	z.Receipts[0].OwnerFeeOriginalV1 = v8OriginalTest(t, body)
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), outer, "CANCEL"); e == nil {
		t.Fatal("exact signed cancel side/policy mismatch")
	}
	plan, _, _ := bi2xFixtureMarkedPlan(t)
	plan.Plan.Intent.TimeInForce = "FOK"
	plan.Plan.RefusalReason = "FOK_UNFILLABLE"
	plan.Plan.Reserve = nil
	plan.Plan.Remainder = nil
	plan.Plan.Fills = []OwnerModeFillV3{}
	bindBI2XIntent(t, &plan)
	inner, e := EncodeBI2XAtomicPlanV1(plan)
	if e != nil {
		t.Fatal(e)
	}
	term := bi2xFeeFixtureTerms(t, plan.Plan, plan.Plan.Intent.OwnerID, plan.Plan.Intent.PolicyRef, plan.Plan.Intent.PolicySHA256)
	tb, e := EncodeBI2XFeeTermsV1(term)
	if e != nil {
		t.Fatal(e)
	}
	op := BI2XFeeOpeningPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tb, TakerTermsSHA256: ownerModeDigestV3(tb), Fills: []OwnerFeeFillV1{}}
	raw, e := EncodeBI2XFeeOpeningPlanV1(op)
	if e != nil {
		t.Fatal(e)
	}
	cx, ok := bi2xFeeContextV1(raw, "OPEN")
	if !ok {
		t.Fatal("scope")
	}
	no := v8ResultTest(cx, raw, plan.Plan.PlanRef, "OPEN", plan.Plan.Intent.QtyRaw, 0, 0, 0, plan.Plan.RefusalReason)
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, no), raw, "OPEN"); e != nil {
		t.Fatal("actual no-effect FOK fixture", e)
	}
	no.Receipts = z.Receipts
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, no), raw, "OPEN"); e == nil {
		t.Fatal("refusal has effect")
	}
}
func TestBI2XFeeNativeOutcomeV8OpeningConservationAndPostingChain(t *testing.T) {
	m, _, _ := bi2xFixtureMarkedPlan(t)
	p := &m.Plan
	p.Intent.QtyRaw = 200000000
	p.Intent.LimitPriceRaw = 10000000000
	p.Intent.MaxPriceRaw = 10000000000
	p.MatchableQtyRaw = 100000000
	p.Fills[0].MakerAvailableQtyRaw = 100000000
	p.Fills[0].QtyRaw = 100000000
	p.Fills[0].PriceRaw = 10000000000
	p.Fills[0].MakerOrderID = OwnerModeOrderIDV3(p.Intent.Symbol, p.Intent.ReleaseRef, p.Fills[0].MakerOwnerID, "maker-client")
	bindBI2XIntent(t, &m)
	inner, e := EncodeBI2XAtomicPlanV1(m)
	if e != nil {
		t.Fatal(e)
	}
	taker := bi2xFeeFixtureTerms(t, *p, p.Intent.OwnerID, p.Intent.PolicyRef, p.Intent.PolicySHA256)
	maker := bi2xFeeFixtureTerms(t, *p, p.Fills[0].MakerOwnerID, "maker-policy", p.Fills[0].MakerPolicySHA256)
	tb, e := EncodeBI2XFeeTermsV1(taker)
	if e != nil {
		t.Fatal(e)
	}
	mb, e := EncodeBI2XFeeTermsV1(maker)
	if e != nil {
		t.Fatal(e)
	}
	rr, _ := taker.OpeningFeeReserve(p.Intent.QtyRaw, p.Intent.MaxPriceRaw)
	ma, _ := maker.Allocation("MAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	ta, _ := taker.Allocation("TAKER", p.Fills[0].QtyRaw, p.Fills[0].PriceRaw)
	tr, _ := taker.OpeningFeeReserve(100000000, p.Intent.MaxPriceRaw)
	mr, _ := maker.OpeningFeeReserve(100000000, p.Intent.MaxPriceRaw)
	fee := BI2XFeeOpeningPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tb, TakerTermsSHA256: ownerModeDigestV3(tb), OpeningFeeReserveRaw: rr, Fills: []OwnerFeeFillV1{{p.Fills[0].Effect.EffectID, mb, ownerModeDigestV3(mb), ma, ta}}}
	raw, e := EncodeBI2XFeeOpeningPlanV1(fee)
	if e != nil {
		t.Fatal(e)
	}
	c, ok := bi2xFeeContextV1(raw, "OPEN")
	if !ok {
		t.Fatal("scope")
	}
	z := v8ResultTest(c, raw, p.PlanRef, "OPEN", 200000000, 100000000, 100000000, 0, "")
	es := []v8ExpectLeg{{effect: p.Reserve.EffectID, role: "OWNER", kind: "RESERVE", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: 200000000}, {effect: p.Fills[0].Effect.EffectID, role: "MAKER", kind: "OPEN_FILL", owner: p.Fills[0].MakerOwnerID, order: p.Fills[0].MakerOrderID, terms: fee.Fills[0].MakerTermsSHA256, qty: 100000000, price: 10000000000, fee: ma}, {effect: p.Fills[0].Effect.EffectID, role: "TAKER", kind: "OPEN_FILL", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: 100000000, price: 10000000000, fee: ta}, {effect: p.Remainder.EffectID, role: "OWNER", kind: "CANCEL", owner: p.Intent.OwnerID, order: p.Intent.OrderID, terms: fee.TakerTermsSHA256, qty: 100000000}}
	t0 := v8NativeOrder{ID: p.Intent.OrderID, Release: p.Intent.ReleaseRef, Epoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, Owner: p.Intent.OwnerID, Client: p.Intent.ClientID, Side: p.Intent.Side, Plan: p.PlanRef, Policy: p.Intent.PolicyRef, PolicyDigest: "\\x" + p.Intent.PolicySHA256, TermsDigest: "\\x" + fee.TakerTermsSHA256, Type: "LIMIT", TIF: "IOC", Limit: p.Intent.LimitPriceRaw, Ceiling: p.Intent.MaxPriceRaw, Leverage: p.Intent.Leverage, Qty: 200000000, Remaining: 200000000, Risk: 20000000, PositionFee: 4000000, OpeningFee: rr, Version: 1, Created: 2, State: "OPEN"}
	t1 := t0
	t1.Filled = 100000000
	t1.Remaining = 100000000
	t1.Risk = 10000000
	t1.PositionFee = 2000000
	t1.OpeningFee = tr
	t1.Version++
	t2 := t1
	t2.Remaining = 0
	t2.Canceled = 100000000
	t2.Risk = 0
	t2.PositionFee = 0
	t2.OpeningFee = 0
	t2.Version++
	t2.State = "CANCELED"
	m0 := v8NativeOrder{ID: p.Fills[0].MakerOrderID, Release: p.Intent.ReleaseRef, Epoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, Owner: p.Fills[0].MakerOwnerID, Client: "maker-client", Side: "SHORT", Plan: "prior-maker-plan", Policy: "maker-policy", PolicyDigest: "\\x" + p.Fills[0].MakerPolicySHA256, TermsDigest: "\\x" + fee.Fills[0].MakerTermsSHA256, Type: "LIMIT", TIF: "GTC", Limit: 10000000000, Ceiling: 10000000000, Leverage: 10, Qty: 100000000, Remaining: 100000000, Risk: 10000000, PositionFee: 2000000, OpeningFee: mr, Version: p.Fills[0].MakerOrderVersion, Created: 1, State: "OPEN"}
	m1 := m0
	m1.Filled = 100000000
	m1.Remaining = 0
	m1.Risk = 0
	m1.PositionFee = 0
	m1.OpeningFee = 0
	m1.Version++
	m1.State = "FILLED"
	digest := func(x string) string { return ownerModeDigestV3([]byte(x)) }
	it := p.Intent.CustodyVersion
	im := p.Fills[0].MakerCustodyVersion
	st := func(n int64) string { return strconv.FormatInt(n, 10) }
	body := []map[string]any{v8LegMapTest(es[0], z.OuterPlanSHA256, it, it+1, p.Intent.CustodySHA256, digest("t0"), "100000000", "100000000", "0", st(24000000+rr)), v8LegMapTest(es[1], z.OuterPlanSHA256, im, im+1, p.Fills[0].MakerCustodySHA256, digest("m1"), "100000000", st(100000000-ma.FeeRaw), st(12000000+mr), "12000000"), v8LegMapTest(es[2], z.OuterPlanSHA256, it+1, it+2, digest("t0"), digest("t1"), "100000000", st(100000000-ta.FeeRaw), st(24000000+rr), st(24000000+tr)), v8LegMapTest(es[3], z.OuterPlanSHA256, it+2, it+3, digest("t1"), digest("t2"), st(100000000-ta.FeeRaw), st(100000000-ta.FeeRaw), st(24000000+tr), "12000000")}
	body[0]["beforeOrder"] = nil
	body[0]["afterOrder"] = t0
	body[1]["beforeOrder"] = m0
	body[1]["afterOrder"] = m1
	body[2]["beforeOrder"] = t0
	body[2]["afterOrder"] = t1
	body[3]["beforeOrder"] = t1
	body[3]["afterOrder"] = t2
	for i := 1; i <= 2; i++ {
		before := m0
		if i == 2 {
			before = t0
		}
		l := v8NativeLot{ID: p.Fills[0].TradeID + ":" + before.Side, Order: before.ID, Effect: es[i].effect, Release: c.release, Epoch: c.epoch, Symbol: c.symbol, Owner: before.Owner, Side: before.Side, Qty: 100000000, Entry: 100000000, Risk: 10000000, PositionFee: 2000000, Version: 1}
		body[i]["lot"] = l
		body[i]["priceRaw"] = es[i].price
		body[i]["notionalRaw"] = es[i].fee.NotionalRaw
		body[i]["effectiveRateRaw8"] = es[i].fee.EffectiveRateRaw8
	}
	for i, x := range es {
		z.Receipts = append(z.Receipts, BI2XFeeNativeLegOriginalV8{x.effect, x.role, v8OriginalTest(t, body[i])})
	}
	sort.Slice(z.Receipts, func(i, j int) bool {
		a, b := z.Receipts[i], z.Receipts[j]
		return a.EffectID+"\x00"+a.Role < b.EffectID+"\x00"+b.Role
	})
	heads := map[string]v8RecipientTail{}
	for i, term := range []BI2XFeeTermsV1{maker, taker} {
		x := es[i+1]
		for _, v := range []struct {
			kind string
			r    *OwnerFeeRecipientV1
			amt  int64
		}{{"REFERRAL", term.Referral, x.fee.ReferralRaw}, {"TREASURY", &term.Treasury, x.fee.TreasuryRaw}} {
			if v.r == nil {
				continue
			}
			old, ok := heads[v.r.RecipientID]
			if !ok {
				old = v8RecipientTail{v.r.CustodyVersion, v.r.CustodySHA256, "0"}
			}
			n, _ := strconv.ParseInt(old.credit, 10, 64)
			next := v8RecipientTail{old.v, old.digest, st(n + v.amt)}
			if v.amt > 0 {
				next.v++
				next.digest = digest(x.role + v.kind)
			}
			r := v8NativePosting{8, BI2XFeeLaneV1, z.OuterPlanSHA256, x.effect, x.role, v.kind, v.r.RecipientID, v.r.CustodyRef, v.r.ApprovalRef, v.r.ApprovalSHA256, old.v, next.v, old.digest, next.digest, old.credit, next.credit, v.amt}
			z.Postings = append(z.Postings, BI2XFeeNativePostingOriginalV8{x.effect, x.role, v.kind, v8OriginalTest(t, r)})
			heads[v.r.RecipientID] = next
		}
	}
	sort.Slice(z.Postings, func(i, j int) bool {
		a, b := z.Postings[i], z.Postings[j]
		return a.EffectID+"\x00"+a.Role+"\x00"+a.Kind < b.EffectID+"\x00"+b.Role+"\x00"+b.Kind
	})
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), raw, "OPEN"); e != nil {
		t.Fatal("native-shaped reserve/fill/remainder/accounting fixture", e)
	}
	// Independently verified current head must match first original posting,
	// not merely the historical original immutable fee terms.
	recipient, key := v8FixtureSigner(77, "current-fee-recipient")
	roster, ok := bi2xFeeOriginalRosterV1(c.terms)
	if !ok {
		t.Fatal("roster")
	}
	ids := []string{}
	for id := range roster {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	lease := modeFixtureHashV3("d")
	rp := BI2XFeeCurrentRecipientProofV1{Version: 1, Lane: BI2XFeeLaneV1, Purpose: "OPEN", SignerRef: recipient.Ref, OuterPlanSHA256: z.OuterPlanSHA256, InnerPlanSHA256: c.innerSHA, ReleaseRef: c.release, ReleaseEpoch: c.epoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: c.generation, LeaseSHA256: lease, CheckpointRef: c.checkpoint, SourceSequence: c.sourceSeq, BookSequence: c.bookSeq, SourceSHA256: c.sourceHash, BookSHA256: c.bookHash, ObservedUnix: c.observed, ExpiresUnix: c.expires, Recipients: []OwnerFeeCurrentRecipientV1{}}
	for _, id := range ids {
		v := roster[id]
		x := v.recipient
		terms := []string{}
		for h := range v.terms {
			terms = append(terms, h)
		}
		sort.Strings(terms)
		rp.Recipients = append(rp.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: x.RecipientID, CustodyRef: x.CustodyRef, ApprovalRef: x.ApprovalRef, ApprovalSHA256: x.ApprovalSHA256, CustodyVersion: x.CustodyVersion, CustodySHA256: x.CustodySHA256, CreditedRaw: "0", TermsSHA256s: terms})
	}
	verifyCurrent := func(x BI2XFeeCurrentRecipientProofV1) BI2XFeeVerifiedCurrentRecipientsV1 {
		b, e := EncodeBI2XFeeCurrentRecipientProofV1(x)
		if e != nil {
			t.Fatal(e)
		}
		v, e := VerifyBI2XFeeCurrentRecipientsV1(raw, b, v8FixtureSign(key, BI2XFeeCurrentRecipientsDomainV1, b), recipient, lease, "OPEN", c.observed)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	if _, e = DecodeBI2XFeeNativeOutcomeWithRecipientsV8(v8RawTest(t, z), raw, "OPEN", verifyCurrent(rp)); e != nil {
		t.Fatal("exact independently current heads", e)
	}
	rp.Recipients[0].CreditedRaw = "1"
	if _, e = DecodeBI2XFeeNativeOutcomeWithRecipientsV8(v8RawTest(t, z), raw, "OPEN", verifyCurrent(rp)); e == nil {
		t.Fatal("current signed recipient one atom mismatch")
	}
	for i := range z.Receipts {
		if z.Receipts[i].EffectID == es[3].effect {
			body[3]["heldAfterRaw"] = "11999999"
			z.Receipts[i].OwnerFeeOriginalV1 = v8OriginalTest(t, body[3])
		}
	}
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), raw, "OPEN"); e == nil {
		t.Fatal("one atom wrong residual release")
	}
}

// Exact synthetic paired close keeps the original lot entry and current
// allocation carry, charges only actual signed execution fees and checks
// the actual separate clearing before/after debit or credit.
func TestBI2XFeeNativeOutcomeV8PairedPartialClose(t *testing.T) {
	f := newBI2XExitRecoveryFixtureV1(t, "PARTIAL_PAIRED_CLOSE")
	m, e := DecodeBI2XAtomicExitPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	p := AtomicV3ExitPlan(m.Plan)
	a, b := BI2XFeeTermsV1(feeExitTermsFixtureV1(p, p.First)), BI2XFeeTermsV1(feeExitTermsFixtureV1(p, *p.Second))
	for _, x := range []*BI2XFeeTermsV1{&a, &b} {
		x.Lane = BI2XFeeLaneV1
		x.Symbol = bi2xAtomicSymbol
		x.ObservedUnix = p.ObservedUnix - 1
		x.ExpiresUnix = p.ExpiresUnix + 1
	}
	fa, sa, ok := ComputeBI2XFeeExitAllocationsV1(m, a, b)
	if !ok {
		t.Fatal("allocation")
	}
	at, e := EncodeBI2XFeeTermsV1(a)
	if e != nil {
		t.Fatal(e)
	}
	bt, e := EncodeBI2XFeeTermsV1(b)
	if e != nil {
		t.Fatal(e)
	}
	fee := BI2XFeeExitPlanV1{Version: 1, Lane: BI2XFeeLaneV1, InnerExitPlan: f.plan, InnerExitPlanSHA256: ownerModeDigestV3(f.plan), FirstTerms: at, SecondTerms: bt, FirstTermsSHA256: ownerModeDigestV3(at), SecondTermsSHA256: ownerModeDigestV3(bt), FirstAllocation: &fa, SecondAllocation: &sa}
	raw, e := EncodeBI2XFeeExitPlanV1(fee)
	if e != nil {
		t.Fatal(e)
	}
	c, ok := bi2xFeeContextV1(raw, "CLOSE")
	if !ok {
		t.Fatal("scope")
	}
	z := v8ResultTest(c, raw, p.ActionRef, "CLOSE", p.CloseQtyRaw, p.CloseQtyRaw, 0, 0, "")
	digest := func(x string) string { return ownerModeDigestV3([]byte(x)) }
	st := func(n int64) string { return strconv.FormatInt(n, 10) }
	heads := map[string]v8RecipientTail{}
	for _, x := range []struct {
		leg   AtomicV3ExitLeg
		alloc OwnerFeeExitAllocationV1
		term  BI2XFeeTermsV1
		sha   string
	}{{p.First, fa, a, fee.FirstTermsSHA256}, {*p.Second, sa, b, fee.SecondTermsSHA256}} {
		l := v8NativeLot{ID: x.leg.LotID, Order: x.leg.OrderID, Effect: "prior-opening", Release: p.ReleaseRef, Epoch: p.ReleaseEpoch, Symbol: p.Symbol, Owner: x.leg.OwnerID, Side: x.leg.Side, Qty: x.leg.QtyRaw, Entry: x.leg.EntryNotionalRaw, Risk: x.leg.RiskRaw, PositionFee: x.leg.FeeRaw, Version: x.leg.Version}
		after := l
		after.Qty -= x.alloc.QtyRaw
		after.Entry -= x.alloc.EntryNotionalRaw
		after.Risk -= x.alloc.RiskReleasedRaw
		after.PositionFee -= x.alloc.PositionFeeReleasedRaw
		after.Version++
		leg := v8ExpectLeg{effect: p.EffectID, role: x.alloc.Role, kind: "CLOSE", owner: x.leg.OwnerID, order: x.leg.OrderID, terms: x.sha, qty: x.alloc.QtyRaw, price: p.PriceRaw, fee: x.alloc.Fee}
		body := v8LegMapTest(leg, z.OuterPlanSHA256, x.leg.CustodyVersion, x.leg.CustodyVersion+1, x.leg.CustodySHA256, digest(x.leg.OwnerID), "100000000", st(100000000+x.alloc.PnLRaw-x.alloc.Fee.FeeRaw), "50000000", st(50000000-x.alloc.RiskReleasedRaw-x.alloc.PositionFeeReleasedRaw))
		body["lotId"] = l.ID
		body["priceRaw"] = p.PriceRaw
		body["beforeLot"] = l
		body["afterLot"] = after
		body["allocation"] = x.alloc
		z.Receipts = append(z.Receipts, BI2XFeeNativeLegOriginalV8{leg.effect, leg.role, v8OriginalTest(t, body)})
		for _, v := range []struct {
			kind string
			r    *OwnerFeeRecipientV1
			amt  int64
		}{{"REFERRAL", x.term.Referral, x.alloc.Fee.ReferralRaw}, {"TREASURY", &x.term.Treasury, x.alloc.Fee.TreasuryRaw}} {
			if v.r == nil {
				continue
			}
			old, ok := heads[v.r.RecipientID]
			if !ok {
				old = v8RecipientTail{v.r.CustodyVersion, v.r.CustodySHA256, "0"}
			}
			n, _ := strconv.ParseInt(old.credit, 10, 64)
			next := v8RecipientTail{old.v, old.digest, st(n + v.amt)}
			if v.amt > 0 {
				next.v++
				next.digest = digest(leg.role + v.kind)
			}
			r := v8NativePosting{8, BI2XFeeLaneV1, z.OuterPlanSHA256, leg.effect, leg.role, v.kind, v.r.RecipientID, v.r.CustodyRef, v.r.ApprovalRef, v.r.ApprovalSHA256, old.v, next.v, old.digest, next.digest, old.credit, next.credit, v.amt}
			z.Postings = append(z.Postings, BI2XFeeNativePostingOriginalV8{leg.effect, leg.role, v.kind, v8OriginalTest(t, r)})
			heads[v.r.RecipientID] = next
		}
	}
	sort.Slice(z.Receipts, func(i, j int) bool { return z.Receipts[i].Role < z.Receipts[j].Role })
	sort.Slice(z.Postings, func(i, j int) bool {
		return z.Postings[i].Role+"\x00"+z.Postings[i].Kind < z.Postings[j].Role+"\x00"+z.Postings[j].Kind
	})
	g := p.Clearing
	before := v8NativePool{Release: p.ReleaseRef, Epoch: p.ReleaseEpoch, Symbol: p.Symbol, Owner: g.OwnerID, Custody: g.CustodyRef, Funding: "fixture-funding", Approval: "fixture-clearing-approval", ApprovalSHA: "\\x" + modeFixtureHashV3("b"), ApprovedUntil: "2023-11-14T22:13:30+00:00", Active: true, Funded: g.FundedRaw, Principal: g.PrincipalRaw, Surplus: g.SurplusRaw, Version: g.Version}
	after := before
	after.Version++
	net := fa.PnLRaw + sa.PnLRaw
	if net != 0 {
		t.Fatal("balanced fixture")
	}
	cf := map[string]any{"version": 8, "lane": BI2XFeeLaneV1, "outerPlanSha256": z.OuterPlanSHA256, "effectId": p.EffectID, "netTradingPnLRaw": st(net), "clearingBefore": before, "clearingAfter": after, "clearingSha256Before": g.CustodySHA256, "clearingSha256After": digest("pool-after")}
	q := v8OriginalTest(t, cf)
	z.Clearing = &q
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), raw, "CLOSE"); e != nil {
		t.Fatal("actual-shaped paired close fixture", e)
	}
	after.Principal--
	cf["clearingAfter"] = after
	q = v8OriginalTest(t, cf)
	z.Clearing = &q
	if _, e = DecodeBI2XFeeNativeOutcomeV8(v8RawTest(t, z), raw, "CLOSE"); e == nil {
		t.Fatal("one unrelated clearing atom")
	}
}
