package futuresv2wallet

import (
	"crypto/ed25519"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

// Re-seal the actual synthetic BOT native plan with the real derived
// resting maker identifier. Existing fee/terms remain exactly signed; no
// new simulated role replaces the authorized maker, policy or mark issuer.
func prepareBI2XBotPositiveNativeFixtureV1(t *testing.T, f bi2xBotFixtureV1, makerClient string) (bi2xBotFixtureV1, BI2XFeeOpeningPlanV1, OwnerModePlanV3) {
	t.Helper()
	o, err := DecodeBI2XFeeOpeningPlanV1(f.outer)
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeBI2XAtomicPlanV1(o.InnerPlan)
	if err != nil {
		t.Fatal(err)
	}
	p := &m.Plan
	effect := p.Fills[0].Effect.EffectID
	p.Fills[0].MakerOrderID = OwnerModeOrderIDV3(p.Intent.Symbol, p.Intent.ReleaseRef, p.Fills[0].MakerOwnerID, makerClient)
	m.Mark.PriceRaw = p.Fills[0].PriceRaw
	mark, err := BI2XAtomicMarkSignBytesV1(m.Mark)
	if err != nil {
		t.Fatal(err)
	}
	_, mk := v8FixtureSigner('m', m.Mark.MarkSignerRef)
	m.MarkSHA256, m.MarkSignature = ownerModeDigestV3(mark), ed25519.Sign(mk, mark)
	o.InnerPlan, err = EncodeBI2XAtomicPlanV1(m)
	if err != nil {
		t.Fatal(err)
	}
	o.InnerPlanSHA256 = ownerModeDigestV3(o.InnerPlan)
	f.outer, err = EncodeBI2XFeeOpeningPlanV1(o)
	if err != nil {
		t.Fatal(err)
	}
	_, policy := v8FixtureSigner(21, "fee-policy")
	_, owner := v8FixtureSigner(22, "owner")
	_, maker := v8FixtureSigner(23, "maker")
	_, recipient := v8FixtureSigner(26, "fee-recipient")
	n := &f.proof.Native
	n.Opening.PolicySignature = v8FixtureSign(policy, BI2XFeeOpeningDomainV1, f.outer)
	n.Opening.OwnerSignature = v8FixtureSign(owner, BI2XFeeOwnerDomainV1, f.outer)
	n.Opening.Makers[0].ConsentSignature = v8FixtureSign(maker, BI2XFeeMakerDomainV1+effect+"\n", f.outer)
	var rp BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(n.RecipientBytes, &rp, ownerFeeCurrentRecipientMaxV1) {
		t.Fatal("current recipients fixture")
	}
	rp.OuterPlanSHA256, rp.InnerPlanSHA256 = ownerModeDigestV3(f.outer), o.InnerPlanSHA256
	n.RecipientBytes, err = EncodeBI2XFeeCurrentRecipientProofV1(rp)
	if err != nil {
		t.Fatal(err)
	}
	n.RecipientSignature = v8FixtureSign(recipient, BI2XFeeCurrentRecipientsDomainV1, n.RecipientBytes)
	f.native, err = VerifyBI2XFeeNativeProofV8(f.outer, *n, f.pins.Native, f.lease, "OPEN", f.now)
	if err != nil {
		t.Fatal(err)
	}
	var verified bi2xFeeNativeTranscriptV8
	if !ownerModeDecodeV3(f.native, &verified, 131072) {
		t.Fatal("verified native proof")
	}
	f.g.OuterPlanSHA256, f.g.InnerPlanSHA256, f.g.NativeProofSHA256 = rp.OuterPlanSHA256, rp.InnerPlanSHA256, ownerModeDigestV3(f.native)
	f.g.CurrentRecipientSHA256, f.g.CurrentRecipientSignatureSHA256 = verified.Recipient.ManifestSHA256, verified.Recipient.SignatureSHA256
	f.g.MarkSHA256, f.g.MarkSignatureSHA256 = verified.Mark.MessageSHA256, verified.Mark.SignatureSHA256
	f.w.OuterPlanSHA256 = f.g.OuterPlanSHA256
	f.seal(t)
	return f, o, *p
}

func bi2xBotPositiveScopedBeforeV1(t *testing.T, f bi2xBotFixtureV1, p OwnerModePlanV3, maker v8NativeOrder) (bi2xFeeNativeSourceV8, bi2xFeeNativeBookV8) {
	t.Helper()
	i, m := p.Intent, p.Fills[0]
	c := []bi2xFeeNativeCustodyV8{
		{i.OwnerID, i.CustodyRef, i.CustodyVersion, i.CustodySHA256, "100000000", "0"},
		{m.MakerOwnerID, "prior-maker-custody", m.MakerCustodyVersion, m.MakerCustodySHA256, "100000000", strconv.FormatInt(maker.Risk+maker.PositionFee+maker.OpeningFee, 10)},
	}
	sort.Slice(c, func(a, b int) bool { return c[a].OwnerID < c[b].OwnerID })
	var mo bi2xFeeNativeOrderV8
	if !rnDecodeV1(v8RawTest(t, maker), &mo, 16384) {
		t.Fatal("real maker order fixture")
	}
	scope := bi2xFeeImageScopeV8{8, BI2XFeeLaneV1, BI2XAtomicCustodyLaneV1, i.ReleaseRef, i.ReleaseEpoch, i.Symbol, 2}
	book := bi2xFeeNativeBookV8{scope, []bi2xFeeNativeBookRowV8{{mo, m.MakerCustodyVersion, m.MakerCustodySHA256}}}
	oldPlan := ownerModeDigestV3([]byte("prior owner maker plan"))
	src := bi2xFeeNativeSourceV8{
		bi2xFeeImageScopeV8: scope, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: 2,
		BookSHA256: ownerModeDigestV3(v8RawTest(t, book)), Custody: c,
		Identities: []bi2xFeeNativeIdentityV8{{maker.ID, maker.Owner, maker.Client, oldPlan}}, Orders: []bi2xFeeNativeOrderV8{mo},
		Positions: []bi2xFeeNativeLotV8{}, FeeRecipients: []bi2xFeeNativeRecipientV8{}, Clearing: []bi2xFeeNativeClearingV8{},
		Effects:     []bi2xFeeNativeEffectV8{{"prior-maker-reserve", "OWNER", oldPlan, ownerModeDigestV3([]byte("prior maker reserve"))}},
		FeePostings: []bi2xFeeNativePostingV8{}, Outcomes: []bi2xFeeNativeOutcomeHeadV8{{oldPlan, ownerModeDigestV3([]byte("prior maker outcome"))}},
		Outbox: []bi2xFeeNativeOutboxV8{{oldPlan, 1, ownerModeDigestV3([]byte("prior maker event"))}},
	}
	var rec BI2XFeeCurrentRecipientProofV1
	if !ownerModeDecodeV3(f.proof.Native.RecipientBytes, &rec, ownerFeeCurrentRecipientMaxV1) {
		t.Fatal("original current signed recipients")
	}
	for _, r := range rec.Recipients {
		src.FeeRecipients = append(src.FeeRecipients, bi2xFeeNativeRecipientV8{r.RecipientID, r.CustodyRef, r.ApprovalRef, r.ApprovalSHA256, r.CreditedRaw, r.CustodyVersion, r.CustodySHA256})
	}
	return src, book
}

func bi2xBotPositiveTerminalNativeV1(t *testing.T) (bi2xBotFixtureV1, BI2XFeeBotVerifiedRetainedOpenV1, bi2xFeeBotNativeReturnV1, BI2XFeeBotNativeTerminalV1, bi2xFeeNativeSourceV8, bi2xFeeNativeBookV8, bi2xFeeNativeSourceV8) {
	t.Helper()
	st := func(n int64) string { return strconv.FormatInt(n, 10) }
	h := func(s string) string { return ownerModeDigestV3([]byte(s)) }
	const makerClient = "independent-maker-client"
	setup, setupOuter, setupPlan := prepareBI2XBotPositiveNativeFixtureV1(t, newBI2XBotFixtureV1(t, "futures_dca", true, true), makerClient)
	setupMakerTerms, err := DecodeBI2XFeeTermsV1(setupOuter.Fills[0].MakerTerms)
	if err != nil {
		t.Fatal(err)
	}
	mp := setupPlan.Fills[0]
	mr, ok := setupMakerTerms.OpeningFeeReserve(mp.QtyRaw, mp.PriceRaw)
	if !ok {
		t.Fatal("maker budget")
	}
	m0 := v8NativeOrder{ID: mp.MakerOrderID, Release: setupPlan.Intent.ReleaseRef, Epoch: setupPlan.Intent.ReleaseEpoch, Symbol: setupPlan.Intent.Symbol, Owner: mp.MakerOwnerID,
		Client: makerClient, Side: "SHORT", Plan: "prior-maker-plan", Policy: setupMakerTerms.PolicyRef, PolicyDigest: "\\x" + mp.MakerPolicySHA256,
		TermsDigest: "\\x" + setupOuter.Fills[0].MakerTermsSHA256, Type: "LIMIT", TIF: "GTC", Limit: mp.PriceRaw, Ceiling: mp.PriceRaw, Leverage: 10,
		Qty: mp.QtyRaw, Remaining: mp.QtyRaw, Risk: 10000000, PositionFee: 2000000, OpeningFee: mr, Version: mp.MakerOrderVersion, Created: 1, State: "OPEN"}
	pre, preBook := bi2xBotPositiveScopedBeforeV1(t, setup, setupPlan, m0)
	f, o, p := prepareBI2XBotPositiveNativeFixtureV1(t, newBI2XBotFixtureV1(t, "futures_dca", true, true, v8RawTest(t, pre), v8RawTest(t, preBook)), makerClient)
	v, err := VerifyBI2XFeeBotRetainedOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
	if err != nil {
		t.Fatal("verified BOT positive candidate", err)
	}
	i, fill := p.Intent, p.Fills[0]
	mt, err := DecodeBI2XFeeTermsV1(o.Fills[0].MakerTerms)
	if err != nil {
		t.Fatal(err)
	}
	tt, err := DecodeBI2XFeeTermsV1(o.TakerTerms)
	if err != nil {
		t.Fatal(err)
	}
	c, ok := bi2xFeeContextV1(f.outer, "OPEN")
	rem := i.QtyRaw - fill.QtyRaw
	tr, good := tt.OpeningFeeReserve(rem, i.MaxPriceRaw)
	ma, ta := o.Fills[0].MakerAllocation, o.Fills[0].TakerAllocation
	if !ok || !good || fill.QtyRaw != 100000000 || rem != 100000000 || ta.FeeRaw <= 0 || ta.ReferralRaw <= 0 || ta.TreasuryRaw <= 0 {
		t.Fatal("fixture needs real paid fees with referral and positive partial fill")
	}
	z := v8ResultTest(c, f.outer, p.PlanRef, "OPEN", i.QtyRaw, fill.QtyRaw, rem, 0, "")
	es := []v8ExpectLeg{
		{effect: p.Reserve.EffectID, role: "OWNER", kind: "RESERVE", owner: i.OwnerID, order: i.OrderID, terms: o.TakerTermsSHA256, qty: i.QtyRaw},
		{effect: fill.Effect.EffectID, role: "MAKER", kind: "OPEN_FILL", owner: fill.MakerOwnerID, order: m0.ID, terms: o.Fills[0].MakerTermsSHA256, qty: fill.QtyRaw, price: fill.PriceRaw, fee: ma},
		{effect: fill.Effect.EffectID, role: "TAKER", kind: "OPEN_FILL", owner: i.OwnerID, order: i.OrderID, terms: o.TakerTermsSHA256, qty: fill.QtyRaw, price: fill.PriceRaw, fee: ta},
		{effect: p.Remainder.EffectID, role: "OWNER", kind: "CANCEL", owner: i.OwnerID, order: i.OrderID, terms: o.TakerTermsSHA256, qty: rem},
	}
	t0 := v8NativeOrder{ID: i.OrderID, Release: i.ReleaseRef, Epoch: i.ReleaseEpoch, Symbol: i.Symbol, Owner: i.OwnerID, Client: i.ClientID, Side: i.Side, Plan: p.PlanRef,
		Policy: i.PolicyRef, PolicyDigest: "\\x" + i.PolicySHA256, TermsDigest: "\\x" + o.TakerTermsSHA256, Type: "MARKET", TIF: "IOC",
		Ceiling: i.MaxPriceRaw, Leverage: i.Leverage, Qty: i.QtyRaw, Remaining: i.QtyRaw, Risk: 20000000, PositionFee: 4000000, OpeningFee: o.OpeningFeeReserveRaw,
		Version: 1, Created: 2, State: "OPEN"}
	t1, m1 := t0, m0
	t1.Filled, t1.Remaining, t1.Risk, t1.PositionFee, t1.OpeningFee, t1.Version = fill.QtyRaw, rem, 10000000, 2000000, tr, 2
	t2 := t1
	t2.Remaining, t2.Canceled, t2.Risk, t2.PositionFee, t2.OpeningFee, t2.Version, t2.State = 0, rem, 0, 0, 0, 3, "CANCELED"
	m1.Filled, m1.Remaining, m1.Risk, m1.PositionFee, m1.OpeningFee, m1.Version, m1.State = fill.QtyRaw, 0, 0, 0, 0, m0.Version+1, "FILLED"
	it, im := i.CustodyVersion, fill.MakerCustodyVersion
	rr, mcredit, tcredit, end := h("bot reserve"), h("maker paid fee"), h("bot paid fee"), h("bot remainder released")
	totalM, totalT := st(100000000-ma.FeeRaw), st(100000000-ta.FeeRaw)
	legs := []map[string]any{
		v8LegMapTest(es[0], z.OuterPlanSHA256, it, it+1, i.CustodySHA256, rr, "100000000", "100000000", "0", st(24000000+o.OpeningFeeReserveRaw)),
		v8LegMapTest(es[1], z.OuterPlanSHA256, im, im+1, fill.MakerCustodySHA256, mcredit, "100000000", totalM, st(12000000+mr), "12000000"),
		v8LegMapTest(es[2], z.OuterPlanSHA256, it+1, it+2, rr, tcredit, "100000000", totalT, st(24000000+o.OpeningFeeReserveRaw), st(24000000+tr)),
		v8LegMapTest(es[3], z.OuterPlanSHA256, it+2, it+3, tcredit, end, totalT, totalT, st(24000000+tr), "12000000"),
	}
	legs[0]["beforeOrder"], legs[0]["afterOrder"] = nil, t0
	legs[1]["beforeOrder"], legs[1]["afterOrder"] = m0, m1
	legs[2]["beforeOrder"], legs[2]["afterOrder"] = t0, t1
	legs[3]["beforeOrder"], legs[3]["afterOrder"] = t1, t2
	var terminalLot BI2XFeeBotNativeTerminalLotV1
	nativeLots := []bi2xFeeNativeLotV8{}
	for idx, x := range es {
		if x.kind == "OPEN_FILL" {
			pos := m0
			if x.role == "TAKER" {
				pos = t0
			}
			l := v8NativeLot{ID: fill.TradeID + ":" + pos.Side, Order: pos.ID, Effect: x.effect, Release: c.release, Epoch: c.epoch, Symbol: c.symbol, Owner: pos.Owner,
				Side: pos.Side, Qty: fill.QtyRaw, Entry: 100000000, Risk: 10000000, PositionFee: 2000000, Version: 1}
			legs[idx]["lot"], legs[idx]["priceRaw"], legs[idx]["notionalRaw"], legs[idx]["effectiveRateRaw8"] = l, x.price, x.fee.NotionalRaw, x.fee.EffectiveRateRaw8
			var normalized bi2xFeeNativeLotV8
			if !rnDecodeV1(v8RawTest(t, l), &normalized, 16384) {
				t.Fatal("actual native fill lot")
			}
			nativeLots = append(nativeLots, normalized)
			if x.role == "TAKER" {
				terminalLot = BI2XFeeBotNativeTerminalLotV1{LotID: l.ID, EffectID: x.effect, QtyRaw: l.Qty, LotSHA256: ownerModeDigestV3(v8RawTest(t, l))}
			}
		}
		original := v8OriginalTest(t, legs[idx])
		z.Receipts = append(z.Receipts, BI2XFeeNativeLegOriginalV8{x.effect, x.role, original})
		if x.role == "TAKER" {
			terminalLot.FillReceiptSHA256 = original.OriginalSHA256
		}
	}
	sort.Slice(z.Receipts, func(a, b int) bool {
		return bi2xFeeEffectKeyV8(z.Receipts[a].EffectID, z.Receipts[a].Role) < bi2xFeeEffectKeyV8(z.Receipts[b].EffectID, z.Receipts[b].Role)
	})
	posts := map[string]v8RecipientTail{}
	for _, r := range pre.FeeRecipients {
		posts[r.RecipientID] = v8RecipientTail{r.Revision, r.CustodySHA256, r.CreditedRaw}
	}
	for idx, terms := range []BI2XFeeTermsV1{mt, tt} {
		x := es[idx+1]
		for _, k := range []struct {
			kind      string
			recipient *OwnerFeeRecipientV1
			fee       int64
		}{{"REFERRAL", terms.Referral, x.fee.ReferralRaw}, {"TREASURY", &terms.Treasury, x.fee.TreasuryRaw}} {
			if k.recipient == nil {
				continue
			}
			r := k.recipient
			head, ok := posts[r.RecipientID]
			if !ok {
				t.Fatal("actual signed prestate recipient missing")
			}
			n, err := strconv.ParseInt(head.credit, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			next := v8RecipientTail{head.v, head.digest, st(n + k.fee)}
			if k.fee > 0 {
				next.v++
				next.digest = h(x.role + "/" + k.kind + " native fee original")
			}
			rw := v8NativePosting{8, BI2XFeeLaneV1, z.OuterPlanSHA256, x.effect, x.role, k.kind, r.RecipientID, r.CustodyRef, r.ApprovalRef, r.ApprovalSHA256,
				head.v, next.v, head.digest, next.digest, head.credit, next.credit, k.fee}
			z.Postings = append(z.Postings, BI2XFeeNativePostingOriginalV8{x.effect, x.role, k.kind, v8OriginalTest(t, rw)})
			posts[r.RecipientID] = next
		}
	}
	sort.Slice(z.Postings, func(a, b int) bool {
		l, r := z.Postings[a], z.Postings[b]
		return bi2xFeePostingKeyV8(l.EffectID, l.Role, l.Kind) < bi2xFeePostingKeyV8(r.EffectID, r.Role, r.Kind)
	})
	nativeRaw := v8RawTest(t, z)
	if _, err := DecodeBI2XFeeNativeOutcomeWithRecipientsV8(nativeRaw, f.outer, "OPEN", v.current); err != nil {
		t.Fatal("independently verified actual native positive fees/lots", err)
	}
	ev := bi2xFeeBotNativeEventV1{8, BI2XFeeLaneV1, "OPEN", i.ReleaseRef, i.ReleaseEpoch, i.Symbol, 2, z.OuterPlanSHA256, ownerModeDigestV3(nativeRaw), p.WriterID, p.WriterGeneration}
	eventRaw := v8RawTest(t, ev)
	post := pre
	post.SourceSequence, post.BookSequence = z.SourceSequence, z.BookSequence
	postBook := bi2xFeeNativeBookV8{post.bi2xFeeImageScopeV8, []bi2xFeeNativeBookRowV8{}}
	post.BookSHA256 = ownerModeDigestV3(v8RawTest(t, postBook))
	post.Custody = append([]bi2xFeeNativeCustodyV8(nil), pre.Custody...)
	for j := range post.Custody {
		row := &post.Custody[j]
		if row.OwnerID == m0.Owner {
			row.CustodySHA256, row.Revision, row.TotalRaw, row.HeldRaw = mcredit, im+1, totalM, "12000000"
		} else if row.OwnerID == i.OwnerID {
			row.CustodySHA256, row.Revision, row.TotalRaw, row.HeldRaw = end, it+3, totalT, "12000000"
		}
	}
	post.FeeRecipients = append([]bi2xFeeNativeRecipientV8(nil), pre.FeeRecipients...)
	for i := range post.FeeRecipients {
		r := &post.FeeRecipients[i]
		post := posts[r.RecipientID]
		r.Revision, r.CustodySHA256, r.CreditedRaw = post.v, post.digest, post.credit
	}
	post.Identities = append(append([]bi2xFeeNativeIdentityV8(nil), pre.Identities...), bi2xFeeNativeIdentityV8{i.OrderID, i.OwnerID, i.ClientID, z.OuterPlanSHA256})
	sort.Slice(post.Identities, func(i, j int) bool { return post.Identities[i].OrderID < post.Identities[j].OrderID })
	post.Orders = []bi2xFeeNativeOrderV8{}
	for _, o := range []v8NativeOrder{t2, m1} {
		var n bi2xFeeNativeOrderV8
		if !rnDecodeV1(v8RawTest(t, o), &n, 16384) {
			t.Fatal("native after order")
		}
		post.Orders = append(post.Orders, n)
	}
	sort.Slice(post.Orders, func(i, j int) bool { return post.Orders[i].ID < post.Orders[j].ID })
	post.Positions = nativeLots
	sort.Slice(post.Positions, func(a, b int) bool { return post.Positions[a].ID < post.Positions[b].ID })
	post.Effects = append([]bi2xFeeNativeEffectV8(nil), pre.Effects...)
	for _, r := range z.Receipts {
		post.Effects = append(post.Effects, bi2xFeeNativeEffectV8{r.EffectID, r.Role, z.OuterPlanSHA256, r.OriginalSHA256})
	}
	sort.Slice(post.Effects, func(a, b int) bool {
		l, r := post.Effects[a], post.Effects[b]
		return bi2xFeeEffectKeyV8(l.EffectID, l.Role) < bi2xFeeEffectKeyV8(r.EffectID, r.Role)
	})
	post.FeePostings = []bi2xFeeNativePostingV8{}
	for _, p := range z.Postings {
		var op v8NativePosting
		if json.Unmarshal(p.OriginalBytes, &op) != nil {
			t.Fatal("actual stored recipient posting")
		}
		post.FeePostings = append(post.FeePostings, bi2xFeeNativePostingV8{p.EffectID, p.Role, p.Kind, op.Recipient, json.Number(st(op.Credit)), p.OriginalSHA256})
	}
	post.Outcomes = append(append([]bi2xFeeNativeOutcomeHeadV8(nil), pre.Outcomes...), bi2xFeeNativeOutcomeHeadV8{ev.OuterPlanSHA256, ev.OutcomeSHA256})
	post.Outbox = append(append([]bi2xFeeNativeOutboxV8(nil), pre.Outbox...), bi2xFeeNativeOutboxV8{ev.OuterPlanSHA256, ev.DispatchNo, ownerModeDigestV3(eventRaw)})
	g := f.g
	tm := BI2XFeeBotNativeTerminalV1{Version: 1, Kind: "BI2X_V8_BOT_OPEN_ORIGINAL", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, PlanRef: p.PlanRef,
		OuterPlanSHA256: z.OuterPlanSHA256, InnerPlanSHA256: z.InnerPlanSHA256, NativeProofSHA256: g.NativeProofSHA256, ReleaseRef: g.ReleaseRef, ReleaseEpoch: g.ReleaseEpoch,
		Symbol: g.Symbol, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration, RootRef: g.RootRef, RootSHA256: g.RootSHA256, DurableRootSHA256: g.DurableRootSHA256,
		BotID: g.BotID, OwnerID: g.OwnerID, Strategy: g.Strategy, GrantRef: g.GrantRef, GrantSHA256: f.pins.GrantSHA256, RegistryWindowRef: g.RegistryWindowRef, RegistryWindowSHA256: g.RegistryWindowSHA256,
		DurableChildClaimSHA256: g.DurableChildClaimSHA256, ChildPlanSHA256: g.ChildPlanSHA256, CycleBindingSHA256: g.CycleBindingSHA256, Slot: g.Slot,
		WorkerID: g.WorkerID, WorkerGeneration: g.WorkerGeneration, WorkerLeaseSHA256: g.WorkerLeaseSHA256, ClientID: i.ClientID, OrderID: i.OrderID,
		TransactionID: "63", DecisionUnix: z.DecisionUnix, TerminalDisposition: "TERMINAL_WITH_FILL", RequestedQtyRaw: i.QtyRaw, FilledQtyRaw: fill.QtyRaw, CanceledQtyRaw: rem,
		ActualTakerFeeRaw: ta.FeeRaw, CustodyBeforeSHA256: i.CustodySHA256, CustodyAfterSHA256: end, CustodyVersionBefore: it, CustodyVersionAfter: it + 3,
		PreSourceSHA256: g.SourceSHA256, PreBookSHA256: g.BookSHA256, PostSourceSHA256: ownerModeDigestV3(v8RawTest(t, post)),
		PostBookSHA256: post.BookSHA256, DispatchNo: ev.DispatchNo, NativeOutcomeSHA256: ev.OutcomeSHA256, NativeEventSHA256: ownerModeDigestV3(eventRaw),
		Lots: []BI2XFeeBotNativeTerminalLotV1{terminalLot}}
	ret := bi2xFeeBotNativeReturnV1{1, "BI2X_V8_BOT_OPEN_RETURN", v8RawTest(t, tm), nativeRaw, eventRaw, ownerModeDigestV3(v.NativeArchive()), f.now}
	return f, v, ret, tm, pre, preBook, post
}

func TestBI2XFeeBotPositiveV8OriginalRestoresFeeAndExactlyOneChildLot(t *testing.T) {
	f, v, ret, term, before, beforeBook, post := bi2xBotPositiveTerminalNativeV1(t)
	if got, err := v.MatchNativeReturn(v8RawTest(t, ret)); err != nil || got.Terminal.TerminalDisposition != "TERMINAL_WITH_FILL" ||
		len(got.Terminal.Lots) != 1 || got.Terminal.FilledQtyRaw != term.FilledQtyRaw || got.Terminal.ActualTakerFeeRaw != term.ActualTakerFeeRaw {
		t.Fatal("exact positive native return", err)
	}
	preRaw, preBookRaw := v8RawTest(t, before), v8RawTest(t, beforeBook)
	postBook := bi2xFeeNativeBookV8{post.bi2xFeeImageScopeV8, []bi2xFeeNativeBookRowV8{}}
	postRaw, postBookRaw := v8RawTest(t, post), v8RawTest(t, postBook)
	pins, a, now := bi2xFeeBotOriginalReadFixtureV1(t)
	a.OuterPlanSHA256, a.NativeProofSHA256, a.RootSHA256, a.GrantSHA256 = term.OuterPlanSHA256, term.NativeProofSHA256, term.RootSHA256, term.GrantSHA256
	a.RegistryWindowSHA256, a.DurableChildClaimSHA256, a.ArchiveSHA256 = term.RegistryWindowSHA256, term.DurableChildClaimSHA256, ret.ArchiveSHA256
	a.TransactionID, a.ArchiveObservedMillis, a.NativeOutcomeSHA256, a.NativeEventSHA256 = term.TransactionID, ret.ArchiveObservedMillis, term.NativeOutcomeSHA256, term.NativeEventSHA256
	a.CurrentSourceSequence, a.CurrentBookSequence, a.CurrentDispatchSequence = post.SourceSequence, post.BookSequence, term.DispatchNo
	a.RevealExpiredStandingProof = true
	current := post
	current.WriterID, current.WriterGeneration = a.CurrentWriterID, a.CurrentWriterGeneration
	currentRaw, currentBookRaw := v8RawTest(t, current), postBookRaw
	a.CurrentSourceSHA256, a.CurrentBookSHA256 = ownerModeDigestV3(currentRaw), ownerModeDigestV3(currentBookRaw)
	_, cpKey := v8FixtureSigner(48, pins.CurrentCheckpointSigner.Ref)
	_, reviewer := v8FixtureSigner(47, pins.Reviewer.Ref)
	x := v.Originals()
	rawEvidence := bi2xFeeBotOriginalReadEvidenceV1{Version: 1, Kind: "BI2X_V8_BOT_ORIGINAL_READ", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1,
		OriginalPlanBytes: x.Outer, OriginalNativeProofBytes: x.NativeProof, RootOriginalBytes: x.Root, RootSignature: x.RootSignature,
		GrantOriginalBytes: x.Grant, GrantSignature: x.GrantSignature, RegistryWindowOriginalBytes: x.RegistryWindow, RegistryWindowSignature: x.RegistrySignature,
		NativeOutcomeOriginalBytes: ret.NativeOutcomeOriginalBytes, NativeEventOriginalBytes: ret.NativeEventOriginalBytes,
		OldCheckpointOriginalBytes: f.proof.Native.CheckpointBytes, OldCheckpointSignature: f.proof.Native.CheckpointSignature, OldWriterLeaseSHA256: f.lease,
		ArchiveSHA256: ret.ArchiveSHA256, ArchiveObservedMillis: ret.ArchiveObservedMillis, NativeArchiveOriginalBytes: v.NativeArchive(),
		PreSourceBytes: preRaw, PreBookBytes: preBookRaw, PostSourceBytes: postRaw, PostBookBytes: postBookRaw,
		CurrentSourceBytes: currentRaw, CurrentBookBytes: currentBookRaw}
	bind := func(approval BI2XFeeBotOriginalReadApprovalV1, actor BI2XFeeBotNativeTerminalV1, e bi2xFeeBotOriginalReadEvidenceV1) (BI2XFeeBotVerifiedOriginalReadV1, []byte) {
		t.Helper()
		pins := pins
		e.TerminalOriginalBytes = v8RawTest(t, actor)
		approval.TerminalSHA256 = ownerModeDigestV3(e.TerminalOriginalBytes)
		old := before.Outbox[0]
		e.ActorPrefixOriginalBytes = v8RawTest(t, []bi2xFeeBotActorPrefixV1{
			{old.DispatchNo, "OWNER", old.OuterPlanSHA256, old.EventSHA256, nil, nil},
			{actor.DispatchNo, "BOT", actor.OuterPlanSHA256, actor.NativeEventSHA256, &approval.TerminalSHA256, &approval.ArchiveSHA256},
		})
		approval.ActorPrefixSHA256 = ownerModeDigestV3(e.ActorPrefixOriginalBytes)
		approval.CurrentSourceSHA256 = ownerModeDigestV3(e.CurrentSourceBytes)
		e.CurrentCheckpointOriginalBytes, e.CurrentCheckpointSignature = v8FixtureCP(t, bi2xFeePlanContextV1{
			release: approval.ReleaseRef, symbol: approval.Symbol, writer: approval.CurrentWriterID, checkpoint: approval.CurrentCheckpointRef,
			sourceHash: approval.CurrentSourceSHA256, bookHash: approval.CurrentBookSHA256, epoch: approval.ReleaseEpoch, generation: approval.CurrentWriterGeneration,
			sourceSeq: approval.CurrentSourceSequence, bookSeq: approval.CurrentBookSequence, observed: now - 1, expires: approval.ApprovedUntilUnix + 1,
		}, cpKey)
		approval.CurrentCheckpointSHA256, approval.CurrentCheckpointSignatureSHA256 = ownerModeDigestV3(e.CurrentCheckpointOriginalBytes), ownerModeDigestV3(e.CurrentCheckpointSignature)
		pins.ApprovalOriginal = v8RawTest(t, approval)
		pins.ApprovalSignature = v8FixtureSign(reviewer, BI2XFeeBotOriginalReadDomainV1, pins.ApprovalOriginal)
		pins.ApprovalSHA256 = ownerModeDigestV3(pins.ApprovalOriginal)
		e.ApprovalOriginalBytes, e.ApprovalSignature = pins.ApprovalOriginal, pins.ApprovalSignature
		read, err := VerifyBI2XFeeBotOriginalReadApprovalV1(pins, now)
		if err != nil {
			t.Fatal("signed real-shaped current original challenge", err)
		}
		return read, v8RawTest(t, e)
	}
	read, raw := bind(a, term, rawEvidence)
	got, err := read.MatchHistoricalTerminal(raw, f.pins, now)
	if err != nil || got.Terminal.TerminalDisposition != "TERMINAL_WITH_FILL" || got.Terminal.FilledQtyRaw+got.Terminal.CanceledQtyRaw != got.Terminal.RequestedQtyRaw ||
		got.Terminal.ActualTakerFeeRaw <= 0 || len(got.Terminal.Lots) != 1 || got.Terminal.Lots[0].QtyRaw != got.Terminal.FilledQtyRaw ||
		len(post.Positions) != 2 || len(post.FeePostings) < 2 {
		t.Fatal("complete historical positive fee and typed child lot verification", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*BI2XFeeBotNativeTerminalV1, *bi2xFeeBotOriginalReadEvidenceV1)
	}{
		{"one-atom-underreported-paid-fee", func(tm *BI2XFeeBotNativeTerminalV1, _ *bi2xFeeBotOriginalReadEvidenceV1) { tm.ActualTakerFeeRaw-- }},
		{"one-atom-overstated-earned-fill", func(tm *BI2XFeeBotNativeTerminalV1, _ *bi2xFeeBotOriginalReadEvidenceV1) {
			tm.FilledQtyRaw++
			tm.CanceledQtyRaw--
		}},
		{"little-extra-lot-is-not-actual-child", func(tm *BI2XFeeBotNativeTerminalV1, _ *bi2xFeeBotOriginalReadEvidenceV1) {
			tm.Lots = append(append([]BI2XFeeBotNativeTerminalLotV1(nil), tm.Lots...), tm.Lots[0])
		}},
		{"native-other-custody-is-not-the-child", func(tm *BI2XFeeBotNativeTerminalV1, _ *bi2xFeeBotOriginalReadEvidenceV1) {
			tm.CustodyBeforeSHA256 = before.Custody[0].CustodySHA256
		}},
		{"same-seq-native-wallet-one-atom-excess", func(_ *BI2XFeeBotNativeTerminalV1, e *bi2xFeeBotOriginalReadEvidenceV1) {
			drift := current
			drift.Custody = append([]bi2xFeeNativeCustodyV8(nil), current.Custody...)
			n, _ := strconv.ParseInt(drift.Custody[0].TotalRaw, 10, 64)
			drift.Custody[0].TotalRaw = strconv.FormatInt(n+1, 10)
			e.CurrentSourceBytes = v8RawTest(t, drift)
		}},
		{"same-seq-recipient-fee-credit-one-atom-excess", func(_ *BI2XFeeBotNativeTerminalV1, e *bi2xFeeBotOriginalReadEvidenceV1) {
			drift := current
			drift.FeeRecipients = append([]bi2xFeeNativeRecipientV8(nil), current.FeeRecipients...)
			n, _ := strconv.ParseInt(drift.FeeRecipients[0].CreditedRaw, 10, 64)
			drift.FeeRecipients[0].CreditedRaw = strconv.FormatInt(n+1, 10)
			e.CurrentSourceBytes = v8RawTest(t, drift)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm, e := term, rawEvidence
			tc.edit(&tm, &e)
			checked, b := bind(a, tm, e) // genuinely re-signed exact read bytes.
			if got, err := checked.MatchHistoricalTerminal(b, f.pins, now); err == nil || len(got.TerminalOriginalBytes) != 0 {
				t.Fatal("bad economic proof reached typed BOT terminal")
			}
		})
	}
}
