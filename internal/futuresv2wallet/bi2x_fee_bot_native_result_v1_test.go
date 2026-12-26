package futuresv2wallet

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
)

// A fully bound zero-fill native shape uses the real V8 semantic checker:
// an OWNER reserve and exact terminal cancellation. There are no FILL
// receipts, lots, recipient credits or simulated success effects.
func bi2xFeeBotZeroReturnFixtureV1(t *testing.T) (BI2XFeeBotVerifiedRetainedOpenV1, bi2xFeeBotNativeReturnV1, BI2XFeeBotNativeTerminalV1) {
	t.Helper()
	v, r, term, _ := bi2xFeeBotZeroReturnWithHeadsFixtureV1(t)
	return v, r, term
}

func bi2xFeeBotZeroReturnWithHeadsFixtureV1(t *testing.T, originalHeads ...[]byte) (BI2XFeeBotVerifiedRetainedOpenV1, bi2xFeeBotNativeReturnV1, BI2XFeeBotNativeTerminalV1, bi2xBotFixtureV1) {
	t.Helper()
	f := newBI2XBotFixtureV1(t, "futures_twap", true, false, originalHeads...)
	v, err := VerifyBI2XFeeBotRetainedOpenV1(f.outer, f.proof, f.pins, f.lease, f.now)
	if err != nil {
		t.Fatal(err)
	}
	o, err := DecodeBI2XFeeOpeningPlanV1(f.outer)
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeBI2XAtomicPlanV1(o.InnerPlan)
	if err != nil {
		t.Fatal(err)
	}
	p, i := m.Plan, m.Plan.Intent
	c, ok := bi2xFeeContextV1(f.outer, "OPEN")
	if !ok {
		t.Fatal("plan context")
	}
	native := v8ResultTest(c, f.outer, p.PlanRef, "OPEN", i.QtyRaw, 0, i.QtyRaw, 0, "")
	afterReserve := v8NativeOrder{ID: i.OrderID, Release: i.ReleaseRef, Epoch: i.ReleaseEpoch, Symbol: i.Symbol, Owner: i.OwnerID, Client: i.ClientID, Side: i.Side,
		Plan: p.PlanRef, Policy: i.PolicyRef, PolicyDigest: "\\x" + i.PolicySHA256, TermsDigest: "\\x" + o.TakerTermsSHA256, Type: i.OrderType, TIF: i.TimeInForce,
		Limit: i.LimitPriceRaw, Ceiling: i.MaxPriceRaw, Leverage: i.Leverage, Qty: i.QtyRaw, Remaining: i.QtyRaw,
		Risk: 20000000, PositionFee: 4000000, OpeningFee: o.OpeningFeeReserveRaw, Version: 1, Created: 2, State: "OPEN"}
	afterCancel := afterReserve
	afterCancel.Canceled, afterCancel.Remaining, afterCancel.Risk, afterCancel.PositionFee, afterCancel.OpeningFee, afterCancel.Version, afterCancel.State = i.QtyRaw, 0, 0, 0, 0, 2, "CANCELED"
	hold := strconv.FormatInt(afterReserve.Risk+afterReserve.PositionFee+afterReserve.OpeningFee, 10)
	reserveSHA, cancelSHA := modeFixtureHashV3("1"), modeFixtureHashV3("2")
	legA := v8ExpectLeg{effect: p.Reserve.EffectID, role: "OWNER", kind: "RESERVE", owner: i.OwnerID, order: i.OrderID, terms: o.TakerTermsSHA256, qty: i.QtyRaw}
	legB := v8ExpectLeg{effect: p.Remainder.EffectID, role: "OWNER", kind: "CANCEL", owner: i.OwnerID, order: i.OrderID, terms: o.TakerTermsSHA256, qty: i.QtyRaw}
	a := v8LegMapTest(legA, native.OuterPlanSHA256, i.CustodyVersion, i.CustodyVersion+1, i.CustodySHA256, reserveSHA, "100000000", "100000000", "0", hold)
	a["beforeOrder"], a["afterOrder"] = nil, afterReserve
	b := v8LegMapTest(legB, native.OuterPlanSHA256, i.CustodyVersion+1, i.CustodyVersion+2, reserveSHA, cancelSHA, "100000000", "100000000", hold, "0")
	b["beforeOrder"], b["afterOrder"] = afterReserve, afterCancel
	native.Receipts = append(native.Receipts,
		BI2XFeeNativeLegOriginalV8{legA.effect, "OWNER", v8OriginalTest(t, a)}, BI2XFeeNativeLegOriginalV8{legB.effect, "OWNER", v8OriginalTest(t, b)})
	sort.Slice(native.Receipts, func(a, b int) bool { return native.Receipts[a].EffectID < native.Receipts[b].EffectID })
	nativeRaw := v8RawTest(t, native)
	if _, err := DecodeBI2XFeeNativeOutcomeWithRecipientsV8(nativeRaw, f.outer, "OPEN", v.current); err != nil {
		t.Fatal("fixture native original must verify independently:", err)
	}
	event := bi2xFeeBotNativeEventV1{8, BI2XFeeLaneV1, "OPEN", i.ReleaseRef, i.ReleaseEpoch, i.Symbol, 41, native.OuterPlanSHA256,
		ownerModeDigestV3(nativeRaw), p.WriterID, p.WriterGeneration}
	eventRaw := v8RawTest(t, event)
	g := f.g
	terminal := BI2XFeeBotNativeTerminalV1{Version: 1, Kind: "BI2X_V8_BOT_OPEN_ORIGINAL", Lane: BI2XFeeLaneV1, CustodyLane: BI2XAtomicCustodyLaneV1, PlanRef: p.PlanRef,
		OuterPlanSHA256: g.OuterPlanSHA256, InnerPlanSHA256: g.InnerPlanSHA256, NativeProofSHA256: g.NativeProofSHA256,
		ReleaseRef: g.ReleaseRef, ReleaseEpoch: g.ReleaseEpoch, Symbol: g.Symbol, WriterID: g.WriterID, WriterGeneration: g.WriterGeneration,
		RootRef: g.RootRef, RootSHA256: g.RootSHA256, DurableRootSHA256: g.DurableRootSHA256, BotID: g.BotID, OwnerID: g.OwnerID, Strategy: g.Strategy,
		GrantRef: g.GrantRef, GrantSHA256: f.pins.GrantSHA256, RegistryWindowRef: g.RegistryWindowRef, RegistryWindowSHA256: g.RegistryWindowSHA256,
		DurableChildClaimSHA256: g.DurableChildClaimSHA256, ChildPlanSHA256: g.ChildPlanSHA256, CycleBindingSHA256: g.CycleBindingSHA256, Slot: g.Slot,
		WorkerID: g.WorkerID, WorkerGeneration: g.WorkerGeneration, WorkerLeaseSHA256: g.WorkerLeaseSHA256,
		ClientID: g.ClientID, OrderID: g.OrderID, TransactionID: "42", DecisionUnix: native.DecisionUnix, TerminalDisposition: "TERMINAL_ZERO_FILL",
		RequestedQtyRaw: i.QtyRaw, CanceledQtyRaw: i.QtyRaw, CustodyBeforeSHA256: i.CustodySHA256, CustodyAfterSHA256: cancelSHA,
		CustodyVersionBefore: i.CustodyVersion, CustodyVersionAfter: i.CustodyVersion + 2, PreSourceSHA256: g.SourceSHA256, PreBookSHA256: g.BookSHA256,
		PostSourceSHA256: modeFixtureHashV3("d"), PostBookSHA256: modeFixtureHashV3("e"), DispatchNo: event.DispatchNo,
		NativeOutcomeSHA256: ownerModeDigestV3(nativeRaw), NativeEventSHA256: ownerModeDigestV3(eventRaw), Lots: []BI2XFeeBotNativeTerminalLotV1{}}
	raw := v8RawTest(t, terminal)
	return v, bi2xFeeBotNativeReturnV1{1, "BI2X_V8_BOT_OPEN_RETURN", raw, nativeRaw, eventRaw, ownerModeDigestV3(v.NativeArchive()), f.now}, terminal, f
}

func TestBI2XFeeBotMatchNativeReturnV1ZeroIsExactReleaseOnly(t *testing.T) {
	v, response, terminal := bi2xFeeBotZeroReturnFixtureV1(t)
	result, err := v.MatchNativeReturn(v8RawTest(t, response))
	if err != nil || result.Terminal.TerminalDisposition != "TERMINAL_ZERO_FILL" || result.Terminal.FilledQtyRaw != 0 ||
		result.Terminal.CanceledQtyRaw != terminal.RequestedQtyRaw || result.Terminal.ActualTakerFeeRaw != 0 || len(result.Terminal.Lots) != 0 ||
		!bytes.Equal(result.TerminalOriginalBytes, response.TerminalOriginalBytes) {
		t.Fatal("exact zero-fill reserve/release receipt not matched", err)
	}
	if got, err := v.MatchNativeReturn(response.NativeOutcomeOriginalBytes); err == nil || len(got.TerminalOriginalBytes) != 0 {
		t.Fatal("actor-blind V8 output reached BOT result stream")
	}
	for _, tc := range []struct {
		name string
		edit func(*BI2XFeeBotNativeTerminalV1)
	}{
		{"wrong-immutable-grant", func(t *BI2XFeeBotNativeTerminalV1) { t.GrantSHA256 = modeFixtureHashV3("a") }},
		{"wrong-active-worker", func(t *BI2XFeeBotNativeTerminalV1) { t.WorkerGeneration++ }},
		{"other-retained-root", func(t *BI2XFeeBotNativeTerminalV1) { t.RootSHA256 = modeFixtureHashV3("a") }},
		{"other-child-fence", func(t *BI2XFeeBotNativeTerminalV1) { t.DurableChildClaimSHA256 = modeFixtureHashV3("a") }},
		{"same-old-source", func(t *BI2XFeeBotNativeTerminalV1) { t.PostSourceSHA256 = t.PreSourceSHA256 }},
		{"second-dispatch", func(t *BI2XFeeBotNativeTerminalV1) { t.DispatchNo++ }},
		{"noncanonical-xid", func(t *BI2XFeeBotNativeTerminalV1) { t.TransactionID = "0042" }},
		{"phantom-lot", func(t *BI2XFeeBotNativeTerminalV1) {
			t.Lots = append(t.Lots, BI2XFeeBotNativeTerminalLotV1{LotID: "fake"})
		}},
		{"phantom-fee", func(t *BI2XFeeBotNativeTerminalV1) { t.ActualTakerFeeRaw++ }},
		{"phantom-fill", func(t *BI2XFeeBotNativeTerminalV1) { t.FilledQtyRaw++ }},
		{"misclassified-noop-as-positive", func(t *BI2XFeeBotNativeTerminalV1) { t.TerminalDisposition = "TERMINAL_WITH_FILL" }},
		{"incorrect-actual-custody-after", func(t *BI2XFeeBotNativeTerminalV1) { t.CustodyVersionAfter++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := terminal
			tc.edit(&changed)
			raw := response
			raw.TerminalOriginalBytes = v8RawTest(t, changed)
			if result, err := v.MatchNativeReturn(v8RawTest(t, raw)); err == nil || len(result.TerminalOriginalBytes) != 0 {
				t.Fatal("invalid BOT return produced native match")
			}
		})
	}
}

func TestBI2XFeeBotMatchNativeReturnV1ScopesArchiveAndEvent(t *testing.T) {
	v, response, terminal := bi2xFeeBotZeroReturnFixtureV1(t)
	r := response
	r.ArchiveObservedMillis = r.ArchiveObservedMillis / 1000 * 1000
	if _, err := v.MatchNativeReturn(v8RawTest(t, r)); err == nil {
		t.Fatal("original before signed mark was accepted")
	}
	r = response
	r.ArchiveSHA256 = modeFixtureHashV3("f")
	if _, err := v.MatchNativeReturn(v8RawTest(t, r)); err == nil {
		t.Fatal("unrelated retained native proof")
	}
	r = response
	var ev bi2xFeeBotNativeEventV1
	if err := json.Unmarshal(r.NativeEventOriginalBytes, &ev); err != nil {
		t.Fatal(err)
	}
	ev.WriterGeneration++
	r.NativeEventOriginalBytes = v8RawTest(t, ev)
	terminal.NativeEventSHA256 = ownerModeDigestV3(r.NativeEventOriginalBytes)
	r.TerminalOriginalBytes = v8RawTest(t, terminal)
	if _, err := v.MatchNativeReturn(v8RawTest(t, r)); err == nil {
		t.Fatal("rehashed event under another writer was accepted")
	}
}
