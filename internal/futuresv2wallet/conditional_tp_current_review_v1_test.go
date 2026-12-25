package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"testing"
	"time"
)

func sealTPCurrentV1(t *testing.T, base NativePlanVerifiedPrestateV1, book, source []byte, protection []StockConditionalBookRowV1, expiry, now int64) (ConditionalTPCurrentReviewPinV1, []byte) {
	t.Helper()
	h := conditionalHeadV1(base)
	rows := append([]StockConditionalBookRowV1{}, protection...)
	for _, x := range base.currentRows {
		rows = append(rows, StockConditionalBookRowV1{Kind: "ORDINARY_OPEN", ID: x.ID, OwnerID: x.Account, Side: x.Side, PriceRaw: x.PriceRaw, RemainingRaw: x.RemainingRaw, CreatedNS: x.CreatedNS, OrderVersion: x.Version})
	}
	sort.Slice(rows, func(i, j int) bool { return stockConditionalFIFOOrderV1(rows[i], rows[j]) })
	combined := stockConditionalBookImageV1{Version: 1, Type: StockConditionalCombinedBookTypeV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, BaseSourceSequence: h.SourceSequence, BaseBookSequence: h.BookSequence, BaseSourceSHA256: h.SourceSHA256, BaseBookSHA256: h.BookSHA256, ConditionalSequence: 7, Orders: []json.RawMessage{}}
	for _, r := range rows {
		combined.Orders = append(combined.Orders, recoveryJSONV3(t, r))
	}
	cb := recoveryJSONV3(t, combined)
	key := ownerModeDigestV3(protectPinV1(14, "combined").Key)
	kd, _ := hex.DecodeString(key)
	// Exact externally retained synthetic evidence; no invented domain.
	signature := bytes.Repeat([]byte{14}, 64)
	p := ConditionalTPCurrentPinV1{Head: h, CombinedCheckpointRef: "combined-cp", ConditionalSequence: 7, CombinedBookSHA256: ownerModeDigestV3(cb), CombinedSignerRef: "independent-combined", CombinedSignerKeySHA256: key, CombinedSignatureSHA256: ownerModeDigestV3(signature), ExpiresUnix: expiry}
	cp := tpCombinedCheckpointV1{1, ConditionalTPCombinedTypeV1, p.CombinedCheckpointRef, h.CheckpointRef, h.ReleaseRef, h.ReleaseEpoch, h.Symbol, h.WriterID, h.WriterGeneration, h.LeaseSHA256, h.SourceSequence, h.BookSequence, h.SourceSHA256, h.BookSHA256, p.ConditionalSequence, p.CombinedBookSHA256, p.CombinedSignerRef, p.CombinedSignerKeySHA256, p.ExpiresUnix}
	cpr := recoveryJSONV3(t, cp)
	p.CombinedCheckpointSHA256 = ownerModeDigestV3(cpr)
	r := ConditionalTPCurrentReadbackV1{book, source, cb, cpr, p.CombinedSignerRef, kd, signature}
	raw, e := EncodeConditionalTPCurrentReadbackV1(r, p, now)
	if e != nil {
		t.Fatal("native current raw", e)
	}
	roster := recoveryJSONV3(t, protection)
	return ConditionalTPCurrentReviewPinV1{p, ownerModeDigestV3(raw), rnTestHash("independent original combined checkpoint proof"), ownerModeDigestV3(roster), rnTestHash("independent complete protective roster proof")}, raw
}
func TestConditionalTPVerifiedCurrentAndMatchProposalV1(t *testing.T) {
	f, p, o, _ := protectOpeningV1(t)
	opening, e := f.verify(t)
	if e != nil {
		t.Fatal(e)
	}
	base := protectPrestateV1(t, f.r, f.pin.CurrentCheckpointRef, 110, 115)
	pins := ConditionalProtectionPinsV1{Owner: protectPinV1(1, "conditional-owner"), Policy: protectPinV1(2, "conditional-policy"), Group: protectPinV1(3, "conditional-group"), Mark: protectPinV1(4, "conditional-mark"), OwnerID: p.Intent.OwnerID, OriginalRecoveryRef: f.pin.RecoverySignerRef, OriginalRecoveryKeySHA256: ownerModeDigestV3(f.pin.RecoverySigner), EntryReferenceSHA256: modeFixtureHashV3("c")}
	g := ConditionalProtectionArmGrantV1{Version: 1, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, Symbol: p.Intent.Symbol, OwnerID: p.Intent.OwnerID, ParentOrderID: p.Intent.OrderID, TradeID: p.Fills[0].TradeID, LotID: p.Fills[0].TradeID + ":LONG", PositionSide: "LONG", OpeningPlanSHA256: f.r.PlanSHA256, OpeningOutcomeSHA256: f.r.OutcomeSHA256, OpeningReceiptSHA256: o.Fills[0].ReceiptSHA256, EntryReferenceRaw: 10000000000, EntryReferenceSHA256: pins.EntryReferenceSHA256, TakeProfitRaw: 11000000000, StopLossRaw: 9000000000, StopMarketWorstRaw: 8000000000, MaxPriceRaw: 15000000000, TickRaw: 100000000, PolicyRef: p.Intent.PolicyRef, PolicySHA256: p.Intent.PolicySHA256, ObservedUnix: 110, ExpiresUnix: 125}
	grant, e := EncodeConditionalProtectionArmGrantV1(g)
	if e != nil {
		t.Fatal(e)
	}
	arm, e := VerifyConditionalProtectionArmV1(base, opening, f.plan, grant, protectSignV1(1, ConditionalProtectionArmDomainV1+"owner\n", grant), protectSignV1(2, ConditionalProtectionArmDomainV1+"policy\n", grant), pins, 115)
	if e != nil {
		t.Fatal(e)
	}
	h := conditionalHeadV1(base)
	l, c := base.lots[g.LotID], base.custody[g.OwnerID]
	state := ConditionalProtectionStateV1{Version: 1, SignerRef: pins.Group.Ref, ArmSHA256: ownerModeDigestV3(arm.raw), GroupRef: arm.proposal.GroupRef, GroupVersion: 1, TakeProfitOrderID: "native-tp", StopLossOrderID: "native-sl", TakeProfitState: "RESTING", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: l.Version, PositionQtyRaw: l.QtyRaw, ProtectedRemainingRaw: l.QtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, Head: h, ObservedUnix: 111, ExpiresUnix: 125}
	rawState := recoveryJSONV3(t, state)
	leg := func(side, policy, pd string) AtomicV3ExitLeg {
		l := base.lots[g.TradeID+":"+side]
		c := base.custody[l.Account]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: policy, PolicySHA256: pd, InstructionRef: "close-" + side, LimitRaw: g.TakeProfitRaw}
	}
	a, b := leg("LONG", g.PolicyRef, g.PolicySHA256), leg("SHORT", "maker-policy", p.Fills[0].MakerPolicySHA256)
	pool := base.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-tp-match", EffectID: "exit-tp-match-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: g.TakeProfitRaw, MakerSide: "LONG", TradeID: "tp-match-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	pr, e := EncodeAtomicV3ExitPlan(plan)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := PrepareConditionalProtectionIntentV1(base, arm, rawState, protectSignV1(3, ConditionalProtectionStateDomainV1, rawState), nil, nil, pr, "TP", 115000)
	if e != nil {
		t.Fatal("exact synthetic current TP intent", e)
	}
	protection := []StockConditionalBookRowV1{{Kind: "REDUCE_ONLY_PROTECTION", ID: state.TakeProfitOrderID, OwnerID: g.OwnerID, Side: "SHORT", PriceRaw: g.TakeProfitRaw, RemainingRaw: l.QtyRaw, CreatedNS: 999, OrderVersion: state.GroupVersion, GroupRef: state.GroupRef, LotID: l.ID, LotVersion: l.Version, RiskReducing: true}}
	cp, raw := sealTPCurrentV1(t, base, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), protection, 125, 115)
	v, e := VerifyConditionalTPCurrentV1(raw, cp, base, protection, 115)
	if e != nil {
		t.Fatal("independent complete current", e)
	}
	taker := ConditionalTPUnencumberedTakerPinV1{Head: h, CombinedCheckpointRef: cp.Scope.CombinedCheckpointRef, CombinedBookSHA256: cp.Scope.CombinedBookSHA256, OwnerID: b.OwnerID, LotID: b.LotID, LotVersion: b.Version, RequestedQtyRaw: 100000000, ClosePlanSHA256: ownerModeDigestV3(pr), IndependentNoProtectionProofSHA256: rnTestHash("actual external no SL or TP proof")}
	proposal, e := PrepareConditionalTPMatchV1(v, pending, pr, taker, 115000)
	if e != nil {
		t.Fatal("exact unsigned match proposal", e)
	}
	var m ConditionalTPMatchProposalV1
	if !ownerModeDecodeV3(proposal, &m, 8192) || m.Type != "ACTUAL_PAIRED_TP_MATCH" || m.ActualQtyRaw != 100000000 || m.ActualPriceRaw != 11000000000 || m.MakerOrderID != "native-tp" {
		t.Fatal("actual first paired TP match shape")
	}
	bad := taker
	bad.IndependentNoProtectionProofSHA256 = ""
	if _, e = PrepareConditionalTPMatchV1(v, pending, pr, bad, 115000); e == nil {
		t.Fatal("no proof of other dormant protection")
	}
	bad = taker
	bad.RequestedQtyRaw++
	if _, e = PrepareConditionalTPMatchV1(v, pending, pr, bad, 115000); e == nil {
		t.Fatal("one atom quantity mismatch")
	}
	omitted := []StockConditionalBookRowV1{}
	cp2, omittedRaw := sealTPCurrentV1(t, base, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), omitted, 125, 115)
	cp2.ProtectionRosterSHA256 = cp.ProtectionRosterSHA256
	if _, e = VerifyConditionalTPCurrentV1(omittedRaw, cp2, base, protection, 115); e == nil {
		t.Fatal("independently repinned combined missing actual protection")
	}
	// Different signed manifest key but same base signer forbidden.
	cp.Scope.CombinedSignerRef = base.pin.CheckpointSignerRef
	if _, e = VerifyConditionalTPCurrentV1(raw, cp, base, protection, 115); e == nil {
		t.Fatal("combined base signer overlap")
	}
}
func TestConditionalTPCurrentTwoReadScopeV1(t *testing.T) {
	_, _, base, _, _, _, _ := slFullReadFixtureV1(t)
	f, _, _, _ := protectOpeningV1(t)
	now := time.Now().UTC().Unix()
	scope, raw := sealTPCurrentV1(t, base, mustDecodeRecoveryFixtureV3(f.r.PostBookBytes), mustDecodeRecoveryFixtureV3(f.r.PostSourceBytes), []StockConditionalBookRowV1{}, now+40, now)
	calls := 0
	c := &ConditionalTPCurrentClientV1{scope: scope.Scope, target: "https://127.0.0.1:443" + ConditionalTPCurrentPathV1, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(ConditionalTPCurrentRequestV1{scope.Scope.Head.Symbol, scope.Scope.CombinedCheckpointRef})
		if req.URL.Path != ConditionalTPCurrentPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("read request scope")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
	})}}
	v, e := c.ReadAndVerifyCurrent(context.Background(), scope, base, []StockConditionalBookRowV1{})
	if e != nil || calls != 2 {
		t.Fatal("two identical protected current reads", e, calls)
	}
	if _, ok := v.CurrentRows(now); !ok {
		t.Fatal("current expired unexpectedly")
	}
	if _, e = c.ReadAndVerifyCurrent(context.Background(), scope, base, nil); e == nil {
		t.Fatal("nil expected roster treated as empty")
	}
}
