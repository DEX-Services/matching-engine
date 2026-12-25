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

func sealSLPositiveReviewRosterV1(t *testing.T, g ConditionalSLNativeReadPinV1, rawGroup []byte, entries []SLIntentNativeCandidateV1, expiry, now int64) (ConditionalSLIntentRosterReviewPinV1, []byte) {
	t.Helper()
	p := ConditionalSLIntentRosterPinV1{Group: g.Scope, RosterApprovalRef: "separate-roster-approval", RosterSignerRef: "separate-roster-signer", RosterKeySHA256: ownerModeDigestV3(protectPinV1(21, "roster").Key), ExpiresUnix: expiry}
	h := g.Scope.Head
	a := slIntentRosterApprovalV1{1, p.RosterApprovalRef, g.Scope.GroupRef, g.Scope.ArmSHA256, h.CheckpointRef, g.Scope.ReadApprovalSHA256, h.WriterID, h.WriterGeneration, h.LeaseSHA256, "bitdx_futures_v2_atomic_exit_recovery_reader", expiry}
	ar := recoveryJSONV3(t, a)
	sig := bytes.Repeat([]byte{21}, 64)
	p.RosterApprovalSHA256 = ownerModeDigestV3(ar)
	p.RosterSignatureSHA256 = ownerModeDigestV3(sig)
	kd, _ := hex.DecodeString(p.RosterKeySHA256)
	entries = append([]SLIntentNativeCandidateV1{}, entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].IntentSHA256 < entries[j].IntentSHA256 })
	v := SLIntentNativeRosterV1{Version: 1, GroupRef: g.Scope.GroupRef, ArmSHA256: g.Scope.ArmSHA256, Head: h, RosterApprovalSHA256: p.RosterApprovalSHA256, PositiveOnly: true, Intents: entries}
	raw, e := EncodeConditionalSLIntentRosterReadbackV1(ConditionalSLIntentRosterReadbackV1{rawGroup, recoveryJSONV3(t, v), ar, p.RosterSignerRef, kd, sig}, p, now)
	if e != nil {
		t.Fatal("native positive roster raw", e)
	}
	return ConditionalSLIntentRosterReviewPinV1{p, g, ownerModeDigestV3(raw), rnTestHash("independent roster read proof")}, raw
}

func TestConditionalSLVerifiedPositiveRosterHoldV1(t *testing.T) {
	gp, r, current, old, arm, opening, openingPlan := slFullReadFixtureV1(t)
	now := time.Now().UTC().Unix()
	rg, e := EncodeConditionalSLOriginalReadbackV1(r, gp.Scope, now)
	if e != nil {
		t.Fatal(e)
	}
	g, h := arm.grant, arm.proposal.Head
	var n conditionalSLNativeArmV1
	if !rnDecodeV1(r.GroupArmNativeOriginal, &n, 16384) {
		t.Fatal("native arm")
	}
	c := old.custody[g.OwnerID]
	state := ConditionalProtectionStateV1{Version: 1, SignerRef: arm.pins.Group.Ref, ArmSHA256: gp.Scope.ArmSHA256, GroupRef: n.GroupRef, GroupVersion: 1, StopLossOrderID: n.StopLossOrderID, TakeProfitState: "NONE", StopLossState: "ARMED", OwnerID: g.OwnerID, LotID: g.LotID, PositionVersion: n.PositionVersion, PositionQtyRaw: n.ProtectedQtyRaw, ProtectedRemainingRaw: n.ProtectedQtyRaw, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, Head: h, ObservedUnix: 111, ExpiresUnix: 125}
	sr := recoveryJSONV3(t, state)
	ss := protectSignV1(3, ConditionalProtectionStateDomainV1, sr)
	mark := ConditionalProtectionMarkV1{Version: 1, SignerRef: arm.pins.Mark.Ref, Head: h, FrameSHA256: modeFixtureHashV3("f"), PriceRaw: g.StopLossRaw, SourceMS: 114000, ObservedMS: 114500, ExpiresMS: 118000}
	mr := recoveryJSONV3(t, mark)
	ms := protectSignV1(4, ConditionalProtectionMarkDomainV1, mr)
	op, e := DecodeOwnerModePlanV3(openingPlan)
	if e != nil {
		t.Fatal(e)
	}
	leg := func(side, policy, pd string, price int64) AtomicV3ExitLeg {
		l := old.lots[g.TradeID+":"+side]
		c := old.custody[l.Account]
		basis, _ := l.EntryNotionalRaw.Int64()
		return AtomicV3ExitLeg{OwnerID: l.Account, OrderID: l.OriginOrderID, LotID: l.ID, Side: side, Version: l.Version, QtyRaw: l.QtyRaw, RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, EntryNotionalRaw: basis, CustodyRef: c.CustodyRef, CustodyVersion: c.Version, CustodySHA256: c.CustodySHA256, PolicyRef: policy, PolicySHA256: pd, InstructionRef: "close-" + side, LimitRaw: price}
	}
	a, b := leg("LONG", g.PolicyRef, g.PolicySHA256, g.StopMarketWorstRaw), leg("SHORT", "maker-policy", op.Fills[0].MakerPolicySHA256, g.StopLossRaw)
	pool := old.custody["pool-owner"]
	plan := AtomicV3ExitPlan{Version: 3, ActionRef: "exit-roster-first", EffectID: "exit-roster-first-effect", Kind: "PARTIAL_PAIRED_CLOSE", ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, ApprovalRef: "fixture-approval", ApprovalSHA256: modeFixtureHashV3("a"), CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: 112, ExpiresUnix: 124, First: a, Second: &b, Clearing: &AtomicV3ExitClearing{OwnerID: pool.OwnerID, CustodyRef: pool.CustodyRef, Version: pool.Version, CustodySHA256: pool.CustodySHA256, FundedRaw: 100000000, PrincipalRaw: 100000000}, PriceRaw: g.StopLossRaw, MakerSide: "SHORT", TradeID: "first-roster-trade", MatchEvidenceRef: "actual-fixture-match", MatchEvidenceSHA256: modeFixtureHashV3("b"), CloseQtyRaw: 100000000}
	proofs := ConditionalSLNativeTerminalPinV1{Long: protectPinV1(14, "exit-long"), Short: protectPinV1(15, "exit-short"), Policy: protectPinV1(16, "exit-policy"), Clearing: protectPinV1(17, "exit-clearing"), Match: protectPinV1(18, "exit-match")}
	create := func(p AtomicV3ExitPlan) (SLIntentNativeCandidateV1, VerifiedConditionalIntentV1) {
		raw, e := EncodeAtomicV3ExitPlan(p)
		if e != nil {
			t.Fatal(e)
		}
		pending, e := PrepareConditionalProtectionIntentV1(old, arm, sr, ss, mr, ms, raw, "SL", 115000)
		if e != nil {
			t.Fatal(e)
		}
		rows := []conditionalSLExitProofRowV1{}
		for j, k := range []OwnerFeeSignerPinV1{proofs.Long, proofs.Short, proofs.Policy, proofs.Clearing, proofs.Match} {
			role := []string{"LONG", "SHORT", "POLICY", "CLEARING", "MATCH"}[j]
			owner := []string{a.OwnerID, b.OwnerID, "", pool.OwnerID, ""}[j]
			rows = append(rows, conditionalSLExitProofRowV1{Role: role, OwnerID: owner, SignerRef: k.Ref, KeySHA256: ownerModeDigestV3(k.Key), Signature: protectSignV1(byte(14+j), "BITDX_FUTURES_V3_EXIT_V1/"+role+"\n", raw)})
		}
		pr := recoveryJSONV3(t, rows)
		gk, _ := hex.DecodeString(ownerModeDigestV3(arm.pins.Group.Key))
		mk, _ := hex.DecodeString(ownerModeDigestV3(arm.pins.Mark.Key))
		return SLIntentNativeCandidateV1{IntentSHA256: ownerModeDigestV3(pending.raw), GroupVersion: 1, ActionRef: p.ActionRef, EffectID: p.EffectID, ClosePlanSHA256: ownerModeDigestV3(raw), ProofSHA256: ownerModeDigestV3(pr), IntentOriginal: pending.raw, StateOriginal: sr, StateKeyDigest: gk, StateSignature: ss, MarkOriginal: mr, MarkKeyDigest: mk, MarkSignature: ms, ClosePlanOriginal: raw, CloseProofsOriginal: pr, ApprovalUntilMicros: 118000000, PlanApprovalUntilMicros: 124000000, Status: "ADMITTED_UNRESOLVED"}, pending
	}
	one, pending := create(plan)
	plan.ActionRef = "exit-roster-second"
	plan.EffectID = "exit-roster-second-effect"
	plan.TradeID = "second-roster-trade"
	two, _ := create(plan)
	scope, raw := sealSLPositiveReviewRosterV1(t, gp, rg, []SLIntentNativeCandidateV1{one, two}, now+40, now)
	v, e := VerifyConditionalSLIntentRosterV1(raw, scope, current, old, arm, opening, openingPlan, now)
	if e != nil {
		t.Fatal("actual verified positive roster", e)
	}
	got, ok := v.Review(now)
	if !ok || len(got.Entries) != 2 || got.AbsenceProven || got.StateSigningAuthorized || !got.PositiveOnly {
		t.Fatal("positive only result")
	}
	for _, x := range got.Entries {
		if x.Status != "ADMITTED_UNRESOLVED_HOLD" || x.ExpiresMS >= now*1000 {
			t.Fatal("expired unresolved omitted or promoted")
		}
	}
	proofs.CloseProofsSHA256 = one.ProofSHA256
	entry, e := VerifyConditionalSLRosterCandidateV1(v, pending, proofs, now)
	if e != nil || entry.Status != "ADMITTED_UNRESOLVED_HOLD" {
		t.Fatal("exact old admitted candidate hold", e)
	}
	if _, e = VerifyConditionalSLRosterConsumedOriginalV1(v, pending, AtomicV3VerifiedExitRecovery{}, proofs, now); e == nil {
		t.Fatal("unresolved raw cannot resolve")
	}
	// Concrete transport two identical raw positive reads, no writer token.
	calls := 0
	client := &ConditionalSLIntentRosterClientV1{scope: scope.Scope, target: "https://127.0.0.1:443" + ConditionalSLIntentRosterPathV1, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(ConditionalSLIntentRosterRequestV1{gp.Scope.Head.Symbol, gp.Scope.GroupRef})
		if req.URL.Path != ConditionalSLIntentRosterPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("fixed scope")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
	})}}
	if _, e = client.ReadAndVerifyRoster(context.Background(), scope, current, old, arm, opening, openingPlan); e != nil || calls != 2 {
		t.Fatal("two raw readbacks", e, calls)
	}
	empty, emptyRaw := sealSLPositiveReviewRosterV1(t, gp, rg, []SLIntentNativeCandidateV1{}, now+40, now)
	none, e := VerifyConditionalSLIntentRosterV1(emptyRaw, empty, current, old, arm, opening, openingPlan, now)
	if e != nil {
		t.Fatal(e)
	}
	out, ok := none.Review(now)
	if !ok || out.AbsenceProven || out.StateSigningAuthorized || len(out.Entries) != 0 {
		t.Fatal("empty cannot prove absence")
	}
}
