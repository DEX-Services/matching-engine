package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"strings"
	"testing"
	"time"
)

type syntheticCumulativeFeePrestate struct {
	raw          []byte
	scope        futuresV2Scope
	calls        int
	changeSecond bool
}

func (r *syntheticCumulativeFeePrestate) ReadFeeNativePrestate(ctx context.Context, l wallet.OwnerFeeRecoveryLeaseV5) ([]byte, error) {
	if ctx.Err() != nil || !l.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	b := bytes.Clone(r.raw)
	if r.changeSecond && r.calls == 2 {
		b = append(b, ' ')
	}
	return b, nil
}
func TestFeeCumulativeFirstDispatchV5(t *testing.T) {
	t.Run("intact_exact_reopen", func(t *testing.T) { runFeeCumulativeFirstDispatchV5(t, false) })
	t.Run("tampered_pending_hold", func(t *testing.T) { runFeeCumulativeFirstDispatchV5(t, true) })
}
func runFeeCumulativeFirstDispatchV5(t *testing.T, tamper bool) {
	now := time.Now().UTC().Unix()
	s := standardExecutionScope()
	token := strings.Repeat("a", 43)
	l, e := wallet.NewOwnerFeeRecoveryLeaseV5(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	newHead := strings.Repeat("b", 64)
	i := wallet.OwnerModeIntentV3{Version: 3, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9, OwnerID: "fixture-owner", ClientID: "fixture-client", IntentRef: "intent", PolicyRef: "policy", PolicySHA256: d, CustodyRef: "custody", CustodyVersion: 3, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 100000000, Leverage: 10, LimitPriceRaw: 10000000000, MaxPriceRaw: 10000000000, PostOnly: true, NotBeforeUnix: now - 10, ExpiresUnix: now + 50}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	ih, e := wallet.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	oldRecipient := wallet.OwnerFeeRecipientV1{RecipientID: "treasury", CustodyRef: "treasury-custody", CustodyVersion: 1, CustodySHA256: d, ApprovalRef: "treasury-approval", ApprovalSHA256: d}
	terms := wallet.OwnerFeeTermsV1{Version: 1, Lane: wallet.OwnerFeeLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, OwnerID: i.OwnerID, PolicyRef: i.PolicyRef, PolicySHA256: i.PolicySHA256, ConfigurationRef: "fee-config", ConfigurationSHA256: d, GlobalMakerRateRaw8: 45000, GlobalTakerRateRaw8: 90000, AccountClass: "NORMAL", AccountClassRef: "normal", AccountClassSHA256: d, DiscountRaw8: 50000000, DiscountRef: "discount", DiscountSHA256: d, ReferralRef: "no-referral", ReferralSHA256: d, Treasury: oldRecipient, ObservedUnix: now - 10, ExpiresUnix: now + 60}
	termRaw, e := wallet.EncodeOwnerFeeTermsV1(terms)
	if e != nil {
		t.Fatal(e)
	}
	termSHA := v3RecoveryTestDigest(termRaw)
	mk := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	cpKey, prepKey, ownerKey, policyKey, recKey, recoveryKey := mk(3), mk(4), mk(5), mk(6), mk(7), mk(8)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	book := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 3, "orders": []any{}})
	bh := v3RecoveryTestDigest(book)
	oldOuter, oldReceipt, oldPosting := strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64)
	source := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 5, "bookSequence": 3, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "version": 3, "custodySha256": d}}, "positions": []any{}, "feeRecipients": []any{map[string]any{"symbol": s.Symbol, "recipientId": oldRecipient.RecipientID, "custodyRef": oldRecipient.CustodyRef, "approvalRef": oldRecipient.ApprovalRef, "approvalSha256": oldRecipient.ApprovalSHA256, "creditedRaw": "1000", "version": 5, "custodySha256": newHead}}, "effects": []any{map[string]any{"effectId": "exit-prior", "kind": "exit-close", "role": "", "outerPlanSha256": oldOuter, "receiptSha256": oldReceipt}}, "feePostings": []any{map[string]any{"effectId": "exit-prior", "role": "TAKER", "kind": "TREASURY", "recipientId": oldRecipient.RecipientID, "custodyRef": oldRecipient.CustodyRef, "creditRaw": 1, "versionAfter": 5, "outerPlanSha256": oldOuter, "postingSha256": oldPosting}}, "outcomes": []any{map[string]any{"outerPlanSha256": oldOuter, "outcomeSha256": oldReceipt}}, "outbox": []any{map[string]any{"outerPlanSha256": oldOuter, "eventSha256": d}}})
	sh := v3RecoveryTestDigest(source)
	pin := wallet.NativePlanPrestatePinV1{Version: 5, Lane: wallet.OwnerFeeLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 5, BookSequence: 3, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointSignerRef: "checkpoint", CheckpointSigner: pub(cpKey), ExpiresUnix: now + 40}
	cp := v3RecoveryTestJSON(t, wallet.NativePlanCheckpointV1{Version: 5, Lane: wallet.OwnerFeeLaneV1, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 5, BookSequence: 3, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 3, ExpiresUnix: now + 35})
	enc := base64.StdEncoding.EncodeToString
	read := v3RecoveryTestJSON(t, map[string]any{"version": 5, "lane": wallet.OwnerFeeLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 5, "bookSequence": 3, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": enc(source), "bookBytes": enc(book)})
	grant := v3RecoveryTestJSON(t, wallet.NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep", Intent: i, IntentSHA256: ih, PlanRef: "fresh-fee-plan", ApprovalRef: "approval", ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 5, BookSequence: 3, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "fresh-reserve", Fills: []wallet.NativePlanFillAllocationV1{}, TakerFeeTermsSHA256: termSHA, ObservedUnix: now - 1, ExpiresUnix: now + 30})
	in := standardNativePlanPreparationInput{checkpoint: cp, checkpointSignature: sign(cpKey, wallet.OwnerFeeCheckpointDomainV5, cp), grant: grant, grantSignature: sign(prepKey, wallet.NativePlanPreparationDomainV1, grant), preparationPin: wallet.NativePlanPreparationPinV1{SignerRef: "prep", GrantRef: "grant", IntentSHA256: ih, Signer: pub(prepKey)}, feeTerms: wallet.NativePlanPreparationTermsV1{Taker: termRaw, Makers: [][]byte{}}}
	reader := &syntheticCumulativeFeePrestate{raw: read, scope: s}
	binding, e := bindFeeNativePrestate(s, 9, pin, l, reader)
	if e != nil {
		t.Fatal(e)
	}
	if raw, e := binding.prepareCurrentFeeRecipient(t.Context(), in); e == nil || raw != nil {
		t.Fatal("old strict current prepare accepted cumulative image")
	}
	reader.calls = 0
	plan, e := binding.prepareCumulativeFee(t.Context(), in, nil)
	if e != nil || reader.calls != 2 {
		t.Fatal("actual cumulative next unsigned plan", e)
	}
	var p wallet.OwnerFeePlanV1
	if json.Unmarshal(plan, &p) != nil || !bytes.Equal(p.TakerTerms, termRaw) || p.OpeningFeeReserveRaw != 45000 {
		t.Fatal("original economics changed")
	}
	signer := wallet.OwnerFeeSignerPinV1{Ref: "recipient", Key: pub(recKey)}
	proof := wallet.OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: pin.Lane, SignerRef: signer.Ref, OuterPlanSHA256: v3RecoveryTestDigest(plan), InnerPlanSHA256: p.InnerPlanSHA256, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, LeaseSHA256: pin.LeaseSHA256, CheckpointRef: s.Checkpoint, SourceSequence: 5, BookSequence: 3, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now, ExpiresUnix: now + 30, Recipients: []wallet.OwnerFeeCurrentRecipientV1{{RecipientID: oldRecipient.RecipientID, CustodyRef: oldRecipient.CustodyRef, ApprovalRef: oldRecipient.ApprovalRef, ApprovalSHA256: oldRecipient.ApprovalSHA256, CustodyVersion: 5, CustodySHA256: newHead, CreditedRaw: "1000", TermsSHA256s: []string{termSHA}}}}
	pr, e := wallet.EncodeOwnerFeeCurrentRecipientProofV1(proof)
	if e != nil {
		t.Fatal(e)
	}
	approved := wallet.AtomicFeeV5CurrentOpenRequest{Symbol: s.Symbol, Plan: plan, InnerOwnerSignature: sign(ownerKey, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", p.InnerPlan), InnerPolicySignature: sign(policyKey, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", p.InnerPlan), CheckpointManifest: in.checkpoint, CheckpointSignature: in.checkpointSignature, InnerMakers: []wallet.AtomicV3MakerSignature{}, OuterOwnerSignature: sign(ownerKey, wallet.OwnerFeeOwnerDomainV1, plan), OuterPolicySignature: sign(policyKey, wallet.OwnerFeePlanDomainV1, plan), TakerTermsSignature: sign(policyKey, wallet.OwnerFeeTermsDomainV1, termRaw), FeeMakers: []wallet.OwnerFeeMakerProofV1{}, CurrentRecipientProof: pr, CurrentRecipientSignature: sign(recKey, wallet.OwnerFeeCurrentRecipientDomainV1, pr)}
	// A different complete native admission with independently signed
	// preparation, owner, policy and current fee recipient.
	otherIn := alternateStockPreparationFixtureV1(t, in, prepKey, "unrelated-fee-open")
	reader.calls = 0
	otherPlan, e := binding.prepareCumulativeFee(t.Context(), otherIn, nil)
	if e != nil || bytes.Equal(otherPlan, plan) || reader.calls != 2 {
		t.Fatal("alternate prepared plan", e)
	}
	var otherP wallet.OwnerFeePlanV1
	var otherRecipient wallet.OwnerFeeCurrentRecipientProofV1
	if json.Unmarshal(otherPlan, &otherP) != nil || json.Unmarshal(pr, &otherRecipient) != nil {
		t.Fatal("alternate fee fixture")
	}
	otherRecipient.OuterPlanSHA256 = v3RecoveryTestDigest(otherPlan)
	otherRecipient.InnerPlanSHA256 = otherP.InnerPlanSHA256
	otherRaw, e := wallet.EncodeOwnerFeeCurrentRecipientProofV1(otherRecipient)
	if e != nil {
		t.Fatal(e)
	}
	other := approved
	other.Plan = otherPlan
	other.InnerOwnerSignature = sign(ownerKey, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", otherP.InnerPlan)
	other.InnerPolicySignature = sign(policyKey, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", otherP.InnerPlan)
	other.OuterOwnerSignature = sign(ownerKey, wallet.OwnerFeeOwnerDomainV1, otherPlan)
	other.OuterPolicySignature = sign(policyKey, wallet.OwnerFeePlanDomainV1, otherPlan)
	other.CurrentRecipientProof = otherRaw
	other.CurrentRecipientSignature = sign(recKey, wallet.OwnerFeeCurrentRecipientDomainV1, otherRaw)
	if _, e = wallet.VerifyOwnerFeeCurrentRecipientProofV1(otherPlan, otherRaw, other.CurrentRecipientSignature, signer, pin.LeaseSHA256, time.Now().Unix()); e != nil {
		t.Fatal("alternate recipient proof", e)
	}
	journal, jpin, roster := engineStockAttemptFixtureV1(t, wallet.OwnerFeeLaneV1, pin)
	defer roster.Close()
	defer journal.Close()
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/fee-next/matcher", false)
	client, e := wallet.NewAtomicFeeV5CumulativeClient(wallet.AtomicFeeV5CumulativeClientConfig{Journal: journal, TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/fee-next/wallet", WriterURI: "spiffe://fixture.local/fee-next/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, ReleaseRef: s.Release, ReleaseEpoch: 9, CheckpointSignerRef: pin.CheckpointSignerRef, RecoverySignerRef: "recovery", OriginalRecipientSignerRef: signer.Ref, CheckpointSigner: pin.CheckpointSigner, RecoverySigner: pub(recoveryKey), OriginalRecipientSigner: signer.Key, OriginalLeaseSHA256: pin.LeaseSHA256})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	final := freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner", Key: pub(ownerKey)}}, Policy: freshNativeSignerPin{Ref: "policy", Key: pub(policyKey)}}
	badFinal := freshNativeFinalPins{Owners: final.Owners, Policy: freshNativeSignerPin{Ref: "other-policy", Key: pub(recoveryKey)}}
	if _, e := newStandardFreshFeeCumulativeOpening(binding, l, client, badFinal, freshNativeSignerPin{Ref: "prep", Key: pub(prepKey)}, signer); e == nil {
		t.Fatal("recovery key reused for final policy")
	}
	gate, e := newStandardFreshFeeCumulativeOpening(binding, l, client, final, freshNativeSignerPin{Ref: "prep", Key: pub(prepKey)}, signer)
	if e != nil {
		t.Fatal(e)
	}
	sends := 0
	gate.send = func(ctx context.Context, l wallet.OwnerFeeRecoveryLeaseV5, r wallet.AtomicFeeV5CurrentOpenRequest) (wallet.AtomicFeeV5SubmittedOriginal, error) {
		sends++
		if sha, kind, ok := journal.PendingOriginal(); !ok || kind != "V5_OPEN" || sha != standardV2PreflightDigest(r.Plan) || !client.MatchesRetainedStockOriginal(r.Plan) {
			t.Fatal("send before durable V5 OPEN identity")
		}
		if ctx.Err() != nil || !bytes.Equal(r.Plan, plan) || !bytes.Equal(r.CurrentRecipientProof, pr) {
			t.Fatal("one exact send")
		}
		return wallet.AtomicFeeV5SubmittedOriginal{}, wallet.ErrUnknown
	}
	reader.calls = 0
	bad := approved
	bad.OuterOwnerSignature = bytes.Clone(bad.OuterOwnerSignature)
	bad.OuterOwnerSignature[0] ^= 1
	if v, e := gate.submit(t.Context(), in, bad); e == nil || v != nil || reader.calls != 0 || sends != 0 {
		t.Fatal("bad final signature reached read")
	}
	bad = approved
	proof.Recipients[0].CreditedRaw = "1001"
	wrong, e := wallet.EncodeOwnerFeeCurrentRecipientProofV1(proof)
	if e != nil {
		t.Fatal(e)
	}
	bad.CurrentRecipientProof = wrong
	bad.CurrentRecipientSignature = sign(recKey, wallet.OwnerFeeCurrentRecipientDomainV1, wrong)
	if v, e := gate.submit(t.Context(), in, bad); e == nil || v != nil || reader.calls != 1 || sends != 0 {
		t.Fatal("signed but wrong actual current credited amount")
	}
	reader.calls = 0
	reader.changeSecond = true
	if v, e := gate.submit(t.Context(), in, approved); e == nil || v != nil || reader.calls != 2 || sends != 0 || gate.used {
		t.Fatal("changed current source dispatched")
	}
	reader.calls = 0
	reader.changeSecond = false
	pending, e := gate.submit(t.Context(), in, approved)
	if e != wallet.ErrUnknown || pending == nil || !gate.used || sends != 1 || reader.calls != 2 || !bytes.Equal(plan, pending.plan) {
		t.Fatal("one attempted native submission not held", e)
	}
	pending.plan[0] ^= 1
	again, e := gate.submit(t.Context(), in, approved)
	if e != wallet.ErrUnknown || again == nil || !bytes.Equal(again.plan, plan) || sends != 1 || reader.calls != 2 {
		t.Fatal("ambiguous send retried or original changed")
	}
	if v, e := gate.submit(t.Context(), otherIn, other); e != wallet.ErrUnknown || v != nil || reader.calls != 2 || sends != 1 {
		t.Fatal("different independently signed fee plan exposed pending", e)
	}
	second, e := newStandardFreshFeeCumulativeOpening(binding, l, client, final, freshNativeSignerPin{Ref: "prep", Key: pub(prepKey)}, signer)
	if e != nil {
		t.Fatal(e)
	}
	second.send = gate.send
	if v, e := second.submit(t.Context(), otherIn, other); e != wallet.ErrUnknown || v != nil || !second.used || reader.calls != 4 || sends != 1 {
		t.Fatal("unpersisted alternate fee claim exposed handle or sent", e)
	}
	if tamper {
		tamperStockAttemptFixtureV1(t, jpin)
		if v, e := gate.submit(t.Context(), in, approved); e != wallet.ErrUnknown || v != nil || reader.calls != 4 || sends != 1 {
			t.Fatal("tampered V5 OPEN journal exposed pending", e)
		}
		return
	}
	journal.Close()
	if v, e := gate.submit(t.Context(), in, approved); e != wallet.ErrUnknown || v != nil || reader.calls != 4 || sends != 1 {
		t.Fatal("closed V5 OPEN journal exposed pending", e)
	}
	reopened, e := wallet.OpenStockAttemptJournalV1(jpin)
	if e != nil {
		t.Fatal("actual reopen", e)
	}
	defer reopened.Close()
	if e = reopened.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	if sha, _, ok := reopened.PendingOriginal(); !ok || sha != standardV2PreflightDigest(plan) {
		t.Fatal("native unknown not retained across reopen")
	}
}
