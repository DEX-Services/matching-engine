package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestAtomicFeeV5CumulativeTransportOriginalOnly(t *testing.T) {
	now := time.Now().Unix()
	i := modeFixturePlanV3(t)
	i.Intent.PostOnly = true
	i.Intent.TimeInForce = "GTC"
	i.Intent.QtyRaw = 100000000
	i.Intent.LimitPriceRaw = 10000000000
	i.Intent.MaxPriceRaw = i.Intent.LimitPriceRaw
	i.Intent.NotBeforeUnix = now - 10
	i.Intent.ExpiresUnix = now + 40
	i.ObservedUnix = now - 2
	i.ExpiresUnix = now + 30
	i.MatchableQtyRaw = 0
	i.Fills = []OwnerModeFillV3{}
	i.Remainder = nil
	modeFixtureBindIntentV3(t, &i)
	inner, e := EncodeOwnerModePlanV3(i)
	if e != nil {
		t.Fatal(e)
	}
	terms := feeTermsFixtureV1(i, i.Intent.OwnerID, i.Intent.PolicyRef, i.Intent.PolicySHA256)
	terms.ObservedUnix = now - 10
	terms.ExpiresUnix = now + 50
	tr, e := EncodeOwnerFeeTermsV1(terms)
	if e != nil {
		t.Fatal(e)
	}
	th := ownerModeDigestV3(tr)
	p := OwnerFeePlanV1{Version: 1, Lane: OwnerFeeLaneV1, InnerPlan: inner, InnerPlanSHA256: ownerModeDigestV3(inner), TakerTerms: tr, TakerTermsSHA256: th, OpeningFeeReserveRaw: 45000, Fills: []OwnerFeeFillV1{}}
	plan, e := EncodeOwnerFeeCurrentRecipientPlanProposalV1(p)
	if e != nil {
		t.Fatal(e)
	}
	outer := ownerModeDigestV3(plan)
	l, e := NewOwnerFeeRecoveryLeaseV5(i.Intent.Symbol, i.WriterID, i.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	leaseSHA := ownerModeDigestV3([]byte(l.token))
	mk := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	ck, rk, pk := mk(3), mk(4), mk(5)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sg := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	cp := feeRecoveryTestRawV5(t, OwnerFeeCheckpointManifestV5{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: i.CheckpointRef, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: now - 3, ExpiresUnix: now + 35})
	proof := OwnerFeeCurrentRecipientProofV1{Version: 1, Lane: OwnerFeeLaneV1, SignerRef: "recipient", OuterPlanSHA256: outer, InnerPlanSHA256: p.InnerPlanSHA256, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, LeaseSHA256: leaseSHA, CheckpointRef: i.CheckpointRef, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: now - 1, ExpiresUnix: i.ExpiresUnix}
	for _, r := range []OwnerFeeRecipientV1{*terms.Referral, terms.Treasury} {
		proof.Recipients = append(proof.Recipients, OwnerFeeCurrentRecipientV1{RecipientID: r.RecipientID, CustodyRef: r.CustodyRef, ApprovalRef: r.ApprovalRef, ApprovalSHA256: r.ApprovalSHA256, CustodyVersion: r.CustodyVersion, CustodySHA256: r.CustodySHA256, CreditedRaw: "0", TermsSHA256s: []string{th}})
	}
	sort.Slice(proof.Recipients, func(a, b int) bool { return proof.Recipients[a].RecipientID < proof.Recipients[b].RecipientID })
	pr, e := EncodeOwnerFeeCurrentRecipientProofV1(proof)
	if e != nil {
		t.Fatal(e)
	}
	request := AtomicFeeV5CurrentOpenRequest{Symbol: i.Intent.Symbol, Plan: plan, InnerOwnerSignature: make([]byte, 64), InnerPolicySignature: make([]byte, 64), CheckpointManifest: cp, CheckpointSignature: sg(ck, OwnerFeeCheckpointDomainV5, cp), InnerMakers: []AtomicV3MakerSignature{}, OuterOwnerSignature: make([]byte, 64), OuterPolicySignature: make([]byte, 64), TakerTermsSignature: make([]byte, 64), FeeMakers: []OwnerFeeMakerProofV1{}, CurrentRecipientProof: pr, CurrentRecipientSignature: sg(pk, OwnerFeeCurrentRecipientDomainV1, pr)}
	pol := OwnerFeeLegPolicyV1{OrderID: i.Intent.OrderID, OwnerID: i.Intent.OwnerID, CustodyRef: i.Intent.CustodyRef, Side: i.Intent.Side, PolicyRef: i.Intent.PolicyRef, PolicySHA256: i.Intent.PolicySHA256, TermsSHA256: th, LimitPriceRaw: i.Intent.LimitPriceRaw, CeilingRaw: i.Intent.MaxPriceRaw, Leverage: i.Intent.Leverage, PositionReserveRateRaw8: 2000000}
	before := OwnerFeeLegStateV1{0, i.Intent.CustodyVersion, i.Intent.CustodySHA256, "50000000", "0", 0, 0, 0, 0}
	after := OwnerFeeLegStateV1{1, i.Intent.CustodyVersion + 1, modeFixtureHashV3("e"), "50000000", "12045000", i.Intent.QtyRaw, 10000000, 2000000, 45000}
	reserve, _ := feeRecoveryTestOrderV5(t, outer, i.Reserve.EffectID, "reserve", i.Intent.QtyRaw, i.Intent.MaxPriceRaw, pol, before, after)
	original := feeRecoveryTestRawV5(t, OwnerFeeOutcomeV1{Version: 1, Lane: OwnerFeeLaneV1, OuterPlanSHA256: outer, InnerPlanSHA256: p.InnerPlanSHA256, Outcome: "COMMITTED", DecisionUnix: now - 1, WriterGeneration: i.WriterGeneration, RestingRaw: i.Intent.QtyRaw, Reserve: &reserve, Fills: []OwnerFeeOriginalV1{}, AtomicCommitRef: "fee-atomic-" + outer, DecisionEvidenceSHA256: modeFixtureHashV3("a")})
	calls := 0
	path := AtomicFeeV5CurrentOpenPath
	status := 200
	body := feeRecoveryTestRawV5(t, request)
	reply := original
	c := &AtomicFeeV5CumulativeClient{base: "https://synthetic-no-socket.invalid", symbol: i.Intent.Symbol, writer: i.WriterID, release: i.Intent.ReleaseRef, releaseEpoch: i.Intent.ReleaseEpoch, checkpointRef: "cp", recoveryRef: "recovery", recipientRef: "recipient", originalLeaseSHA: leaseSHA, checkpointKey: pub(ck), recoveryKey: pub(rk), recipientKey: pub(pk), http: &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, e := io.ReadAll(r.Body)
		if e != nil || r.Method != "POST" || r.URL.Path != path || r.GetBody != nil || r.Header.Get(WriterOwnerHeader) != l.owner || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || r.Header.Get("Content-Type") != "application/json" || !bytes.Equal(raw, body) {
			t.Fatal("synthetic exact request mismatch")
		}
		return atomicV3TestResponse(status, reply), nil
	})}}
	v, e := c.submitOpenOriginalWire(t.Context(), l, request, stockAttemptSyntheticWirePermitV1)
	if e != nil || calls != 1 || v.PlanSHA256() != outer {
		t.Fatal("exact native-style provisional original", e)
	}
	got, ok := v.UnverifiedOriginal()
	if !ok || !bytes.Equal(got, original) {
		t.Fatal("provisional raw changed")
	}
	status = 503
	v, e = c.submitOpenOriginalWire(t.Context(), l, request, stockAttemptSyntheticWirePermitV1)
	if e != ErrUnknown || calls != 2 || v.PlanSHA256() != outer {
		t.Fatal("ambiguous transport retried or lost identity", e)
	}
	if _, ok = v.UnverifiedOriginal(); ok {
		t.Fatal("fabricated original")
	}
	other := c.originalLeaseSHA
	c.originalLeaseSHA = modeFixtureHashV3("c")
	if _, e = c.submitOpenOriginalWire(t.Context(), l, request, stockAttemptSyntheticWirePermitV1); e == nil || calls != 2 {
		t.Fatal("wrong original lease reached send")
	}
	c.originalLeaseSHA = other
	status = 200
	path = AtomicFeeV5OpenOriginalPath
	body = feeRecoveryTestRawV5(t, AtomicFeeV5OriginalRequest{Symbol: c.symbol, PlanSHA256: outer})
	reply = []byte(`{"unsigned":true}`)
	raw, e := c.ReadOriginalOwnerFee(t.Context(), l, outer)
	if e != nil || calls != 3 || !bytes.Equal(raw, reply) {
		t.Fatal("raw read not preserved", e)
	}
	path = AtomicFeeV5OpenObservationPath
	postCP := feeRecoveryTestRawV5(t, OwnerFeeCheckpointManifestV5{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: "later", ReleaseRef: c.release, ReleaseEpoch: c.releaseEpoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: l.epoch, SourceSequence: i.CheckpointSequence + 1, BookSequence: i.BookSequence + 1, SourceSHA256: modeFixtureHashV3("d"), BookSHA256: modeFixtureHashV3("e"), ObservedUnix: now - 1, ExpiresUnix: now + 20})
	obs := AtomicFeeV5ObservationRequest{Symbol: c.symbol, Plan: plan, CurrentCheckpointManifest: postCP, CurrentCheckpointSignature: sg(ck, OwnerFeeCheckpointDomainV5, postCP)}
	body = feeRecoveryTestRawV5(t, obs)
	reply = []byte(`{}`)
	if _, e = c.ObserveOpenOriginal(t.Context(), l, obs); e == nil || calls != 4 {
		t.Fatal("unsigned original adopted or unexpected fallback", e)
	}
}
