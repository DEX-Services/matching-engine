package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAtomicFeeV5ExitTransportUnknownAndOriginalOnly(t *testing.T) {
	f := newFeeExitFixtureV5(t, "CANCEL")
	p, _ := DecodeOwnerFeeExitPlanV1(f.plan)
	i, _ := DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	now := time.Now().Unix()
	i.ObservedUnix = now - 3
	i.ExpiresUnix = now + 30
	p.InnerExitPlan, _ = EncodeAtomicV3ExitPlan(i)
	p.InnerExitPlanSHA256 = ownerModeDigestV3(p.InnerExitPlan)
	plan, e := EncodeOwnerFeeExitPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	l, e := NewOwnerFeeRecoveryLeaseV5(i.Symbol, i.WriterID, i.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	rk := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	cp := feeRecoveryTestRawV5(t, OwnerFeeCheckpointManifestV5{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: i.CheckpointRef, ReleaseRef: i.ReleaseRef, ReleaseEpoch: i.ReleaseEpoch, Symbol: i.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, SourceSequence: i.SourceSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceSHA256, BookSHA256: i.BookSHA256, ObservedUnix: now - 4, ExpiresUnix: now + 40})
	req := AtomicFeeV5ExitRequest{Symbol: i.Symbol, Plan: plan, InnerFirstSignature: make([]byte, 64), InnerPolicySignature: make([]byte, 64), OuterFirstSignature: make([]byte, 64), OuterPolicySignature: make([]byte, 64), CheckpointManifest: cp, CheckpointSignature: ed25519.Sign(ck, append([]byte(OwnerFeeCheckpointDomainV5), cp...))}
	path := AtomicFeeV5ExitPath
	body := feeRecoveryTestRawV5(t, req)
	calls := 0
	reply := []byte("{}")
	status := 200
	c := &AtomicFeeV5ExitClient{base: "https://synthetic-no-socket.invalid", symbol: i.Symbol, writer: i.WriterID, release: i.ReleaseRef, releaseEpoch: i.ReleaseEpoch, checkpointRef: "checkpoint", recoveryRef: "recovery", checkpointKey: ck.Public().(ed25519.PublicKey), recoveryKey: rk.Public().(ed25519.PublicKey), http: &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		actual, e := io.ReadAll(r.Body)
		if e != nil || r.Method != "POST" || r.URL.Path != path || r.GetBody != nil || r.Header.Get(WriterOwnerHeader) != l.owner || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || !bytes.Equal(actual, body) {
			t.Fatal("unexpected transport")
		}
		return atomicV3TestResponse(status, reply), nil
	})}}
	bad := req
	bad.CurrentRecipientSignature = make([]byte, 64)
	if _, e := c.submitExitOriginalWire(t.Context(), l, bad, stockAttemptSyntheticWirePermitV1); e == nil || calls != 0 {
		t.Fatal("cancel recipient proof reached transport")
	}
	pending, e := c.submitExitOriginalWire(t.Context(), l, req, stockAttemptSyntheticWirePermitV1)
	if e != ErrUnknown || pending.PlanSHA256() != ownerModeDigestV3(plan) || calls != 1 {
		t.Fatal("unknown original not preserved", e)
	}
	if b, ok := pending.UnverifiedOriginal(); ok || b != nil {
		t.Fatal("invalid receipt accepted")
	}
	path = AtomicFeeV5ExitOriginalPath
	body = feeRecoveryTestRawV5(t, AtomicFeeV5ExitOriginalRequest{Symbol: i.Symbol, PlanSHA256: pending.PlanSHA256()})
	f.r.OuterPlanSHA256 = pending.PlanSHA256()
	reply = feeRecoveryTestRawV5(t, f.r)
	got, e := c.ReadOriginalOwnerFeeExit(t.Context(), l, pending.PlanSHA256())
	if e != nil || !bytes.Equal(got, reply) || calls != 2 {
		t.Fatal("exact unsigned original reader", e)
	}
	f.r.Kind = "WHOLE_PAIRED_CLOSE"
	reply = feeRecoveryTestRawV5(t, f.r)
	if b, e := c.ReadOriginalOwnerFeeExit(t.Context(), l, pending.PlanSHA256()); e == nil || b != nil || calls != 3 {
		t.Fatal("cancel-only read exposed close")
	}
	path = AtomicFeeV5ExitObservationPath
	obs := AtomicFeeV5ExitObservationRequest{Symbol: i.Symbol, Plan: plan, CurrentCheckpointManifest: cp, CurrentCheckpointSignature: req.CheckpointSignature}
	body = feeRecoveryTestRawV5(t, obs)
	reply = []byte("{}")
	if _, e := c.ObserveExitOriginal(t.Context(), l, obs); e == nil || calls != 4 {
		t.Fatal("unsigned observation promoted")
	}
}
