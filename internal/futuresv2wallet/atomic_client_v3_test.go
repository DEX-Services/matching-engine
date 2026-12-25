package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// In-memory synthetic transport only. No socket, actual wallet or custody.
type atomicV3TestRoundTripper func(*http.Request) (*http.Response, error)

func (f atomicV3TestRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func atomicV3TestResponse(status int, raw []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}
}
func atomicV3TestClient(t *testing.T, pin OwnerModeRecoveryPinV3, recovery ed25519.PrivateKey, rt atomicV3TestRoundTripper) (*AtomicV3Client, Lease, ed25519.PrivateKey) {
	t.Helper()
	ck := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
	l, e := NewLease(pin.Symbol, pin.WriterID, pin.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	return &AtomicV3Client{base: "https://not-a-real-wallet.invalid", symbol: pin.Symbol, writer: pin.WriterID, release: pin.ReleaseRef, releaseEpoch: pin.ReleaseEpoch, checkpointRef: "fixture-checkpoint-role", recoveryRef: "fixture-recovery-role", checkpointKey: bytes.Clone(ck.Public().(ed25519.PublicKey)), recoveryKey: bytes.Clone(recovery.Public().(ed25519.PublicKey)), http: &http.Client{Transport: rt}}, l, ck
}
func atomicV3TestCheckpoint(t *testing.T, c *AtomicV3Client, l Lease, k ed25519.PrivateKey, ref string, source, book int64, sh, bh string) ([]byte, []byte) {
	t.Helper()
	now := time.Now().Unix()
	raw := recoveryJSONV3(t, AtomicV3TransportCheckpoint{Version: 3, CheckpointRef: ref, ReleaseRef: c.release, ReleaseEpoch: c.releaseEpoch, Symbol: c.symbol, WriterID: c.writer, WriterGeneration: l.epoch, SourceSequence: source, BookSequence: book, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 5, ExpiresUnix: now + 60})
	return raw, ed25519.Sign(k, append([]byte(atomicV3CheckpointDomain), raw...))
}
func atomicV3TestAssertRequest(t *testing.T, r *http.Request, l Lease, path string, body []byte) {
	t.Helper()
	raw, e := io.ReadAll(r.Body)
	if e != nil || r.Method != "POST" || r.URL.Path != path || r.URL.RawQuery != "" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" || r.Header.Get(WriterOwnerHeader) != l.owner || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || r.Header.Get("Idempotency-Key") != "" || !bytes.Equal(raw, body) {
		t.Fatal("private exact request mismatch")
	}
}
func TestAtomicV3ClientOneDispatchOriginalOnly(t *testing.T) {
	now := time.Now().Unix()
	p := modeFixturePlanV3(t)
	p.ObservedUnix, p.ExpiresUnix = now-2, now+20
	p.Intent.NotBeforeUnix, p.Intent.ExpiresUnix = now-4, now+30
	modeFixtureBindIntentV3(t, &p)
	raw, e := EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	out := modeFixtureOutcomeV3(t, p)
	out.AtomicCommitRef = "atomic-" + ownerModeDigestV3(raw)
	original, e := EncodeOwnerModeOutcomeV3(out, p)
	if e != nil {
		t.Fatal(e)
	}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	var calls int
	var requestBytes []byte
	var l Lease
	var status = 200
	var reply = original
	c, lease, ck := atomicV3TestClient(t, OwnerModeRecoveryPinV3{Symbol: p.Intent.Symbol, WriterID: p.WriterID, ReleaseRef: p.Intent.ReleaseRef, ReleaseEpoch: p.Intent.ReleaseEpoch, WriterGeneration: p.WriterGeneration}, key, func(r *http.Request) (*http.Response, error) {
		calls++
		atomicV3TestAssertRequest(t, r, l, AtomicV3OpenPath, requestBytes)
		return atomicV3TestResponse(status, reply), nil
	})
	l = lease
	checkpoint, sig := atomicV3TestCheckpoint(t, c, l, ck, p.CheckpointRef, p.CheckpointSequence, p.BookSequence, p.SourceHeadSHA256, p.BookHeadSHA256)
	r := AtomicV3OpenRequest{Symbol: c.symbol, Plan: raw, OwnerSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: checkpoint, CheckpointSignature: sig, Makers: []AtomicV3MakerSignature{{EffectID: p.Fills[0].Effect.EffectID, Signature: make([]byte, 64)}}}
	requestBytes = recoveryJSONV3(t, r)
	v, e := c.submitOpenOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1)
	if e != nil || calls != 1 || v.PlanSHA256() != ownerModeDigestV3(raw) {
		t.Fatal("one native original", e)
	}
	got, ok := v.UnverifiedOriginal()
	if !ok || !bytes.Equal(got, original) || !v.MatchesObservedOriginal(v.PlanSHA256(), "OPEN", original) {
		t.Fatal("original bytes lost")
	}
	got[0] ^= 1
	if v.MatchesObservedOriginal(v.PlanSHA256(), "OPEN", got) {
		t.Fatal("conflicting signed original accepted")
	}
	status = 503
	u, e := c.submitOpenOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1)
	if !errors.Is(e, ErrUnknown) || calls != 2 || u.PlanSHA256() != v.PlanSHA256() {
		t.Fatal("unknown outcome incorrectly retried or identity lost", e)
	}
	if _, ok = u.UnverifiedOriginal(); ok {
		t.Fatal("unknown fabricated original")
	}
	status = 200
	reply = []byte(`{"unexpected":true}`)
	if q, e := c.submitOpenOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1); !errors.Is(e, ErrUnknown) || calls != 3 || q.PlanSHA256() != v.PlanSHA256() {
		t.Fatal("malformed reply incorrectly accepted", e)
	}
	r.CheckpointSignature = make([]byte, 64)
	if q, e := c.submitOpenOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1); !errors.Is(e, ErrAuthority) || calls != 3 || q.PlanSHA256() != "" {
		t.Fatal("unsigned checkpoint dispatched", e)
	}
}
func TestAtomicV3ClientSignedObservationAndUnsignedRead(t *testing.T) {
	// The original synthetic fixture is historical; only the current independent
	// observation has contemporary expiry. No old mark or intent is re-executed.
	f := newRecoveryFixtureV3(t, "post-only")
	r := f.r
	f.pin.CurrentCheckpointRef = "fixture-current"
	var calls int
	var requestBytes, reply []byte
	var path string
	var l Lease
	c, lease, ck := atomicV3TestClient(t, f.pin, f.key, func(req *http.Request) (*http.Response, error) {
		calls++
		atomicV3TestAssertRequest(t, req, l, path, requestBytes)
		return atomicV3TestResponse(200, reply), nil
	})
	l = lease
	cp, sig := atomicV3TestCheckpoint(t, c, l, ck, f.pin.CurrentCheckpointRef, r.CurrentSourceSequence, r.CurrentBookSequence, r.CurrentSourceSHA256, r.CurrentBookSHA256)
	_, pin, e := c.checkpoint(l, cp, sig, time.Now().Unix())
	if e != nil {
		t.Fatal(e)
	}
	plan, e := DecodeOwnerModePlanV3(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	reader := recoveryJSONV3(t, r)
	now := time.Now().Unix()
	m := OwnerModeRecoveryManifestV3{Version: 3, SignerRef: pin.RecoverySignerRef, ReleaseRef: r.ReleaseRef, ReleaseEpoch: r.ReleaseEpoch, Symbol: r.Symbol, WriterID: r.WriterID, WriterGeneration: r.WriterGeneration, CurrentCheckpointRef: pin.CurrentCheckpointRef, OrderID: plan.Intent.OrderID, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, ReaderSHA256: ownerModeDigestV3(reader), PreSourceSequence: r.PreSourceSequence, PreBookSequence: r.PreBookSequence, PreSourceSHA256: r.PreSourceSHA256, PreBookSHA256: r.PreBookSHA256, PostSourceSequence: r.PostSourceSequence, PostBookSequence: r.PostBookSequence, PostSourceSHA256: r.PostSourceSHA256, PostBookSHA256: r.PostBookSHA256, CurrentSourceSequence: r.CurrentSourceSequence, CurrentBookSequence: r.CurrentBookSequence, CurrentSourceSHA256: r.CurrentSourceSHA256, CurrentBookSHA256: r.CurrentBookSHA256, ObservedUnix: now - 1, ExpiresUnix: now + 30}
	manifest := recoveryJSONV3(t, m)
	sealed := AtomicV3SignedObservationReply{Reader: reader, Manifest: manifest, Signature: ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), manifest...))}
	req := AtomicV3ObservationRequest{Symbol: c.symbol, Plan: f.plan, CurrentCheckpointManifest: cp, CurrentCheckpointSignature: sig}
	requestBytes = recoveryJSONV3(t, req)
	path = AtomicV3OpenObservationPath
	reply = recoveryJSONV3(t, sealed)
	obs, e := c.ObserveOpen(t.Context(), l, req)
	want, _ := base64.StdEncoding.DecodeString(r.OutcomeBytes)
	original, ok := obs.Original()
	if e != nil || !ok || !bytes.Equal(want, original) || calls != 1 {
		t.Fatal("independent signed original not verified", e)
	}
	p2, wire, ok := obs.Evidence()
	if !ok || p2.CurrentCheckpointRef != pin.CurrentCheckpointRef || !bytes.Equal(wire.Reader, reader) {
		t.Fatal("wrong independent binding")
	}
	wire.Reader[0] ^= 1
	_, wire, _ = obs.Evidence()
	if !bytes.Equal(wire.Reader, reader) {
		t.Fatal("mutable evidence")
	}
	sealed.Signature = make([]byte, 64)
	reply = recoveryJSONV3(t, sealed)
	if q, e := c.ObserveOpen(t.Context(), l, req); !errors.Is(e, ErrUnknown) || calls != 2 {
		t.Fatal("forged signed observation", e)
	} else if _, ok := q.Original(); ok {
		t.Fatal("forged original exposed")
	}
	path = AtomicV3OpenOriginalPath
	requestBytes = recoveryJSONV3(t, AtomicV3OriginalRequest{Symbol: c.symbol, PlanSHA256: r.PlanSHA256})
	reply = reader
	if got, e := c.ReadOriginalOwnerMode(t.Context(), l, r.PlanSHA256); e != nil || !bytes.Equal(got, reader) || calls != 3 {
		t.Fatal("separate unsigned reader", e)
	}
}
func TestAtomicV3ClientExitOriginalAndCanonicalCancel(t *testing.T) {
	f := newExitRecoveryFixtureV3(t, "CANCEL")
	p, e := DecodeAtomicV3ExitPlan(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().Unix()
	p.ObservedUnix, p.ExpiresUnix = now-2, now+20
	raw, e := EncodeAtomicV3ExitPlan(p)
	if e != nil {
		t.Fatal(e)
	}
	receipt := f.receipt
	receipt.PlanSHA256 = ownerModeDigestV3(raw)
	receipt.DecisionUnix = now - 1
	original := recoveryJSONV3(t, receipt)
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	var calls int
	var requestBytes []byte
	var l Lease
	c, lease, ck := atomicV3TestClient(t, f.pin, key, func(r *http.Request) (*http.Response, error) {
		calls++
		atomicV3TestAssertRequest(t, r, l, AtomicV3ExitPath, requestBytes)
		return atomicV3TestResponse(200, original), nil
	})
	l = lease
	cp, sig := atomicV3TestCheckpoint(t, c, l, ck, p.CheckpointRef, p.SourceSequence, p.BookSequence, p.SourceSHA256, p.BookSHA256)
	r := AtomicV3ExitRequest{Symbol: c.symbol, Plan: raw, FirstSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: cp, CheckpointSignature: sig}
	requestBytes = recoveryJSONV3(t, r)
	got, e := c.submitExitOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1)
	v, ok := got.UnverifiedOriginal()
	if e != nil || !ok || !bytes.Equal(v, original) || calls != 1 {
		t.Fatal("exact original exit receipt not preserved", e)
	}
	r.SecondSignature = []byte{}
	if _, e := c.submitExitOriginalWire(t.Context(), l, r, stockAttemptSyntheticWirePermitV1); !errors.Is(e, ErrAuthority) || calls != 1 {
		t.Fatal("non-nil cancel second proof admitted", e)
	}
}
