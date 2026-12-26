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

func bi2xV4TestClient(t *testing.T, p BI2XAtomicPlanV1, recovery, mark ed25519.PublicKey, rt atomicV3TestRoundTripper) (*AtomicBI2XV4Client, BI2XAtomicRecoveryLeaseV1, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	ck := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", 32)))
	reader := ed25519.NewKeyFromSeed([]byte(strings.Repeat("l", 32)))
	l, e := NewBI2XAtomicRecoveryLeaseV1(bi2xAtomicSymbol, p.Plan.WriterID, p.Plan.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	return &AtomicBI2XV4Client{base: "https://not-a-real-bi2x-wallet.invalid", writer: p.Plan.WriterID, release: p.Plan.Intent.ReleaseRef, releaseEpoch: p.Plan.Intent.ReleaseEpoch, checkpointRef: "fixture-checkpoint-role", recoveryRef: "fixture-recovery-role", markRef: p.Mark.MarkSignerRef, readerIssuerRef: "fixture-reader-issuer", markHost: p.Mark.HostRef, readerPolicy: p.Mark.ReaderPolicySHA256, checkpointKey: ck.Public().(ed25519.PublicKey), recoveryKey: bytes.Clone(recovery), markKey: bytes.Clone(mark), readerIssuerKey: reader.Public().(ed25519.PublicKey), http: &http.Client{Transport: rt}}, l, ck, reader
}
func bi2xV4TestCheckpoint(t *testing.T, c *AtomicBI2XV4Client, l BI2XAtomicRecoveryLeaseV1, k ed25519.PrivateKey, ref string, source, book int64, sh, bh string) ([]byte, []byte) {
	t.Helper()
	now := time.Now().Unix()
	raw := recoveryJSONV3(t, AtomicBI2XV4TransportCheckpoint{Version: 4, CustodyLane: BI2XAtomicCustodyLaneV1, CheckpointRef: ref, ReleaseRef: c.release, ReleaseEpoch: c.releaseEpoch, Symbol: bi2xAtomicSymbol, WriterID: c.writer, WriterGeneration: l.epoch, SourceSequence: source, BookSequence: book, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 5, ExpiresUnix: now + 60})
	return raw, ed25519.Sign(k, append([]byte(BI2XAtomicCheckpointDomainV1), raw...))
}
func bi2xV4TestRequest(t *testing.T, r *http.Request, l BI2XAtomicRecoveryLeaseV1, path string, body []byte) {
	t.Helper()
	raw, e := io.ReadAll(r.Body)
	if e != nil || r.Method != "POST" || r.URL.Path != path || r.URL.RawQuery != "" || r.GetBody != nil || r.Header.Get("Content-Type") != "application/json" || r.Header.Get(WriterOwnerHeader) != l.owner || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || r.Header.Get("Idempotency-Key") != "" || !bytes.Equal(raw, body) {
		t.Fatal("exact separate BI2X request mismatch")
	}
}
func TestAtomicBI2XV4ClientOneMarkedDispatchAndOriginalEnvelope(t *testing.T) {
	p, _, _ := bi2xFixtureMarkedPlan(t)
	now := time.Now().UTC()
	m := &p.Mark
	p.Plan.ObservedUnix = now.Unix()
	p.Plan.ExpiresUnix = now.Add(3 * time.Second).Unix()
	p.Plan.Intent.NotBeforeUnix = now.Add(-time.Second).Unix()
	p.Plan.Intent.ExpiresUnix = now.Add(4 * time.Second).Unix()
	bindBI2XIntent(t, &p)
	m.OriginalTimestampMillis = now.Add(-100 * time.Millisecond).UnixMilli()
	m.ReadAtMillis = now.Add(-50 * time.Millisecond).UnixMilli()
	m.ExpiresMillis = now.Add(3 * time.Second).UnixMilli()
	m.ReaderLeaseStartMillis = now.Add(-time.Second).UnixMilli()
	m.ReaderLeaseEndMillis = now.Add(20 * time.Second).UnixMilli()
	markKey := ed25519.NewKeyFromSeed([]byte(strings.Repeat("m", 32)))
	mraw, e := BI2XAtomicMarkSignBytesV1(*m)
	if e != nil {
		t.Fatal(e)
	}
	p.MarkSHA256 = ownerModeDigestV3(mraw)
	p.MarkSignature = ed25519.Sign(markKey, mraw)
	plan, e := EncodeBI2XAtomicPlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	d := ownerModeDigestV3(plan)
	o := OwnerModeOutcomeV3{Version: 4, PlanSHA256: d, Outcome: "COMMITTED", DecisionUnix: p.Plan.ObservedUnix, WriterGeneration: p.Plan.WriterGeneration, DecisionEvidenceSHA256: modeFixtureHashV3("e"), Fills: []OwnerModeReceiptV3{}, AtomicCommitRef: "atomic-" + d}
	mk := func(spec *OwnerModeEffectV3, kind, evidence string, q, ver int64) *OwnerModeReceiptV3 {
		r := OwnerModeStoredReceiptV3{Version: 4, EffectID: spec.EffectID, Kind: kind, Symbol: bi2xAtomicSymbol, EvidenceID: evidence, PlanSHA256: d, CommandSHA256: spec.CommandSHA256, WriterGeneration: p.Plan.WriterGeneration, QtyRaw: q, ReceiptVersion: ver, Status: "applied"}
		raw := recoveryJSONV3(t, r)
		return &OwnerModeReceiptV3{Effect: *spec, ReceiptBytes: raw, ReceiptSHA256: ownerModeDigestV3(raw), WriterGeneration: p.Plan.WriterGeneration, QtyRaw: q}
	}
	f := p.Plan.Fills[0]
	o.Reserve = mk(p.Plan.Reserve, "reserve", "", p.Plan.Intent.QtyRaw, 1)
	o.FilledRaw = f.QtyRaw
	o.CanceledRaw = p.Plan.Intent.QtyRaw - f.QtyRaw
	o.Fills = append(o.Fills, *mk(&f.Effect, "execute", f.EvidenceID, f.QtyRaw, 2))
	o.Remainder = mk(p.Plan.Remainder, "cancel", "", o.CanceledRaw, 3)
	original, e := EncodeBI2XAtomicOutcomeV1(BI2XAtomicOutcomeV1{Version: 1, CustodyLane: BI2XAtomicCustodyLaneV1, Outcome: o}, p)
	if e != nil {
		t.Fatal(e)
	}
	recovery := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	var calls int
	var request []byte
	var l BI2XAtomicRecoveryLeaseV1
	status := 200
	c, lease, ck, reader := bi2xV4TestClient(t, p, recovery.Public().(ed25519.PublicKey), markKey.Public().(ed25519.PublicKey), func(r *http.Request) (*http.Response, error) {
		calls++
		bi2xV4TestRequest(t, r, l, AtomicBI2XV4OpenPath, request)
		return atomicV3TestResponse(status, original), nil
	})
	l = lease
	cp, sig := bi2xV4TestCheckpoint(t, c, l, ck, p.Plan.CheckpointRef, p.Plan.CheckpointSequence, p.Plan.BookSequence, p.Plan.SourceHeadSHA256, p.Plan.BookHeadSHA256)
	claims := recoveryJSONV3(t, bi2xV4TransportReaderClaims{Version: 1, Role: "BI2X_MARK_READER", HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, PolicySHA256: m.ReaderPolicySHA256, Generation: m.ReaderLeaseGeneration, NotBeforeUnixMS: m.ReaderLeaseStartMillis, ExpiresUnixMS: m.ReaderLeaseEndMillis, Status: "active"})
	leaseBytes := append(recoveryJSONV3(t, bi2xV4TransportReaderEnvelope{Claims: claims, Signature: ed25519.Sign(reader, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), claims...))}), '\n')
	obs := BI2XStandingObservationV1{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, ReaderLeaseGeneration: m.ReaderLeaseGeneration, ReaderLeaseStartMillis: m.ReaderLeaseStartMillis, ReaderLeaseEndMillis: m.ReaderLeaseEndMillis, PriceRaw: m.PriceRaw, SourceTimestampMillis: m.OriginalTimestampMillis, ReadAtMillis: m.ReadAtMillis, RawFrameSHA256: m.RawFrameSHA256}
	r := AtomicBI2XV4OpenRequest{Symbol: bi2xAtomicSymbol, Plan: plan, OwnerSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: cp, CheckpointSignature: sig, Makers: []AtomicBI2XV4MakerSignature{{EffectID: f.Effect.EffectID, Signature: make([]byte, 64)}}, ReaderLeaseBytes: leaseBytes}
	request = recoveryJSONV3(t, r)
	if e := c.CheckOpenOriginal(t.Context(), l, r, obs); e != nil || calls != 0 {
		t.Fatal("nonmutating transport verification", e)
	}
	got, e := c.SubmitOpenOriginal(t.Context(), l, r, obs)
	raw, ok := got.UnverifiedOriginal()
	if e != nil || !ok || !bytes.Equal(raw, original) || got.PlanSHA256() != d || calls != 1 {
		t.Fatal("original native reply", e)
	}
	wrong := obs
	wrong.PriceRaw++
	if _, e := c.SubmitOpenOriginal(t.Context(), l, r, wrong); !errors.Is(e, ErrAuthority) || calls != 1 {
		t.Fatal("different observation sent", e)
	}
	bad := r
	bad.ReaderLeaseBytes = recoveryJSONV3(t, bi2xV4TransportReaderEnvelope{Claims: claims, Signature: make([]byte, 64)})
	if e := c.CheckOpenOriginal(t.Context(), l, bad, obs); !errors.Is(e, ErrAuthority) || calls != 1 {
		t.Fatal("invalid standing lease precheck", e)
	}
	if _, e := c.SubmitOpenOriginal(t.Context(), l, bad, obs); !errors.Is(e, ErrAuthority) || calls != 1 {
		t.Fatal("unsigned original lease sent", e)
	}
	status = 503
	u, e := c.SubmitOpenOriginal(t.Context(), l, r, obs)
	if !errors.Is(e, ErrUnknown) || u.PlanSHA256() != d || calls != 2 {
		t.Fatal("unknown original retried or lost", e)
	}
	if _, ok := u.UnverifiedOriginal(); ok {
		t.Fatal("unknown fabricated original")
	}
}
func TestAtomicBI2XV4ClientSignedHistoricalOriginalAndDistinctReader(t *testing.T) {
	f := newBI2XRecoveryFixtureV1(t, "gtc")
	p, e := DecodeBI2XAtomicPlanV1(f.plan)
	if e != nil {
		t.Fatal(e)
	}
	oldPin, reader, mraw, _ := f.sealed(t, nil)
	var calls int
	var path string
	var request, reply []byte
	var l BI2XAtomicRecoveryLeaseV1
	c, lease, ck, _ := bi2xV4TestClient(t, p, f.key.Public().(ed25519.PublicKey), oldPin.OriginalMarkSigner, func(req *http.Request) (*http.Response, error) {
		calls++
		bi2xV4TestRequest(t, req, l, path, request)
		return atomicV3TestResponse(200, reply), nil
	})
	l = lease
	r := f.r
	cp, sig := bi2xV4TestCheckpoint(t, c, l, ck, oldPin.CurrentCheckpointRef, r.CurrentSourceSequence, r.CurrentBookSequence, r.CurrentSourceSHA256, r.CurrentBookSHA256)
	_, pin, e := c.checkpoint(l, cp, sig, time.Now().Unix())
	if e != nil {
		t.Fatal(e)
	}
	var m BI2XAtomicRecoveryManifestV1
	if !ownerModeDecodeV3(mraw, &m, 8192) {
		t.Fatal("fixture manifest")
	}
	m.SignerRef = pin.RecoverySignerRef
	m.ObservedUnix = time.Now().Unix() - 1
	m.ExpiresUnix = time.Now().Unix() + 30
	manifest := recoveryJSONV3(t, m)
	sealed := AtomicBI2XV4SignedObservationReply{Reader: reader, Manifest: manifest, Signature: ed25519.Sign(f.key, append([]byte(BI2XAtomicRecoveryDomainV1), manifest...))}
	req := AtomicBI2XV4ObservationRequest{Symbol: bi2xAtomicSymbol, Plan: f.plan, CurrentCheckpointManifest: cp, CurrentCheckpointSignature: sig}
	request = recoveryJSONV3(t, req)
	reply = recoveryJSONV3(t, sealed)
	path = AtomicBI2XV4OpenObservationPath
	obs, e := c.ObserveOpen(t.Context(), l, req)
	want, _ := base64.StdEncoding.DecodeString(r.OutcomeBytes)
	raw, ok := obs.Original()
	if e != nil || !ok || !bytes.Equal(raw, want) || calls != 1 {
		t.Fatal("historical mark native read verification", e)
	}
	sealed.Signature = ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), manifest...))
	reply = recoveryJSONV3(t, sealed)
	if q, e := c.ObserveOpen(t.Context(), l, req); !errors.Is(e, ErrUnknown) || calls != 2 {
		t.Fatal("stock signing domain crossed", e)
	} else if _, ok := q.Original(); ok {
		t.Fatal("wrong signature exposed")
	}
	path = AtomicBI2XV4OpenOriginalPath
	request = recoveryJSONV3(t, AtomicBI2XV4OriginalRequest{Symbol: bi2xAtomicSymbol, PlanSHA256: r.PlanSHA256})
	reply = reader
	if v, e := c.ReadOriginalBI2XOwnerMode(t.Context(), l, r.PlanSHA256); e != nil || !bytes.Equal(v, reader) || calls != 3 {
		t.Fatal("wrong unsigned route", e)
	}
}
