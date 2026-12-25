package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

func newBI2XExitTransportTestClient(t *testing.T, p BI2XAtomicExitPlanV1, f bi2xExitRecoveryFixtureV1, rt atomicV3TestRoundTripper) (*AtomicBI2XV4ExitClient, BI2XAtomicRecoveryLeaseV1, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	ck := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	rkey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	markSeed := sha256.Sum256([]byte("synthetic BI2X exit mark only"))
	mk := ed25519.NewKeyFromSeed(markSeed[:])
	l, e := NewBI2XAtomicRecoveryLeaseV1(bi2xAtomicSymbol, p.Plan.WriterID, p.Plan.WriterGeneration, strings.Repeat("a", 43))
	if e != nil {
		t.Fatal(e)
	}
	markRef, host, policy := "fixture-mark", "fixture-host", modeFixtureHashV3("a")
	if p.Mark != nil {
		markRef, host, policy = p.Mark.MarkSignerRef, p.Mark.HostRef, p.Mark.ReaderPolicySHA256
	}
	return &AtomicBI2XV4ExitClient{core: &AtomicBI2XV4Client{base: "https://not-a-real-bi2x-wallet.invalid", writer: p.Plan.WriterID, release: p.Plan.ReleaseRef, releaseEpoch: p.Plan.ReleaseEpoch, checkpointRef: f.pin.CheckpointSignerRef, recoveryRef: f.pin.RecoverySignerRef, markRef: markRef, readerIssuerRef: "fixture-reader-issuer", markHost: host, readerPolicy: policy, checkpointKey: ck.Public().(ed25519.PublicKey), recoveryKey: f.key.Public().(ed25519.PublicKey), markKey: mk.Public().(ed25519.PublicKey), readerIssuerKey: rkey.Public().(ed25519.PublicKey), http: &http.Client{Transport: rt}}}, l, ck, rkey
}
func TestAtomicBI2XV4ExitClientCancelAndMarkedCloseOneOriginal(t *testing.T) {
	for _, kind := range []string{"CANCEL", "PARTIAL_PAIRED_CLOSE"} {
		t.Run(kind, func(t *testing.T) {
			f := newBI2XExitRecoveryFixtureV1(t, kind)
			p, e := DecodeBI2XAtomicExitPlanV1(f.plan)
			if e != nil {
				t.Fatal(e)
			}
			now := time.Now().UTC()
			p.Plan.ObservedUnix = now.Unix()
			p.Plan.ExpiresUnix = now.Add(3 * time.Second).Unix()
			var obs *BI2XStandingObservationV1
			if m := p.Mark; m != nil {
				m.OriginalTimestampMillis = now.Add(-100 * time.Millisecond).UnixMilli()
				m.ReadAtMillis = now.Add(-50 * time.Millisecond).UnixMilli()
				m.ExpiresMillis = now.Add(3 * time.Second).UnixMilli()
				m.ReaderLeaseStartMillis = now.Add(-time.Second).UnixMilli()
				m.ReaderLeaseEndMillis = now.Add(10 * time.Second).UnixMilli()
				seed := sha256.Sum256([]byte("synthetic BI2X exit mark only"))
				key := ed25519.NewKeyFromSeed(seed[:])
				b, e := BI2XAtomicMarkSignBytesV1(*m)
				if e != nil {
					t.Fatal(e)
				}
				p.MarkSHA256 = ownerModeDigestV3(b)
				p.MarkSignature = ed25519.Sign(key, b)
				obs = &BI2XStandingObservationV1{HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, ReaderPolicySHA256: m.ReaderPolicySHA256, ReaderLeaseGeneration: m.ReaderLeaseGeneration, ReaderLeaseStartMillis: m.ReaderLeaseStartMillis, ReaderLeaseEndMillis: m.ReaderLeaseEndMillis, PriceRaw: m.PriceRaw, SourceTimestampMillis: m.OriginalTimestampMillis, ReadAtMillis: m.ReadAtMillis, RawFrameSHA256: m.RawFrameSHA256}
			}
			plan, e := EncodeBI2XAtomicExitPlanV1(p)
			if e != nil {
				t.Fatal(e)
			}
			receipt := f.receipt
			receipt.PlanSHA256 = ownerModeDigestV3(plan)
			receipt.DecisionUnix = now.Unix()
			original := recoveryJSONV3(t, receipt)
			if _, e = DecodeBI2XAtomicExitReceiptV1(original, plan); e != nil {
				t.Fatal("receipt fixture", e)
			}
			calls, status := 0, 200
			var request []byte
			var l BI2XAtomicRecoveryLeaseV1
			c, lease, ck, reader := newBI2XExitTransportTestClient(t, p, f, func(r *http.Request) (*http.Response, error) {
				calls++
				bi2xV4TestRequest(t, r, l, AtomicBI2XV4ExitPath, request)
				return atomicV3TestResponse(status, original), nil
			})
			l = lease
			cp, sig := bi2xV4TestCheckpoint(t, c.core, l, ck, p.Plan.CheckpointRef, p.Plan.SourceSequence, p.Plan.BookSequence, p.Plan.SourceSHA256, p.Plan.BookSHA256)
			req := AtomicBI2XV4ExitRequest{Symbol: bi2xAtomicSymbol, Plan: plan, FirstSignature: make([]byte, 64), PolicySignature: make([]byte, 64), CheckpointManifest: cp, CheckpointSignature: sig}
			if m := p.Mark; m != nil {
				claims := recoveryJSONV3(t, bi2xV4TransportReaderClaims{Version: 1, Role: "BI2X_MARK_READER", HostRef: m.HostRef, ReleaseRef: m.ReleaseRef, PolicySHA256: m.ReaderPolicySHA256, Generation: m.ReaderLeaseGeneration, NotBeforeUnixMS: m.ReaderLeaseStartMillis, ExpiresUnixMS: m.ReaderLeaseEndMillis, Status: "active"})
				req.ReaderLeaseBytes = append(recoveryJSONV3(t, bi2xV4TransportReaderEnvelope{Claims: claims, Signature: ed25519.Sign(reader, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), claims...))}), '\n')
				req.SecondSignature, req.ClearingSignature, req.MatchSignature = make([]byte, 64), make([]byte, 64), make([]byte, 64)
			}
			request = recoveryJSONV3(t, req)
			bad := req
			if kind == "CANCEL" {
				bad.ReaderLeaseBytes = []byte("unexpected")
			} else {
				bad.ReaderLeaseBytes = nil
			}
			if got, e := c.SubmitExitOriginal(t.Context(), l, bad, obs); e == nil || got.PlanSHA256() != "" || calls != 0 {
				t.Fatal("wrong mark role dispatched")
			}
			if kind == "CANCEL" {
				if got, e := c.SubmitExitOriginal(t.Context(), l, req, &BI2XStandingObservationV1{}); e == nil || got.PlanSHA256() != "" || calls != 0 {
					t.Fatal("safety cancel consumed a mark")
				}
			}
			got, e := c.SubmitExitOriginal(t.Context(), l, req, obs)
			if e != nil || got.PlanSHA256() != ownerModeDigestV3(plan) || calls != 1 {
				t.Fatal("one exact native dispatch", e)
			}
			raw, ok := got.UnverifiedOriginal()
			if !ok || !bytes.Equal(raw, original) {
				t.Fatal("provisional original")
			}
			status = 503
			got, e = c.SubmitExitOriginal(t.Context(), l, req, obs)
			if !errors.Is(e, ErrUnknown) || got.PlanSHA256() != ownerModeDigestV3(plan) || calls != 2 {
				t.Fatal("ambiguous dispatch lost exact identity", e)
			}
			if _, ok = got.UnverifiedOriginal(); ok {
				t.Fatal("invented receipt")
			}
			if _, e = c.core.post(t.Context(), l, AtomicBI2XV4ExitPath, request, 256<<10, 8192); e == nil || calls != 2 {
				t.Fatal("opening client accepted exit path")
			}
		})
	}
}
func TestAtomicBI2XV4ExitClientSignedHistoricalOriginal(t *testing.T) {
	for _, kind := range []string{"CANCEL", "PARTIAL_PAIRED_CLOSE"} {
		t.Run(kind, func(t *testing.T) {
			f := newBI2XExitRecoveryFixtureV1(t, kind)
			p, e := DecodeBI2XAtomicExitPlanV1(f.plan)
			if e != nil {
				t.Fatal(e)
			}
			pin, reader, manifest, _ := f.sealed(t)
			now := time.Now().Unix()
			var m BI2XAtomicExitRecoveryManifestV1
			if json.Unmarshal(manifest, &m) != nil {
				t.Fatal("fixture manifest")
			}
			m.ObservedUnix = now - 1
			m.ExpiresUnix = now + 20
			manifest = recoveryJSONV3(t, m)
			sig := ed25519.Sign(f.key, append([]byte(BI2XAtomicExitRecoveryDomainV1), manifest...))
			var readReq, obsReq []byte
			var l BI2XAtomicRecoveryLeaseV1
			calls := 0
			reply := recoveryJSONV3(t, AtomicBI2XV4SignedExitObservationReply{Reader: reader, Manifest: manifest, Signature: sig})
			c, lease, ck, _ := newBI2XExitTransportTestClient(t, p, f, func(r *http.Request) (*http.Response, error) {
				calls++
				switch r.URL.Path {
				case AtomicBI2XV4ExitOriginalPath:
					bi2xV4TestRequest(t, r, l, AtomicBI2XV4ExitOriginalPath, readReq)
					return atomicV3TestResponse(200, reader), nil
				case AtomicBI2XV4ExitObservationPath:
					bi2xV4TestRequest(t, r, l, AtomicBI2XV4ExitObservationPath, obsReq)
					return atomicV3TestResponse(200, reply), nil
				default:
					t.Fatal("wrong route")
					return nil, ErrUnknown
				}
			})
			l = lease
			cp, cps := bi2xV4TestCheckpoint(t, c.core, l, ck, pin.CurrentCheckpointRef, pin.CurrentSourceSequence, pin.CurrentBookSequence, pin.CurrentSourceSHA256, pin.CurrentBookSHA256)
			r := AtomicBI2XV4ExitObservationRequest{Symbol: bi2xAtomicSymbol, Plan: f.plan, CurrentCheckpointManifest: cp, CurrentCheckpointSignature: cps}
			obsReq = recoveryJSONV3(t, r)
			readReq = recoveryJSONV3(t, AtomicBI2XV4ExitOriginalRequest{Symbol: bi2xAtomicSymbol, PlanSHA256: ownerModeDigestV3(f.plan)})
			raw, e := c.ReadOriginalBI2XOwnerExit(t.Context(), l, ownerModeDigestV3(f.plan))
			if e != nil || !bytes.Equal(raw, reader) {
				t.Fatal("exact unsigned original reader", e)
			}
			got, e := c.ObserveExit(t.Context(), l, r)
			if e != nil || calls != 2 {
				t.Fatal("independent signed current recovery of old original", e)
			}
			receipt, _ := base64.StdEncoding.DecodeString(f.r.OutcomeBytes)
			o, ok := got.Original()
			if !ok || !bytes.Equal(o, receipt) {
				t.Fatal("original receipt bytes changed")
			}
			if !got.MatchesSubmitted(AtomicBI2XV4ExitSubmittedOriginal{planSHA: ownerModeDigestV3(f.plan)}) || got.MatchesSubmitted(AtomicBI2XV4ExitSubmittedOriginal{planSHA: ownerModeDigestV3(f.plan), raw: []byte("conflict")}) {
				t.Fatal("lost ACK exact mismatch")
			}
			if _, _, ok = got.Evidence(); !ok {
				t.Fatal("signed evidence unavailable")
			}
		})
	}
}
