package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHistoricalReleasePrivateTransportExactCurrentV1(t *testing.T) {
	now := time.Now().Unix()
	d := modeFixtureHashV3("a")
	after := modeFixtureHashV3("b")
	token := strings.Repeat("a", 43)
	p := HistoricalReleasePlanV1{Version: 1, Lane: NativeStockPlanLaneV1, ActionRef: "hist-action", EffectID: "hist-effect", ReleaseRef: "old-release", ReleaseEpoch: 4, Symbol: "BTC-BI2XUSD", OwnerID: "owner-a", ClientID: "client-a", OrderVersion: 8, OriginalPlanSHA256: modeFixtureHashV3("1"), OriginalReserveReceiptSHA256: modeFixtureHashV3("2"), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d, RemainingQtyRaw: 3000000, RiskRaw: 300, PositionFeeRaw: 51, Asset: "BI2XUSD", CustodyRef: "original-custody", CustodyVersion: 6, CustodySHA256: d, TotalRaw: "1000", HeldRaw: "468", OriginalWriterID: "old-writer", OriginalWriterGeneration: 10, SourceSequence: 22, BookSequence: 21, SourceSHA256: d, BookSHA256: d, ReleaseAuthorityRef: "release-only", ReleaseAuthoritySHA256: d, CancelWriterID: "cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: ownerModeDigestV3([]byte(token)), CheckpointRef: "old-cancel-checkpoint", ObservedUnix: now - 5, ExpiresUnix: now + 30}
	p.OrderID = OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
	plan, e := EncodeHistoricalReleasePlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	ph := ownerModeDigestV3(plan)
	mk := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	okey, rkey, ckey, recv := mk(1), mk(2), mk(3), mk(4)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sign := func(k ed25519.PrivateKey, dom string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(dom), raw...))
	}
	orig := HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner", ReleaseSignerRef: "release", CheckpointSignerRef: "checkpoint", Owner: pub(okey), Release: pub(rkey), Checkpoint: pub(ckey), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: p.ExpiresUnix}
	request := HistoricalReleaseCancelRequestV1{Symbol: p.Symbol, Plan: plan, OwnerSignature: sign(okey, HistoricalReleaseDomainV1+"owner\n", plan), ReleaseSignature: sign(rkey, HistoricalReleaseDomainV1+"release\n", plan), CheckpointSignature: sign(ckey, HistoricalReleaseDomainV1+"checkpoint\n", plan)}
	l, e := NewHistoricalReleaseLeaseV1(p.Lane, p.ReleaseRef, p.Symbol, p.ReleaseAuthorityRef, p.CancelWriterID, p.ReleaseEpoch, p.CancelWriterGeneration, token)
	if e != nil {
		t.Fatal(e)
	}
	original := feeRecoveryTestRawV5(t, HistoricalReleaseReceiptV1{Version: 1, Lane: p.Lane, PlanSHA256: ph, ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: after, TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: "117", CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, Status: "CANCELED"})
	rh := ownerModeDigestV3(original)
	book := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": p.BookSequence + 1, "orders": []any{}})
	bh := ownerModeDigestV3(book)
	source := feeRecoveryTestRawV5(t, map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.OriginalWriterID, "writerGeneration": p.OriginalWriterGeneration, "sourceSequence": p.SourceSequence + 1, "bookSequence": p.BookSequence + 1, "bookSha256": bh, "custody": []ownerModeRecoveryCustodyV3{{p.OwnerID, p.CustodyRef, p.CustodyVersion + 1, after}}, "positions": []any{}, "effects": []ownerModeRecoveryEffectV3{{"reserve-original", p.OriginalPlanSHA256, p.OriginalReserveReceiptSHA256}, {p.EffectID, ph, rh}}, "outcomes": []ownerModeRecoveryOutcomeV3{{p.OriginalPlanSHA256, d}, {ph, rh}}, "outbox": []ownerModeRecoveryEventV3{{p.OriginalPlanSHA256, after}, {ph, d}}})
	sh := ownerModeDigestV3(source)
	enc := base64.StdEncoding.EncodeToString
	readerRaw := feeRecoveryTestRawV5(t, historicalReleaseReadV1{Version: 1, Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, AuthorityRef: l.authority, CancelWriterID: l.writer, CancelWriterGeneration: l.generation, ActionRef: p.ActionRef, EffectID: p.EffectID, PlanSHA256: ph, ReceiptSHA256: rh, ReceiptBytes: enc(original), PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: p.SourceSequence + 1, PostBookSequence: p.BookSequence + 1, PostSourceSHA256: sh, PostBookSHA256: bh, PostSourceBytes: enc(source), PostBookBytes: enc(book), CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: p.BookSequence + 1, CurrentSourceSHA256: sh, CurrentBookSHA256: bh})
	current := feeRecoveryTestRawV5(t, HistoricalReleaseCurrentCheckpointV1{Version: 1, Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, AuthorityRef: l.authority, CancelWriterID: l.writer, CancelWriterGeneration: l.generation, CancelLeaseSHA256: p.CancelLeaseSHA256, CurrentCheckpointRef: "independent-post-cp", CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: p.BookSequence + 1, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, ObservedUnix: now - 1, ExpiresUnix: now + 20})
	obs := HistoricalReleaseObservationRequestV1{HistoricalReleaseCancelRequestV1: request, CurrentCheckpoint: current, CurrentReleaseSignature: sign(rkey, HistoricalReleaseCurrentCheckpointDomainV1+"release\n", current), CurrentCheckpointSignature: sign(ckey, HistoricalReleaseCurrentCheckpointDomainV1+"checkpoint\n", current)}
	manifest := feeRecoveryTestRawV5(t, HistoricalReleaseRecoveryManifestV1{Version: 1, Lane: p.Lane, SignerRef: "recovery", ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, OwnerID: p.OwnerID, OrderID: p.OrderID, ActionRef: p.ActionRef, EffectID: p.EffectID, OriginalAuthorityRef: p.ReleaseAuthorityRef, OriginalCancelWriterID: p.CancelWriterID, OriginalCancelWriterGeneration: p.CancelWriterGeneration, OriginalWriterID: p.OriginalWriterID, OriginalWriterGeneration: p.OriginalWriterGeneration, AuthorityRef: l.authority, CancelWriterID: l.writer, CancelWriterGeneration: l.generation, CancelLeaseSHA256: p.CancelLeaseSHA256, CurrentCheckpointRef: "independent-post-cp", PlanSHA256: ph, ReceiptSHA256: rh, ReaderSHA256: ownerModeDigestV3(readerRaw), PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: p.SourceSequence + 1, PostBookSequence: p.BookSequence + 1, PostSourceSHA256: sh, PostBookSHA256: bh, CurrentSourceSequence: p.SourceSequence + 1, CurrentBookSequence: p.BookSequence + 1, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, ObservedUnix: now - 1, ExpiresUnix: now + 15})
	replyRaw := feeRecoveryTestRawV5(t, HistoricalReleaseSignedObservationReplyV1{Reader: readerRaw, Manifest: manifest, Signature: sign(recv, HistoricalReleaseRecoveryDomainV1, manifest)})
	calls := 0
	path := HistoricalReleaseCancelPathV1
	body := feeRecoveryTestRawV5(t, request)
	reply := original
	status := 200
	c := &HistoricalReleaseClientV1{base: "https://fixture-no-socket.invalid", writer: l.writer, original: orig, order: p.OrderID, action: p.ActionRef, authority: l.authority, horizon: now + 40, currentRelease: HistoricalReleaseSignerPinV1{"release", pub(rkey)}, currentCheckpoint: HistoricalReleaseSignerPinV1{"checkpoint", pub(ckey)}, recovery: HistoricalReleaseSignerPinV1{"recovery", pub(recv)}, execute: true, http: &http.Client{Transport: atomicV3TestRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		raw, e := io.ReadAll(r.Body)
		if e != nil || r.Method != "POST" || r.URL.Path != path || r.GetBody != nil || r.URL.RawQuery != "" || r.Header.Get(WriterOwnerHeader) != l.writer || r.Header.Get(WriterTokenHeader) != l.token || len(r.Header.Values(WriterEpochHeader)) != 1 || !bytes.Equal(raw, body) {
			t.Fatal("exact historical release request")
		}
		return atomicV3TestResponse(status, reply), nil
	})}}
	out, e := c.SubmitCancelOriginal(t.Context(), l, request)
	if e != nil || calls != 1 || out.PlanSHA256() != ph {
		t.Fatal("provisional exact cancellation", e)
	}
	if b, ok := out.UnverifiedOriginal(); !ok || !bytes.Equal(b, original) {
		t.Fatal("raw provisional")
	}
	c.execute = false
	if _, e = c.SubmitCancelOriginal(t.Context(), l, request); e == nil || calls != 1 {
		t.Fatal("recovery-only client attempted cancellation")
	}
	c.execute = true
	status = 503
	if q, e := c.SubmitCancelOriginal(t.Context(), l, request); e != ErrUnknown || q.PlanSHA256() != ph || calls != 2 {
		t.Fatal("ambiguous original", e)
	}
	reader, e := c.BindOriginalReader(plan)
	if e != nil {
		t.Fatal(e)
	}
	status = 200
	path = HistoricalReleaseOriginalPathV1
	body = feeRecoveryTestRawV5(t, HistoricalReleaseOriginalRequestV1{Symbol: p.Symbol, Plan: plan})
	reply = readerRaw
	if _, e = reader.ReadOriginalHistoricalRelease(t.Context(), l, modeFixtureHashV3("f")); e == nil || calls != 2 {
		t.Fatal("generic digest lookup")
	}
	b, e := reader.ReadOriginalHistoricalRelease(t.Context(), l, ph)
	if e != nil || calls != 3 || !bytes.Equal(b, readerRaw) {
		t.Fatal("exact original plan read", e)
	}
	path = HistoricalReleaseObservationPathV1
	body = feeRecoveryTestRawV5(t, obs)
	reply = replyRaw
	bad := obs
	bad.CurrentReleaseSignature = bytes.Clone(bad.CurrentReleaseSignature)
	bad.CurrentReleaseSignature[0] ^= 1
	if _, e = c.ObserveOriginal(t.Context(), l, bad); e == nil || calls != 3 {
		t.Fatal("missing independent current co-signature")
	}
	v, e := c.ObserveOriginal(t.Context(), l, obs)
	if e != nil || calls != 4 || !v.MatchesSubmitted(out) {
		t.Fatal("signed original current evidence", e)
	}
	pin, op, proof, ev, ok := v.Evidence()
	if !ok {
		t.Fatal("verified evidence")
	}
	verified, e := VerifyHistoricalReleaseRecoveryV1(pin, op, proof, plan, ev.Reader, ev.Manifest, ev.Signature, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, ok = verified.CurrentReleaseBook(); !ok {
		t.Fatal("actual current cleanup view")
	}
	reply = []byte(`{}`)
	if _, e = c.ObserveOriginal(t.Context(), l, obs); e == nil || calls != 5 {
		t.Fatal("unsigned observation accepted")
	}
}
