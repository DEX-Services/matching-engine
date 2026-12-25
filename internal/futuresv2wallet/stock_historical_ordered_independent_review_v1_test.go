package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// Synthetic current-clock fixture follows the actual native ABI, with expired
// original order authorization and distinct currently signed release-only head.
func historicalOrderedCurrentFixtureV1(t *testing.T, now int64) (HistoricalStockOrderedReviewV1, HistoricalStockIndependentReviewPinV1, []byte) {
	t.Helper()
	raw := func(v any) []byte {
		t.Helper()
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	d := func(v string) string { return ownerModeDigestV3([]byte(v)) }
	p := HistoricalReleasePlanV1{Version: 1, Lane: "STOCK_ZERO_V3", ActionRef: "hist-action", EffectID: "hist-effect", ReleaseRef: "old-release", ReleaseEpoch: 4, Symbol: "BTC-BI2XUSD", OwnerID: "owner-a", ClientID: "client-a", OrderVersion: 8, OriginalPlanSHA256: d("old plan"), OriginalReserveReceiptSHA256: d("old reserve"), OriginalPolicyRef: "expired-policy", OriginalPolicySHA256: d("original terms"), RemainingQtyRaw: 3, RiskRaw: 300, PositionFeeRaw: 51, Asset: "BI2XUSD", CustodyRef: "original-custody", CustodyVersion: 6, CustodySHA256: d("pre custody"), TotalRaw: "1000", HeldRaw: "468", OriginalWriterID: "old-writer", OriginalWriterGeneration: 10, SourceSequence: 22, BookSequence: 21, SourceSHA256: d("old source"), BookSHA256: d("old book"), ReleaseAuthorityRef: "release-only", ReleaseAuthoritySHA256: d("release authority"), CancelWriterID: "cancel-writer", CancelWriterGeneration: 2, CancelLeaseSHA256: d("cancel lease"), CheckpointRef: "original-cancel-checkpoint", ObservedUnix: now - 20, ExpiresUnix: now - 10}
	p.OrderID = OwnerModeOrderIDV3(p.Symbol, p.ReleaseRef, p.OwnerID, p.ClientID)
	plan, e := EncodeHistoricalReleasePlanV1(p)
	if e != nil {
		t.Fatal(e)
	}
	keys := []ed25519.PrivateKey{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32)), ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))}
	pub := func(i int) ed25519.PublicKey { return keys[i].Public().(ed25519.PublicKey) }
	sig := func(i int, domain string, b []byte) []byte {
		return ed25519.Sign(keys[i], append([]byte(domain), b...))
	}
	orig := HistoricalReleasePinV1{OwnerID: p.OwnerID, OwnerSignerRef: "owner-sign", ReleaseSignerRef: "release-sign", CheckpointSignerRef: "checkpoint-sign", Owner: pub(0), Release: pub(1), Checkpoint: pub(2), Lane: p.Lane, ReleaseRef: p.ReleaseRef, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, LeaseSHA256: p.CancelLeaseSHA256, CheckpointRef: p.CheckpointRef, ReleaseEpoch: p.ReleaseEpoch, WriterGeneration: p.CancelWriterGeneration, LatestExpiryUnix: now - 9}
	held, e := p.ReleasedHeld()
	if e != nil {
		t.Fatal(e)
	}
	rc := HistoricalReleaseReceiptV1{Version: 1, Lane: p.Lane, PlanSHA256: ownerModeDigestV3(plan), ActionRef: p.ActionRef, EffectID: p.EffectID, OrderID: p.OrderID, OwnerID: p.OwnerID, OrderVersionBefore: p.OrderVersion, OrderVersionAfter: p.OrderVersion + 1, CustodyVersionBefore: p.CustodyVersion, CustodyVersionAfter: p.CustodyVersion + 1, CustodySHA256Before: p.CustodySHA256, CustodySHA256After: d("actual post custody"), TotalBeforeRaw: p.TotalRaw, TotalAfterRaw: p.TotalRaw, HeldBeforeRaw: p.HeldRaw, HeldAfterRaw: held, CanceledQtyRaw: p.RemainingQtyRaw, RiskReleasedRaw: p.RiskRaw, PositionFeeReleasedRaw: p.PositionFeeRaw, Status: "CANCELED"}
	receipt := raw(rc)
	ph, rh := ownerModeDigestV3(plan), ownerModeDigestV3(receipt)
	prior := raw(stockUnionOldEventV1{3, "owner-mode-outcome", p.ReleaseRef, p.ReleaseEpoch, p.Symbol, "old-destination", p.OriginalPlanSHA256, d("old outcome"), p.OriginalWriterID, p.OriginalWriterGeneration})
	event := raw(historicalStockEventV1{1, "HISTORICAL_RELEASE_ONLY_CANCEL", p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ActionRef, p.EffectID, ph, rh, 2, "historical-destination"})
	book := raw(map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "bookSequence": 22, "orders": []any{}})
	outbox := []ownerModeRecoveryEventV3{{p.OriginalPlanSHA256, ownerModeDigestV3(prior)}, {ph, ownerModeDigestV3(event)}}
	effects := []ownerModeRecoveryEffectV3{{"reserve-original", p.OriginalPlanSHA256, p.OriginalReserveReceiptSHA256}, {p.EffectID, ph, rh}}
	outcomes := []ownerModeRecoveryOutcomeV3{{p.OriginalPlanSHA256, d("old outcome")}, {ph, rh}}
	sourceDoc := map[string]any{"version": 3, "releaseRef": p.ReleaseRef, "releaseEpoch": p.ReleaseEpoch, "symbol": p.Symbol, "writerId": p.OriginalWriterID, "writerGeneration": p.OriginalWriterGeneration, "sourceSequence": 23, "bookSequence": 22, "bookSha256": ownerModeDigestV3(book), "custody": []ownerModeRecoveryCustodyV3{{p.OwnerID, p.CustodyRef, rc.CustodyVersionAfter, rc.CustodySHA256After}}, "positions": []any{}, "effects": effects, "outcomes": outcomes, "outbox": outbox}
	source := raw(sourceDoc)
	oldEpoch := int64(5)
	prefixRows := []historicalStockPrefixV1{{1, "OPEN_OWNER", "old-destination", "", &oldEpoch, d("old grant"), p.OriginalPlanSHA256, ownerModeDigestV3(prior), "41"}}
	prefix := raw(prefixRows)
	head := HistoricalStockOrderedHeadV1{p.OriginalWriterID, p.OriginalWriterGeneration, 23, 22, ownerModeDigestV3(source), ownerModeDigestV3(book), 2}
	pin := HistoricalStockOrderedReviewPinV1{Original: orig, Head: head, GrantSHA256: d("historical grant"), Destination: "historical-destination", PreviousDispatch: 1, NextDispatch: 2, PreviousEventSHA256: ownerModeDigestV3(prior), PrefixSHA256: ownerModeDigestV3(prefix), OrdinaryGrantEpoch: oldEpoch, OrdinaryGrantSHA256: d("old grant"), ApprovalRef: "review-admission", ApprovalSignerRef: "independent-reader-review", ApprovalKeySHA256: d("independent review key"), CurrentCheckpointRef: "current-cancel-checkpoint", OriginalIndependentAdmissionRef: "original-independent-admission", OriginalApprovedUntilUnix: now - 9, ExpiresUnix: now + 20, CurrentCheckpointExpiresUnix: now + 25}
	approvalSignature := bytes.Repeat([]byte{9}, 64) // externally pinned synthetic bytes, not a new signing domain
	r := HistoricalStockOrderedReviewV1{Version: 1, Kind: HistoricalStockOrderedReviewKindV1, Lane: p.Lane, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, AuthorityRef: p.ReleaseAuthorityRef, AuthoritySHA256: p.ReleaseAuthoritySHA256, WriterID: p.CancelWriterID, WriterGeneration: p.CancelWriterGeneration, LeaseSHA256: p.CancelLeaseSHA256, GrantSHA256: pin.GrantSHA256, Destination: pin.Destination, CurrentHead: head, PreviousDispatch: 1, PreviousEventOriginal: prior, PrefixOriginal: prefix, DispatchNo: 2, ActionRef: p.ActionRef, EffectID: p.EffectID, NativeTxID: "42", ApprovalSignerRef: pin.ApprovalSignerRef, ApprovalKeySHA256: pin.ApprovalKeySHA256, ApprovalSignature: approvalSignature, PlanOriginal: plan, ReceiptOriginal: receipt, EventOriginal: event, OwnerSignerRef: orig.OwnerSignerRef, OwnerKeySHA256: ownerModeDigestV3(pub(0)), OwnerSignature: sig(0, HistoricalReleaseDomainV1+"owner\n", plan), ReleaseSignerRef: orig.ReleaseSignerRef, ReleaseKeySHA256: ownerModeDigestV3(pub(1)), ReleaseSignature: sig(1, HistoricalReleaseDomainV1+"release\n", plan), CheckpointSignerRef: orig.CheckpointSignerRef, CheckpointKeySHA256: ownerModeDigestV3(pub(2)), CheckpointSignature: sig(2, HistoricalReleaseDomainV1+"checkpoint\n", plan), OriginalIndependentAdmissionRef: pin.OriginalIndependentAdmissionRef, OriginalApprovedUntilUnix: now - 9, PreSourceSequence: p.SourceSequence, PreBookSequence: p.BookSequence, PreSourceSHA256: p.SourceSHA256, PreBookSHA256: p.BookSHA256, PostSourceSequence: 23, PostBookSequence: 22, PostSourceOriginal: source, PostBookOriginal: book, CurrentSourceOriginal: source, CurrentBookOriginal: book}
	prepare := func(r HistoricalStockOrderedReviewV1, pin HistoricalStockOrderedReviewPinV1) (HistoricalStockOrderedReviewV1, HistoricalStockOrderedReviewPinV1, HistoricalStockOrderedCurrentProofV1) {
		pin.PrefixSHA256 = ownerModeDigestV3(r.PrefixOriginal)
		var ge *int64
		if pin.OrdinaryGrantEpoch > 0 {
			v := pin.OrdinaryGrantEpoch
			ge = &v
		}
		r.ApprovalOriginal = raw(historicalStockOrderedApprovalV1{1, HistoricalStockOrderedReviewKindV1, pin.ApprovalRef, p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ReleaseAuthorityRef, p.ReleaseAuthoritySHA256, p.CancelWriterID, p.CancelWriterGeneration, p.CancelLeaseSHA256, pin.GrantSHA256, pin.Destination, pin.PreviousDispatch, pin.PreviousEventSHA256, pin.PrefixSHA256, pin.NextDispatch, ge, pin.OrdinaryGrantSHA256, pin.Head, HistoricalStockOrderedReviewRoleV1, pin.ExpiresUnix})
		pin.ApprovalSHA256 = ownerModeDigestV3(r.ApprovalOriginal)
		pin.ApprovalSignatureSHA256 = ownerModeDigestV3(r.ApprovalSignature)
		cp := raw(HistoricalReleaseCurrentCheckpointV1{1, p.Lane, p.ReleaseRef, p.ReleaseEpoch, p.Symbol, p.ReleaseAuthorityRef, p.CancelWriterID, p.CancelWriterGeneration, p.CancelLeaseSHA256, pin.CurrentCheckpointRef, pin.Head.SourceSequence, pin.Head.BookSequence, pin.Head.SourceSHA256, pin.Head.BookSHA256, now - 1, pin.CurrentCheckpointExpiresUnix})
		return r, pin, HistoricalStockOrderedCurrentProofV1{cp, sig(1, HistoricalReleaseCurrentCheckpointDomainV1+"release\n", cp), sig(2, HistoricalReleaseCurrentCheckpointDomainV1+"checkpoint\n", cp)}
	}
	r, pin, cp := prepare(r, pin)
	q := HistoricalStockIndependentReviewPinV1{Scope: HistoricalStockOrderedReviewScopeV1{pin, cp}, RawReviewSHA256: ownerModeDigestV3(raw(r)), IndependentReadApprovalProofSHA256: d("externally authenticated read approval"), IndependentHistoricalGrantProofSHA256: d("externally authenticated historical grant"), IndependentOrdinaryGrantProofSHA256: d("externally authenticated original ordinary grant"), IndependentPreviousCursorProofSHA256: d("externally authenticated previous cursor"), IndependentSameXIDProofSHA256: d("externally authenticated actual original same xid"), ActionRef: r.ActionRef, EffectID: r.EffectID, NativeTxID: r.NativeTxID, PlanSHA256: ownerModeDigestV3(r.PlanOriginal), ReceiptSHA256: ownerModeDigestV3(r.ReceiptOriginal), EventSHA256: ownerModeDigestV3(r.EventOriginal), PreviousActor: prefixRows[0].Actor, PreviousNativeTxID: prefixRows[0].NativeTxID}
	return r, q, raw(r)
}
func TestHistoricalStockOrderedIndependentReviewTwoReadsV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	r, p, raw := historicalOrderedCurrentFixtureV1(t, now)
	v, e := VerifyHistoricalStockIndependentReviewV1(raw, p, now)
	if e != nil {
		t.Fatal(e)
	}
	n, actor, event, ok := v.NativeEventForReview(now)
	if !ok || n != r.DispatchNo || actor != "HISTORICAL_RELEASE_ONLY" || !bytes.Equal(event, r.EventOriginal) {
		t.Fatal("exact original only")
	}
	event[0] ^= 1
	_, _, event, ok = v.NativeEventForReview(now)
	if !ok || !bytes.Equal(event, r.EventOriginal) {
		t.Fatal("original bytes alias")
	}
	if _, _, _, ok = v.NativeEventForReview(p.Scope.Pin.ExpiresUnix); ok {
		t.Fatal("expired review")
	}
	for _, change := range []func(*HistoricalStockIndependentReviewPinV1){
		func(q *HistoricalStockIndependentReviewPinV1) { q.IndependentOrdinaryGrantProofSHA256 = "" },
		func(q *HistoricalStockIndependentReviewPinV1) { q.IndependentHistoricalGrantProofSHA256 = "" },
		func(q *HistoricalStockIndependentReviewPinV1) { q.IndependentSameXIDProofSHA256 = "" },
		func(q *HistoricalStockIndependentReviewPinV1) { q.PreviousNativeTxID = "999" },
		func(q *HistoricalStockIndependentReviewPinV1) { q.NativeTxID = "999" },
		func(q *HistoricalStockIndependentReviewPinV1) { q.ReceiptSHA256 = rnTestHash("wrong original receipt") },
	} {
		q := p
		change(&q)
		if _, e = VerifyHistoricalStockIndependentReviewV1(raw, q, now); e == nil {
			t.Fatal("wrong independently pinned proof admitted")
		}
	}
	cfg := v8ClientFixtureTLS(t)
	cfg.Symbol = r.Symbol
	cfg.Writer = r.WriterID
	leaf, e := tls.X509KeyPair(cfg.WriterCertPEM, cfg.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil {
		t.Fatal(e)
	}
	cCfg := HistoricalStockOrderedReviewClientConfigV1{TLS: cfg, ReviewPin: p, ServerSPKISHA256: rnTestHash("review server key"), ReaderCertificateSHA256: ownerModeDigestV3(leaf.Leaf.Raw), ReaderSPKISHA256: ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo), HistoricalWriterURI: "spiffe://fixture.local/historical/cancel-writer", HistoricalWriterCertificateSHA256: rnTestHash("historical writer certificate"), HistoricalWriterSPKISHA256: rnTestHash("historical writer key")}
	c, e := NewHistoricalStockOrderedReviewClientV1(cCfg)
	if e != nil {
		t.Fatal("fixed no-socket constructor", e)
	}
	defer c.Close()
	for _, change := range []func(*HistoricalStockOrderedReviewClientConfigV1){
		func(q *HistoricalStockOrderedReviewClientConfigV1) { q.HistoricalWriterURI = q.TLS.WriterURI },
		func(q *HistoricalStockOrderedReviewClientConfigV1) { q.ServerSPKISHA256 = q.HistoricalWriterSPKISHA256 },
		func(q *HistoricalStockOrderedReviewClientConfigV1) { q.TLS.Origin = "https://8.8.8.8:443" },
	} {
		q := cCfg
		change(&q)
		if n, e := NewHistoricalStockOrderedReviewClientV1(q); e == nil {
			n.Close()
			t.Fatal("role alias/public origin admitted")
		}
	}
	calls := 0
	badSecond := false
	c.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(HistoricalStockOrderedReviewRequestV1{r.Symbol})
		if req.URL.Path != HistoricalStockOrderedReviewPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("fixed no-token review request")
		}
		out := bytes.Clone(raw)
		if badSecond && calls%2 == 0 {
			out[0] ^= 1
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(out)), ContentLength: int64(len(out))}, nil
	})}
	if _, e = c.ReadAndVerifyNext(t.Context(), p); e != nil || calls != 2 {
		t.Fatal("two exact review reads", calls, e)
	}
	bad := p
	bad.IndependentPreviousCursorProofSHA256 = rnTestHash("different retained cursor")
	if _, e = c.ReadAndVerifyNext(t.Context(), bad); e == nil || calls != 2 {
		t.Fatal("runtime repin attempted read")
	}
	badSecond = true
	if _, e = c.ReadAndVerifyNext(context.Background(), p); e == nil || calls != 4 {
		t.Fatal("different second read admitted")
	}
}
