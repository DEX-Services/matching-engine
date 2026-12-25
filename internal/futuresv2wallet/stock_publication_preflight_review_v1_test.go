package futuresv2wallet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func retainedPrestateFixtureV1(t *testing.T, current NativePlanVerifiedPrestateV1, source, book, cp, sig []byte) StockPublicationRetainedPrestateV1 {
	p := current.pin
	raw := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: p.SourceSequence, BookSequence: p.BookSequence, SourceSHA256: p.SourceSHA256, BookSHA256: p.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
	return StockPublicationRetainedPrestateV1{p, raw, cp, sig}
}
func retainedPreflightFixtureV1(t *testing.T, r StockUnionPublicationReviewV1, p StockUnionIndependentReviewPinV1, raw []byte, proof StockPublicationRetainedReviewV1, now int64) (StockPublicationPreflightPinV1, []byte) {
	t.Helper()
	rpf := recoveryJSONV3(t, proof)
	h := r.Head
	q := StockPublicationPreflightPinV1{Mode: StockPublicationActiveReviewModeV1, Active: &p.Scope, Reference: StockPublicationPreflightReferenceV1{h.ReleaseRef, h.ReleaseEpoch, h.Symbol, "", r.GrantEpoch, r.GrantSHA256, r.Destination, r.PreviousDispatch, r.PreviousEventSHA256, r.PreviousActor, r.PreviousNativeTxID, r.DispatchNo, r.Actor, r.ItemRef, r.NativeTxID, r.PlanSHA256, r.OutcomeSHA256, r.EventSHA256}, NativeReviewSHA256: ownerModeDigestV3(raw), RetainedProofSHA256: ownerModeDigestV3(rpf), IndependentProofApprovalRef: "independent-retained-review", IndependentProofApprovalSHA256: rnTestHash("independent exact retained DTO authentication"), ExpiresUnix: now + 15}
	env, e := EncodeStockPublicationPreflightV1(raw, raw, rpf, q, now)
	if e != nil {
		t.Fatal("exact held native preflight", e)
	}
	return q, env
}
func TestStockPublicationRetainedPreflightOrdinaryV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	for _, actor := range []string{"OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL"} {
		t.Run(actor, func(t *testing.T) {
			r, _, _ := unionOldFixtureV1(t, actor, actor == "EXIT_OWNER" || actor == "EXIT_BOT_CANCEL")
			current, cp, sig := unionCurrentFixtureV1(t, r, now)
			pin, raw := sealUnionIndependentFixtureV1(t, &r, current, cp, sig, now)
			a := StockPublicationRetainedActiveV1{Pin: pin, Current: retainedPrestateFixtureV1(t, current, r.CurrentSourceOriginal, r.CurrentBookOriginal, cp, sig)}
			if actor == "OPEN_OWNER" || actor == "OPEN_BOT" {
				f := newRecoveryFixtureV3(t, "post-only")
				unionReadOriginalFixtureV1(r, &f.r, &f.pin, current, now)
				rp, reader, mRaw, _ := f.sealed(t, nil)
				var m OwnerModeRecoveryManifestV3
				if json.Unmarshal(mRaw, &m) != nil {
					t.Fatal("manifest")
				}
				m.ObservedUnix, m.ExpiresUnix = now, now+20
				mRaw = recoveryJSONV3(t, m)
				a.Ordinary = &StockPublicationRetainedOrdinaryOriginalV1{rp, f.plan, reader, mRaw, ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), mRaw...))}
				a.Pin.OriginalReadSHA256, a.Pin.OriginalRecoverySignerRef, a.Pin.OriginalRecoveryKeySHA256, a.Pin.OriginalRecoveryKey = m.ReaderSHA256, rp.RecoverySignerRef, ownerModeDigestV3(rp.RecoverySigner), rp.RecoverySigner
			} else {
				f := newExitRecoveryFixtureV3(t, "CANCEL")
				unionReadOriginalFixtureV1(r, &f.r, &f.pin, current, now)
				rp, reader, mRaw, _ := f.sealed(t)
				var m AtomicV3ExitRecoveryManifest
				if json.Unmarshal(mRaw, &m) != nil {
					t.Fatal("manifest")
				}
				m.ObservedUnix, m.ExpiresUnix = now, now+20
				mRaw = recoveryJSONV3(t, m)
				a.Ordinary = &StockPublicationRetainedOrdinaryOriginalV1{rp, f.plan, reader, mRaw, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mRaw...))}
				a.Pin.OriginalReadSHA256, a.Pin.OriginalRecoverySignerRef, a.Pin.OriginalRecoveryKeySHA256, a.Pin.OriginalRecoveryKey = m.ReaderSHA256, rp.RecoverySignerRef, ownerModeDigestV3(rp.RecoverySigner), rp.RecoverySigner
			}
			proof := StockPublicationRetainedReviewV1{Version: 1, Mode: StockPublicationActiveReviewModeV1, Active: &a}
			p, env := retainedPreflightFixtureV1(t, r, a.Pin, raw, proof, now)
			v, e := VerifyStockPublicationHeldPreflightV1(env, p, now)
			if e != nil {
				t.Fatal("actual independent retained proof", e)
			}
			ref, event, reason, ok := v.HeldReview(now)
			if !ok || ref.Actor != actor || !bytes.Equal(event, r.EventOriginal) || reason != StockPublicationPreflightHoldV1 {
				t.Fatal("verified review must remain held")
			}
			bad := a
			missing := *a.Ordinary
			missing.Signature = nil
			bad.Ordinary = &missing
			wrong := proof
			wrong.Active = &bad
			q, b := retainedPreflightFixtureV1(t, r, a.Pin, raw, wrong, now)
			if _, e = VerifyStockPublicationHeldPreflightV1(b, q, now); e == nil {
				t.Fatal("independently repinned invalid original signature promoted")
			}
			if _, _, _, ok = v.HeldReview(p.ExpiresUnix); ok {
				t.Fatal("expired held result")
			}
		})
	}
}
func TestStockPublicationRetainedPreflightHistoricalV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	r, h, raw := historicalOrderedCurrentFixtureV1(t, now)
	proof := StockPublicationRetainedReviewV1{Version: 1, Mode: StockPublicationHistoricalReviewModeV1, Historical: &h}
	rpf := recoveryJSONV3(t, proof)
	p := StockPublicationPreflightPinV1{Mode: StockPublicationHistoricalReviewModeV1, Historical: &h.Scope, Reference: StockPublicationPreflightReferenceV1{r.ReleaseRef, r.ReleaseEpoch, r.Symbol, r.AuthorityRef, 0, r.GrantSHA256, r.Destination, r.PreviousDispatch, h.Scope.Pin.PreviousEventSHA256, h.PreviousActor, h.PreviousNativeTxID, r.DispatchNo, "HISTORICAL_RELEASE_ONLY", r.ActionRef, r.NativeTxID, h.PlanSHA256, h.ReceiptSHA256, h.EventSHA256}, NativeReviewSHA256: ownerModeDigestV3(raw), RetainedProofSHA256: ownerModeDigestV3(rpf), IndependentProofApprovalRef: "independent-retained-historical", IndependentProofApprovalSHA256: rnTestHash("external retained historical proof approval"), ExpiresUnix: now + 15}
	env, e := EncodeStockPublicationPreflightV1(raw, raw, rpf, p, now)
	if e != nil {
		t.Fatal(e)
	}
	cfg := v8ClientFixtureTLS(t)
	cfg.Symbol = r.Symbol
	cfg.Writer = r.WriterID
	leaf, e := tls.X509KeyPair(cfg.WriterCertPEM, cfg.WriterKeyPEM)
	if e != nil || leaf.Leaf == nil {
		t.Fatal(e)
	}
	c, e := NewStockPublicationPreflightClientV1(StockPublicationPreflightClientConfigV1{TLS: cfg, ReviewPin: p, ServerSPKISHA256: rnTestHash("dedicated preflight server"), ReaderCertificateSHA256: ownerModeDigestV3(leaf.Leaf.Raw), ReaderSPKISHA256: ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo), NativeWriterURI: "spiffe://fixture.local/historical/preflight-writer", NativeWriterCertificateSHA256: rnTestHash("writer cert"), NativeWriterSPKISHA256: rnTestHash("writer key")})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	calls := 0
	c.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(req.Body)
		want, _ := json.Marshal(StockUnionPublicationReviewRequestV1{r.Symbol})
		if req.URL.Path != StockPublicationHistoricalPreflightPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 {
			t.Fatal("fixed no-token preflight")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(env)), ContentLength: int64(len(env))}, nil
	})}
	v, e := c.ReadAndVerifyHeld(t.Context(), p)
	if e != nil || calls != 1 {
		t.Fatal("one actual server double-read handoff", e, calls)
	}
	ref, event, reason, ok := v.HeldReview(now + 1)
	if !ok || ref.Actor != "HISTORICAL_RELEASE_ONLY" || !bytes.Equal(event, r.EventOriginal) || reason != StockPublicationPreflightHoldV1 {
		t.Fatal("historical review must remain held")
	}
	p2 := p
	p2.IndependentProofApprovalSHA256 = rnTestHash("different external proof")
	if _, e = c.ReadAndVerifyHeld(t.Context(), p2); e == nil || calls != 1 {
		t.Fatal("repin")
	}
	h.IndependentHistoricalGrantProofSHA256 = ""
	proof.Historical = &h
	bad := recoveryJSONV3(t, proof)
	p2 = p
	p2.RetainedProofSHA256 = ownerModeDigestV3(bad)
	badEnv, e := EncodeStockPublicationPreflightV1(raw, raw, bad, p2, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyStockPublicationHeldPreflightV1(badEnv, p2, now); e == nil {
		t.Fatal("raw transport digest falsely issued independent historical proof")
	}
}
func TestStockPublicationRetainedPreflightUnequalV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	p := unequalPlanFixtureV1()
	p.First.LotID = "union-long:LONG"
	p.Second.LotID = "union-short:SHORT"
	makeCust := func(l AtomicV3ExitLeg) ownerModeRecoveryCustodyV3 {
		return ownerModeRecoveryCustodyV3{l.OwnerID, l.CustodyRef, l.CustodyVersion, l.CustodySHA256}
	}
	makeLot := func(l AtomicV3ExitLeg) ownerModeRecoveryLotV3 {
		return ownerModeRecoveryLotV3{ID: l.LotID, Account: l.OwnerID, Side: l.Side, QtyRaw: l.QtyRaw, EntryPriceRaw: p.PriceRaw, EntryNotionalRaw: json.Number(strconv.FormatInt(l.EntryNotionalRaw, 10)), RiskRaw: l.RiskRaw, FeeRaw: l.FeeRaw, Version: l.Version, OriginOrderID: l.OrderID}
	}
	book := recoveryJSONV3(t, ownerModeRecoveryBookImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, BookSequence: 1, Orders: recoveryRowsV3(t)})
	f := unequalSequenceFixtureV1{source: ownerModeRecoverySourceImageV3{Version: 3, ReleaseRef: p.ReleaseRef, ReleaseEpoch: p.ReleaseEpoch, Symbol: p.Symbol, WriterID: p.WriterID, WriterGeneration: p.WriterGeneration, SourceSequence: 1, BookSequence: 1, BookSHA256: ownerModeDigestV3(book), Custody: recoveryRowsV3(t, makeCust(p.First), makeCust(p.Second), ownerModeRecoveryCustodyV3{p.Clearing.OwnerID, p.Clearing.CustodyRef, p.Clearing.Version, p.Clearing.CustodySHA256}), Positions: recoveryRowsV3(t, makeLot(p.First), makeLot(p.Second)), Effects: recoveryRowsV3(t), Outcomes: recoveryRowsV3(t), Outbox: recoveryRowsV3(t)}, book: book, cash: map[string]int64{p.First.OwnerID: 100, p.Second.OwnerID: 100}, held: map[string]int64{p.First.OwnerID: 20, p.Second.OwnerID: 20}, lease: rnTestHash("actual scoped original lease"), now: now}
	pre := unequalSequenceStateV1(t, p, &f, now-12, "union-previous-cp", 1)
	first, post := unequalSequenceCommitFixtureV1(t, &f, p, pre, now-6, "42", "union-current-cp", 2)
	unequal, e := first.verify(post)
	if e != nil {
		t.Fatal("actual separate original verifier", e)
	}
	plan, e := EncodeStockUnequalPairedPlanV1(first.plan)
	if e != nil {
		t.Fatal(e)
	}
	r := StockUnionPublicationReviewV1{Version: 1, ReviewOnly: true, Head: conditionalHeadV1(post.state), GrantEpoch: 2, GrantSHA256: rnTestHash("actual review grant"), Destination: "fixture-destination", DispatchNo: 1, CurrentDispatch: 1, Actor: "EXIT_UNEQUAL_PAIRED", ItemRef: first.plan.ActionRef, NativeTxID: first.receipt.NativeTxID, PlanOriginal: plan, OutcomeOriginal: first.raw, EventOriginal: first.event, Effects: []StockUnionPublicationEffectV1{{first.plan.EffectID, first.raw}}, LongLegOriginal: first.receipt.LongLeg, ShortLegOriginal: first.receipt.ShortLeg, PreSourceSequence: first.plan.SourceSequence, PreBookSequence: first.plan.BookSequence, PreSourceSHA256: first.plan.SourceSHA256, PreBookSHA256: first.plan.BookSHA256, PostSourceSequence: post.state.pin.SourceSequence, PostBookSequence: post.state.pin.BookSequence, PostSourceOriginal: post.source, PostBookOriginal: book, CurrentSourceOriginal: post.source, CurrentBookOriginal: book}
	pin, raw := sealUnionIndependentFixtureV1(t, &r, post.state, post.raw, post.sig, now)
	pin.OriginalReadSHA256 = unequal.readSHA
	up, ur := first.retained(post)
	a := StockPublicationRetainedActiveV1{Pin: pin, Current: retainedPrestateFixtureV1(t, post.state, post.source, book, post.raw, post.sig), Unequal: &StockPublicationRetainedUnequalOriginalV1{Pin: up, Pre: retainedPrestateFixtureV1(t, pre.state, pre.source, book, pre.raw, pre.sig), Reader: ur}}
	proof := StockPublicationRetainedReviewV1{Version: 1, Mode: StockPublicationActiveReviewModeV1, Active: &a}
	q, env := retainedPreflightFixtureV1(t, r, pin, raw, proof, now)
	v, e := VerifyStockPublicationHeldPreflightV1(env, q, now)
	if e != nil {
		t.Fatal("actual separately verified unequal original", e)
	}
	ref, event, reason, ok := v.HeldReview(now)
	if !ok || ref.Actor != "EXIT_UNEQUAL_PAIRED" || !bytes.Equal(event, first.event) || reason != StockPublicationPreflightHoldV1 {
		t.Fatal("must remain held")
	}
	a.Unequal.Pre.Signature = nil
	q, env = retainedPreflightFixtureV1(t, r, pin, raw, proof, now)
	if _, e = VerifyStockPublicationHeldPreflightV1(env, q, now); e == nil {
		t.Fatal("repinned unequal with missing original prestate signature accepted")
	}
}
