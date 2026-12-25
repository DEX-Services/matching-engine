package futuresv2wallet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func sealUnionIndependentFixtureV1(t *testing.T, r *StockUnionPublicationReviewV1, current NativePlanVerifiedPrestateV1, cp, sig []byte, now int64) (StockUnionIndependentReviewPinV1, []byte) {
	t.Helper()
	p, _ := unionSealFixtureV1(t, r)
	p.Head = conditionalHeadV1(current)
	r.Head = p.Head
	p.CurrentCheckpointSigner = OwnerFeeSignerPinV1{Ref: current.pin.CheckpointSignerRef, Key: current.pin.CheckpointSigner}
	p.CurrentCheckpointManifestSHA256 = ownerModeDigestV3(cp)
	p.ExpiresUnix = now + 25
	r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature = cp, sig
	r.CurrentCheckpointSignerRef, r.CurrentCheckpointKeySHA256 = p.CurrentCheckpointSigner.Ref, ownerModeDigestV3(p.CurrentCheckpointSigner.Key)
	r.ReadApprovalOriginal = recoveryJSONV3(t, stockUnionApprovalV1{1, p.ReadApprovalRef, p.Head, p.GrantEpoch, p.GrantSHA256, p.Destination, p.PreviousDispatch, p.PreviousEventSHA256, p.NextDispatch, StockUnionPublicationReviewRoleV1, p.ExpiresUnix})
	p.ReadApprovalSHA256 = ownerModeDigestV3(r.ReadApprovalOriginal)
	raw, e := EncodeStockUnionPublicationReviewV1(*r, p, now)
	if e != nil {
		t.Fatal("exact native union review", e)
	}
	q := StockUnionIndependentReviewPinV1{Scope: p, RawReviewSHA256: ownerModeDigestV3(raw), IndependentReadApprovalProofSHA256: rnTestHash("synthetic independent read proof"), Actor: r.Actor, ItemRef: r.ItemRef, NativeTxID: r.NativeTxID, PlanSHA256: r.PlanSHA256, OutcomeSHA256: r.OutcomeSHA256, EventSHA256: r.EventSHA256, IndependentActorProofSHA256: rnTestHash("synthetic independently retained exact actor intake and authority"), IndependentSameXIDProofSHA256: rnTestHash("synthetic independently authenticated same XID"), PreviousActor: r.PreviousActor, PreviousNativeTxID: r.PreviousNativeTxID}
	if r.PreviousDispatch > 0 {
		q.IndependentPreviousCursorProofSHA256 = rnTestHash("synthetic independently retained previous cursor")
	}
	return q, raw
}

func unionCurrentFixtureV1(t *testing.T, r StockUnionPublicationReviewV1, now int64) (NativePlanVerifiedPrestateV1, []byte, []byte) {
	t.Helper()
	h := r.Head
	cp := NativePlanCheckpointV1{Version: 3, CheckpointRef: h.CheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: ownerModeDigestV3(r.CurrentSourceOriginal), BookSHA256: ownerModeDigestV3(r.CurrentBookOriginal), ObservedUnix: now - 1, ExpiresUnix: now + 35}
	cpRaw := recoveryJSONV3(t, cp)
	signer := protectPinV1(2, "current-publication-checkpoint")
	pin := NativePlanPrestatePinV1{Version: 3, Lane: NativeStockPlanLaneV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, LeaseSHA256: h.LeaseSHA256, CheckpointSignerRef: signer.Ref, CheckpointSigner: signer.Key, ExpiresUnix: cp.ExpiresUnix}
	rr := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 3, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: cp.SourceSHA256, BookSHA256: cp.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(r.CurrentSourceOriginal), BookBytes: base64.StdEncoding.EncodeToString(r.CurrentBookOriginal)})
	sig := protectSignV1(2, nativeStockCheckpointDomainV1, cpRaw)
	v, e := VerifyNativePlanPrestateV1(pin, rr, cpRaw, sig, now)
	if e != nil {
		t.Fatal("actual independently signed stock current fixture", e)
	}
	return v, cpRaw, sig
}

func unionReadOriginalFixtureV1(r StockUnionPublicationReviewV1, rr *ownerModeRecoveryReadV3, p *OwnerModeRecoveryPinV3, c NativePlanVerifiedPrestateV1, now int64) {
	rr.PostSourceBytes = base64.StdEncoding.EncodeToString(r.PostSourceOriginal)
	rr.PostSourceSHA256 = r.PostSourceSHA256
	rr.CurrentSourceSHA256 = c.pin.SourceSHA256
	rr.CurrentBookSHA256 = c.pin.BookSHA256
	rr.CurrentSourceSequence = c.pin.SourceSequence
	rr.CurrentBookSequence = c.pin.BookSequence
	p.CurrentCheckpointRef = c.pin.CheckpointRef
	p.CheckpointSignerRef = c.pin.CheckpointSignerRef
	p.CheckpointSignerSHA256 = ownerModeDigestV3(c.pin.CheckpointSigner)
	p.LeaseSHA256 = c.pin.LeaseSHA256
	p.ExpiresUnix = now + 35
}

func TestStockUnionIndependentlyVerifiedOriginalReviewV1(t *testing.T) {
	now := time.Now().UTC().Unix()
	for _, actor := range []string{"OPEN_OWNER", "OPEN_BOT", "EXIT_OWNER", "EXIT_BOT_CANCEL"} {
		t.Run(actor, func(t *testing.T) {
			r, _, _ := unionOldFixtureV1(t, actor, actor == "EXIT_OWNER" || actor == "EXIT_BOT_CANCEL")
			current, cp, sig := unionCurrentFixtureV1(t, r, now)
			pin, raw := sealUnionIndependentFixtureV1(t, &r, current, cp, sig, now)
			evidence := StockUnionVerifiedOriginalEvidenceV1{}
			if actor == "OPEN_OWNER" || actor == "OPEN_BOT" {
				f := newRecoveryFixtureV3(t, "post-only")
				if !bytes.Equal(f.plan, r.PlanOriginal) {
					t.Fatal("different opening fixture plan")
				}
				unionReadOriginalFixtureV1(r, &f.r, &f.pin, current, now)
				rp, reader, mRaw, _ := f.sealed(t, nil)
				var m OwnerModeRecoveryManifestV3
				if json.Unmarshal(mRaw, &m) != nil {
					t.Fatal("opening manifest")
				}
				m.ObservedUnix, m.ExpiresUnix = now, now+20
				mRaw = recoveryJSONV3(t, m)
				v, e := VerifyOwnerModeRecoveryV3(rp, f.plan, reader, mRaw, ed25519.Sign(f.key, append([]byte(OwnerModeRecoveryDomainV3), mRaw...)), now)
				if e != nil {
					t.Fatal("actual independently signed opening recovery", e)
				}
				evidence.Open = &v
				pin.OriginalReadSHA256, pin.OriginalRecoverySignerRef, pin.OriginalRecoveryKeySHA256, pin.OriginalRecoveryKey = m.ReaderSHA256, rp.RecoverySignerRef, ownerModeDigestV3(rp.RecoverySigner), rp.RecoverySigner
			} else {
				f := newExitRecoveryFixtureV3(t, "CANCEL")
				if !bytes.Equal(f.plan, r.PlanOriginal) {
					t.Fatal("different exit fixture plan")
				}
				unionReadOriginalFixtureV1(r, &f.r, &f.pin, current, now)
				rp, reader, mRaw, _ := f.sealed(t)
				var m AtomicV3ExitRecoveryManifest
				if json.Unmarshal(mRaw, &m) != nil {
					t.Fatal("exit manifest")
				}
				m.ObservedUnix, m.ExpiresUnix = now, now+20
				mRaw = recoveryJSONV3(t, m)
				v, e := VerifyAtomicV3ExitRecovery(rp, f.plan, reader, mRaw, ed25519.Sign(f.key, append([]byte(AtomicV3ExitRecoveryDomain), mRaw...)), now)
				if e != nil {
					t.Fatal("actual independently signed exit recovery", e)
				}
				evidence.Exit = &v
				pin.OriginalReadSHA256, pin.OriginalRecoverySignerRef, pin.OriginalRecoveryKeySHA256, pin.OriginalRecoveryKey = m.ReaderSHA256, rp.RecoverySignerRef, ownerModeDigestV3(rp.RecoverySigner), rp.RecoverySigner
			}
			v, e := VerifyStockUnionIndependentReviewV1(raw, pin, current, evidence, now)
			if e != nil {
				t.Fatal("exact original review", e)
			}
			dispatch, a, event, ok := v.NativeEventForReview(now)
			if !ok || dispatch != r.DispatchNo || a != actor || !bytes.Equal(event, r.EventOriginal) {
				t.Fatal("exact review bytes")
			}
			event[0] ^= 1
			if _, _, got, ok := v.NativeEventForReview(now); !ok || !bytes.Equal(got, r.EventOriginal) {
				t.Fatal("mutable event")
			}
			if _, _, _, ok = v.NativeEventForReview(now + 20); ok {
				t.Fatal("shorter original recovery horizon ignored")
			}
			// A union raw actor label/ordinary receipt is not independent authority.
			bad := pin
			bad.IndependentActorProofSHA256 = ""
			if _, e = VerifyStockUnionIndependentReviewV1(raw, bad, current, evidence, now); e == nil {
				t.Fatal("missing native intake/actor proof")
			}
			bad = pin
			bad.OriginalReadSHA256 = rnTestHash("other original")
			if _, e = VerifyStockUnionIndependentReviewV1(raw, bad, current, evidence, now); e == nil {
				t.Fatal("other original accepted")
			}
			if _, e = VerifyStockUnionIndependentReviewV1(raw, pin, current, StockUnionVerifiedOriginalEvidenceV1{}, now); e == nil {
				t.Fatal("native raw became original authority")
			}
			calls := 0
			client := &StockUnionPublicationReviewClientV1{scope: pin.Scope, reviewPin: pin, target: "https://127.0.0.1:443" + StockUnionPublicationReviewPathV1, http: &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
				calls++
				b, _ := io.ReadAll(req.Body)
				want, _ := json.Marshal(StockUnionPublicationReviewRequestV1{r.Head.Symbol})
				if req.URL.Path != StockUnionPublicationReviewPathV1 || req.Method != "POST" || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
					t.Fatal("fixed no-token review request")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw))}, nil
			})}}
			if _, e = client.ReadAndVerifyNext(context.Background(), pin, current, evidence); e != nil || calls != 2 {
				t.Fatal("exact two review reads", e, calls)
			}
			bad = pin
			bad.IndependentActorProofSHA256 = rnTestHash("other externally retained actor proof")
			if _, e = client.ReadAndVerifyNext(context.Background(), bad, current, evidence); e == nil || calls != 2 {
				t.Fatal("runtime re-pin accepted or read")
			}
		})
	}
}

func TestStockUnionIndependentlyVerifiedUnequalReviewV1(t *testing.T) {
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
	v, e := VerifyStockUnionIndependentReviewV1(raw, pin, post.state, StockUnionVerifiedOriginalEvidenceV1{Unequal: &unequal}, now)
	if e != nil {
		t.Fatal("independently verified unequal union", e)
	}
	if n, a, event, ok := v.NativeEventForReview(now); !ok || n != 1 || a != "EXIT_UNEQUAL_PAIRED" || !bytes.Equal(event, first.event) {
		t.Fatal("exact unequal event")
	}
	bad := pin
	bad.OriginalReadSHA256 = rnTestHash("wrong separately approved read")
	if _, e = VerifyStockUnionIndependentReviewV1(raw, bad, post.state, StockUnionVerifiedOriginalEvidenceV1{Unequal: &unequal}, now); e == nil {
		t.Fatal("foreign original")
	}
}
