package futuresv2wallet

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"testing"
	"time"
)

// Synthetic actual source image and receipt fixtures from the already
// reviewed original recovery tests, now with exact separately signed
// original participant and current checkpoint evidence. No native query.
func feeOrderedSealFixtureV1(t *testing.T, r StockFeeOrderedReviewV1, p StockFeeOrderedIndependentReviewPinV1, source, book []byte, orig NativePlanCheckpointV1, now int64) (StockFeeOrderedReviewV1, StockFeeOrderedIndependentReviewPinV1, NativePlanVerifiedPrestateV1, []byte) {
	t.Helper()
	scope := p.Scope
	h := scope.Head
	var doc ownerFeeRecoverySourceV5
	if json.Unmarshal(source, &doc) != nil {
		t.Fatal("source")
	}
	dest := "fee-publication-destination"
	kind := "owner-fee-mode-outcome"
	inner := ""
	if r.Actor == "FEE_EXIT" {
		kind = "owner-fee-exit-outcome"
		inner = ownerModeDigestV3(r.InnerPlanOriginal)
	}
	r.EventOriginal = recoveryJSONV3(t, stockFeeOrderedEventV1{5, OwnerFeeLaneV1, kind, orig.ReleaseRef, orig.ReleaseEpoch, orig.Symbol, dest, ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.OutcomeOriginal), orig.WriterID, orig.WriterGeneration, inner})
	// The exact synthetic native source outbox has one immutable selected row.
	doc.Outbox = []json.RawMessage{recoveryJSONV3(t, ownerFeeImageEventV5{ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.EventOriginal)})}
	source = recoveryJSONV3(t, doc)
	r.PostSourceOriginal, r.CurrentSourceOriginal = source, source
	r.PostBookOriginal, r.CurrentBookOriginal = book, book
	r.PostSourceSHA256, r.PostBookSHA256 = ownerModeDigestV3(source), ownerModeDigestV3(book)
	r.PostSourceSequence, r.PostBookSequence = doc.SourceSequence, doc.BookSequence
	h = ConditionalProtectionHeadV1{orig.ReleaseRef, orig.ReleaseEpoch, orig.Symbol, orig.WriterID, orig.WriterGeneration, rnTestHash("independently approved current V5 reader lease"), "current-fee-review-checkpoint", doc.SourceSequence, doc.BookSequence, r.PostSourceSHA256, r.PostBookSHA256}
	scope.Head = h
	scope.GrantEpoch = 2
	scope.GrantSHA256 = rnTestHash("independent current fee grant")
	scope.Destination = dest
	scope.PreviousDispatch = 0
	scope.NextDispatch = 1
	scope.ExpiresUnix = now + 10
	scope.ApprovalRef = "fee-review-admission"
	scope.ApprovalSignerRef = "independent-fee-review"
	scope.ApprovalKeySHA256 = rnTestHash("fee-review-key")
	scope.CurrentCheckpointSigner = protectPinV1(41, "actual-current-fee-checkpoint")
	scope.OriginalCheckpointSigner = protectPinV1(42, "actual-original-fee-checkpoint")
	r.Version, r.Kind, r.Lane, r.ReviewOnly = 1, StockFeeOrderedReviewKindV1, OwnerFeeLaneV1, true
	r.Head = h
	r.GrantEpoch = scope.GrantEpoch
	r.GrantSHA256 = scope.GrantSHA256
	r.Destination = dest
	r.DispatchNo, r.CurrentDispatch = 1, 1
	r.NativeTxID = "42"
	r.PreSourceSequence, r.PreBookSequence, r.PreSourceSHA256, r.PreBookSHA256 = orig.SourceSequence, orig.BookSequence, orig.SourceSHA256, orig.BookSHA256
	r.OriginalCheckpointOriginal = recoveryJSONV3(t, orig)
	r.OriginalCheckpointSignerRef = scope.OriginalCheckpointSigner.Ref
	r.OriginalCheckpointKeySHA256 = ownerModeDigestV3(scope.OriginalCheckpointSigner.Key)
	r.OriginalCheckpointSignature = protectSignV1(42, OwnerFeeCheckpointDomainV5, r.OriginalCheckpointOriginal)
	scope.OriginalCheckpointSHA256 = ownerModeDigestV3(r.OriginalCheckpointOriginal)
	cur := NativePlanCheckpointV1{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: h.CheckpointRef, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, ObservedUnix: now - 1, ExpiresUnix: now + 15}
	r.CurrentCheckpointOriginal = recoveryJSONV3(t, cur)
	r.CurrentCheckpointSignerRef = scope.CurrentCheckpointSigner.Ref
	r.CurrentCheckpointKeySHA256 = ownerModeDigestV3(scope.CurrentCheckpointSigner.Key)
	r.CurrentCheckpointSignature = protectSignV1(41, OwnerFeeCheckpointDomainV5, r.CurrentCheckpointOriginal)
	scope.CurrentCheckpointSHA256 = ownerModeDigestV3(r.CurrentCheckpointOriginal)
	r.ReadApprovalOriginal = recoveryJSONV3(t, stockFeeOrderedApprovalV1{1, StockFeeOrderedReviewKindV1, OwnerFeeLaneV1, scope.ApprovalRef, h, scope.GrantEpoch, scope.GrantSHA256, dest, 0, "", 1, StockFeeOrderedReviewRoleV1, scope.ExpiresUnix})
	r.ReadApprovalSignerRef = scope.ApprovalSignerRef
	r.ReadApprovalKeySHA256 = scope.ApprovalKeySHA256
	r.ReadApprovalSignature = bytes.Repeat([]byte{9}, 64)
	scope.ApprovalSHA256 = ownerModeDigestV3(r.ReadApprovalOriginal)
	scope.ApprovalSignatureSHA256 = ownerModeDigestV3(r.ReadApprovalSignature)
	cpPin := NativePlanPrestatePinV1{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, CheckpointRef: h.CheckpointRef, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, LeaseSHA256: h.LeaseSHA256, CheckpointSignerRef: scope.CurrentCheckpointSigner.Ref, CheckpointSigner: scope.CurrentCheckpointSigner.Key, ExpiresUnix: cur.ExpiresUnix}
	currentRead := recoveryJSONV3(t, nativePlanPrestateReadV1{Version: 5, Lane: OwnerFeeLaneV1, ReleaseRef: h.ReleaseRef, ReleaseEpoch: h.ReleaseEpoch, Symbol: h.Symbol, WriterID: h.WriterID, WriterGeneration: h.WriterGeneration, SourceSequence: h.SourceSequence, BookSequence: h.BookSequence, SourceSHA256: h.SourceSHA256, BookSHA256: h.BookSHA256, SourceBytes: base64.StdEncoding.EncodeToString(source), BookBytes: base64.StdEncoding.EncodeToString(book)})
	current, e := VerifyNativeFeeCumulativePrestateV1(cpPin, currentRead, r.CurrentCheckpointOriginal, r.CurrentCheckpointSignature, now)
	if e != nil {
		t.Fatal("independently signed full current fee source", e)
	}
	p.Scope = scope
	p.Actor, p.ItemRef, p.NativeTxID = r.Actor, r.ItemRef, r.NativeTxID
	p.OuterPlanSHA256, p.InnerPlanSHA256, p.OutcomeSHA256, p.EventSHA256 = ownerModeDigestV3(r.OuterPlanOriginal), ownerModeDigestV3(r.InnerPlanOriginal), ownerModeDigestV3(r.OutcomeOriginal), ownerModeDigestV3(r.EventOriginal)
	p.ConservationSHA256, p.NativeFactsSHA256, p.OriginalProofSHA256 = ownerModeDigestV3(r.ConservationOriginal), ownerModeDigestV3(r.NativeFacts), ownerModeDigestV3(r.OriginalProof)
	p.IndependentReadApprovalProofSHA256 = rnTestHash("actual independent review approval")
	p.IndependentCurrentGrantProofSHA256 = rnTestHash("actual independent current grant only")
	p.IndependentOriginalAdmissionProofSHA256 = rnTestHash("actual independent original admission")
	p.IndependentSameXIDProofSHA256 = rnTestHash("actual independently authenticated same xid")
	raw := recoveryJSONV3(t, r)
	p.RawReviewSHA256 = ownerModeDigestV3(raw)
	return r, p, current, raw
}
func feeOrderedTermsProofFixtureV1(t *testing.T, raw []byte, k OwnerFeeSignerPinV1, seed byte) stockFeeOrderedTermsProofV1 {
	return stockFeeOrderedTermsProofV1{ownerModeDigestV3(raw), raw, k.Ref, ownerModeDigestV3(k.Key), protectSignV1(seed, OwnerFeeTermsDomainV1, raw)}
}
func feeOrderedOpenFixtureV1(t *testing.T, f feeOrderedOpenFixturePartsV1, current bool) (StockFeeOrderedReviewV1, StockFeeOrderedIndependentReviewPinV1, NativePlanVerifiedPrestateV1, []byte) {
	return feeOrderedOpenFixtureAtV1(t, f, current, 120)
}
func feeOrderedOpenFixtureAtV1(t *testing.T, f feeOrderedOpenFixturePartsV1, current bool, now int64) (StockFeeOrderedReviewV1, StockFeeOrderedIndependentReviewPinV1, NativePlanVerifiedPrestateV1, []byte) {
	pl, e := decodeOwnerFeePlanRecipientModeV1(f.Plan, current)
	if e != nil {
		t.Fatal(e)
	}
	i, e := DecodeOwnerModePlanV3(pl.InnerPlan)
	if e != nil {
		t.Fatal(e)
	}
	o, e := decodeOwnerFeeOutcomeRecipientModeV1(f.Outcome, f.Plan, current)
	if e != nil {
		t.Fatal(e)
	}
	owner, policy, maker := protectPinV1(43, "original-taker"), protectPinV1(44, "original-fee-policy"), protectPinV1(45, "original-maker")
	r := StockFeeOrderedReviewV1{Actor: "FEE_OPEN", ItemRef: i.PlanRef, OuterPlanOriginal: f.Plan, InnerPlanOriginal: pl.InnerPlan, OutcomeOriginal: f.Outcome, ConservationOriginal: f.Conservation, Effects: []stockFeeOrderedOriginalV1{}, Postings: []stockFeeOrderedOriginalV1{}}
	p := StockFeeOrderedIndependentReviewPinV1{OriginalPolicy: policy, OriginalOwners: map[string]OwnerFeeSignerPinV1{i.Intent.OwnerID: owner, i.Fills[0].MakerOwnerID: maker}}
	p.Scope.OriginalRecipientSigner = f.RecipientSigner
	p.Scope.OriginalLeaseSHA256 = f.OriginalLease
	q := stockFeeOrderedOpenProofV1{OwnerSignerRef: owner.Ref, PolicySignerRef: policy.Ref, InnerOwnerSignature: protectSignV1(43, "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", pl.InnerPlan), InnerPolicySignature: protectSignV1(44, "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", pl.InnerPlan), MakerConsents: []stockFeeOrderedMakerProofV1{}, ExternalOriginalAuthorityStillRequired: true, OwnerKeySHA256: ownerModeDigestV3(owner.Key), OwnerSignature: protectSignV1(43, OwnerFeeOwnerDomainV1, f.Plan), PolicyKeySHA256: ownerModeDigestV3(policy.Key), PolicySignature: protectSignV1(44, OwnerFeePlanDomainV1, f.Plan), OriginalLeaseSHA256: f.OriginalLease}
	terms := map[string]stockFeeOrderedTermsProofV1{pl.TakerTermsSHA256: feeOrderedTermsProofFixtureV1(t, pl.TakerTerms, policy, 44)}
	var w ownerFeeConservationV5
	if current {
		var v ownerFeeCurrentConservationV5
		if json.Unmarshal(f.Conservation, &v) != nil {
			t.Fatal("conservation")
		}
		w = v.ownerFeeConservationV5
		q.CurrentRecipientProof = &stockFeeOrderedRecipientProofV1{mustDecodeRecoveryFixtureV3(v.CurrentRecipientProofBytes), v.CurrentRecipientSignerRef, v.CurrentRecipientSignerKeySHA256, mustDecodeRecoveryFixtureV3(v.CurrentRecipientSignature), "independent-original-recipient-admission"}
	} else if json.Unmarshal(f.Conservation, &w) != nil {
		t.Fatal("conservation")
	}
	facts := []stockFeeOrderedOpenFactV1{}
	order := func(original *OwnerFeeOriginalV1, effect, kind string) {
		if original == nil {
			return
		}
		r.Effects = append(r.Effects, stockFeeOrderedOriginalV1{effect, kind, "", original.OriginalSHA256, original.OriginalBytes})
		for _, f := range w.OrderEffects {
			var x struct {
				OriginalSHA256 string `json:"originalSha256"`
			}
			if json.Unmarshal(f, &x) != nil {
				t.Fatal("fact")
			}
			if x.OriginalSHA256 == original.OriginalSHA256 {
				facts = append(facts, stockFeeOrderedOpenFactV1{effect, "", kind, x.OriginalSHA256, ownerModeDigestV3(f), f})
				return
			}
		}
		t.Fatal("missing order fact")
	}
	order(o.Reserve, i.Reserve.EffectID, "reserve")
	order(o.Remainder, i.Remainder.EffectID, "cancel")
	for j, x := range i.Fills {
		domain := "BITDX_FUTURES_V3_MAKER_PLAN_V1\n" + x.Effect.EffectID + "\n" + x.MakerOwnerID + "\n"
		q.MakerConsents = append(q.MakerConsents, stockFeeOrderedMakerProofV1{x.Effect.EffectID, x.MakerOwnerID, "independently-admitted-maker-consent", ownerModeDigestV3(append([]byte(domain), pl.InnerPlan...)), maker.Ref, ownerModeDigestV3(maker.Key), protectSignV1(45, domain, pl.InnerPlan), protectSignV1(45, OwnerFeeMakerDomainV1+x.Effect.EffectID+"\n", f.Plan), ownerModeDigestV3(maker.Key), pl.Fills[j].MakerTermsSHA256})
		terms[pl.Fills[j].MakerTermsSHA256] = feeOrderedTermsProofFixtureV1(t, pl.Fills[j].MakerTerms, policy, 44)
		var effect OwnerFeeEffectReceiptV1
		if json.Unmarshal(o.Fills[j].OriginalBytes, &effect) != nil {
			t.Fatal("fill")
		}
		for _, a := range []struct {
			role string
			orig OwnerFeeOriginalV1
		}{{"MAKER", effect.Maker}, {"TAKER", effect.Taker}} {
			r.Effects = append(r.Effects, stockFeeOrderedOriginalV1{x.Effect.EffectID, "execute", a.role, a.orig.OriginalSHA256, a.orig.OriginalBytes})
			for _, f := range w.Legs {
				var z struct {
					OriginalSHA256 string `json:"originalSha256"`
				}
				if json.Unmarshal(f, &z) != nil {
					t.Fatal("leg fact")
				}
				if z.OriginalSHA256 == a.orig.OriginalSHA256 {
					facts = append(facts, stockFeeOrderedOpenFactV1{x.Effect.EffectID, a.role, "execute", z.OriginalSHA256, ownerModeDigestV3(f), f})
				}
			}
		}
		for _, a := range effect.Postings {
			var z OwnerFeeRecipientPostingV1
			if json.Unmarshal(a.OriginalBytes, &z) != nil {
				t.Fatal("posting")
			}
			r.Postings = append(r.Postings, stockFeeOrderedOriginalV1{x.Effect.EffectID, z.Kind, z.Role, a.OriginalSHA256, a.OriginalBytes})
			before := OwnerFeeRecipientHeadV1{OwnerFeeRecipientV1{z.RecipientID, z.CustodyRef, z.CustodyVersionBefore, z.CustodySHA256Before, z.ApprovalRef, z.ApprovalSHA256}, z.CreditedBeforeRaw}
			after := OwnerFeeRecipientHeadV1{OwnerFeeRecipientV1{z.RecipientID, z.CustodyRef, z.CustodyVersionAfter, z.CustodySHA256After, z.ApprovalRef, z.ApprovalSHA256}, z.CreditedAfterRaw}
			fdoc := recoveryJSONV3(t, map[string]any{"originalSha256": a.OriginalSHA256, "recipientBefore": feeExitHeadFactV5(before), "recipientAfter": feeExitHeadFactV5(after)})
			facts = append(facts, stockFeeOrderedOpenFactV1{x.Effect.EffectID, z.Role, z.Kind, a.OriginalSHA256, ownerModeDigestV3(fdoc), fdoc})
		}
	}
	for _, t := range terms {
		q.Terms = append(q.Terms, t)
	}
	sort.Slice(q.Terms, func(i, j int) bool { return q.Terms[i].TermsSHA256 < q.Terms[j].TermsSHA256 })
	r.NativeFacts, r.OriginalProof = recoveryJSONV3(t, facts), recoveryJSONV3(t, q)
	orig := NativePlanCheckpointV1{Version: 5, Lane: OwnerFeeLaneV1, CheckpointRef: i.CheckpointRef, ReleaseRef: i.Intent.ReleaseRef, ReleaseEpoch: i.Intent.ReleaseEpoch, Symbol: i.Intent.Symbol, WriterID: i.WriterID, WriterGeneration: i.WriterGeneration, SourceSequence: i.CheckpointSequence, BookSequence: i.BookSequence, SourceSHA256: i.SourceHeadSHA256, BookSHA256: i.BookHeadSHA256, ObservedUnix: i.ObservedUnix - 1, ExpiresUnix: i.ExpiresUnix}
	return feeOrderedSealFixtureV1(t, r, p, f.Source, f.Book, orig, now)
}
func TestStockFeeOrderedIndependentOpenReviewV1(t *testing.T) {
	for _, current := range []bool{false, true} {
		feeRecoveryExactFixtureTestV5(t, current, func(f feeOrderedOpenFixturePartsV1) {
			r, p, state, raw := feeOrderedOpenFixtureV1(t, f, current)
			v, e := VerifyStockFeeOrderedIndependentReviewV1(raw, p, state, 120)
			if e != nil {
				if _, pe := DecodeStockFeeOrderedReviewV1(raw, p.Scope, 120); pe != nil {
					t.Fatal("raw parity", pe)
				}
				t.Fatal("independent original open review", e)
			}
			n, actor, event, ok := v.NativeEventForReview(120)
			if !ok || n != 1 || actor != "FEE_OPEN" || !bytes.Equal(event, r.EventOriginal) {
				t.Fatal("original event review only")
			}
			var q stockFeeOrderedOpenProofV1
			if json.Unmarshal(r.OriginalProof, &q) != nil {
				t.Fatal("proof")
			}
			q.MakerConsents[0].OuterMakerSignature = bytes.Repeat([]byte{0}, 64)
			r.OriginalProof = recoveryJSONV3(t, q)
			bad := recoveryJSONV3(t, r)
			p.RawReviewSHA256, p.OriginalProofSHA256 = ownerModeDigestV3(bad), ownerModeDigestV3(r.OriginalProof)
			if _, e = DecodeStockFeeOrderedReviewV1(bad, p.Scope, 120); e != nil {
				t.Fatal("structural native proof fixture", e)
			}
			if _, e = VerifyStockFeeOrderedIndependentReviewV1(bad, p, state, 120); e == nil {
				t.Fatal("retained raw proof became original maker authority")
			}
		})
	}
}

func TestStockFeeOrderedIndependentTransportV1(t *testing.T) {
	feeRecoveryExactFixtureTestV5(t, true, func(f feeOrderedOpenFixturePartsV1) {
		now := time.Now().UTC().Unix()
		r, p, state, raw := feeOrderedOpenFixtureAtV1(t, f, true, now)
		cfg := v8ClientFixtureTLS(t)
		cfg.Symbol, cfg.Writer = r.Head.Symbol, r.Head.WriterID
		leaf, e := tls.X509KeyPair(cfg.WriterCertPEM, cfg.WriterKeyPEM)
		if e != nil || leaf.Leaf == nil {
			t.Fatal("test reader certificate", e)
		}
		cCfg := StockFeeOrderedReviewClientConfigV1{TLS: cfg, ReviewPin: p, ServerSPKISHA256: rnTestHash("review server key"), ReaderCertificateSHA256: ownerModeDigestV3(leaf.Leaf.Raw), ReaderSPKISHA256: ownerModeDigestV3(leaf.Leaf.RawSubjectPublicKeyInfo), NativeWriterURI: "spiffe://fixture.local/fee/native-writer", NativeWriterCertificateSHA256: rnTestHash("native writer leaf"), NativeWriterSPKISHA256: rnTestHash("native writer key")}
		c, e := NewStockFeeOrderedReviewClientV1(cCfg)
		if e != nil {
			t.Fatal("fixed no-socket constructor", e)
		}
		defer c.Close()
		for _, change := range []func(*StockFeeOrderedReviewClientConfigV1){
			func(q *StockFeeOrderedReviewClientConfigV1) { q.NativeWriterURI = q.TLS.WriterURI },
			func(q *StockFeeOrderedReviewClientConfigV1) { q.ServerSPKISHA256 = q.NativeWriterSPKISHA256 },
			func(q *StockFeeOrderedReviewClientConfigV1) { q.TLS.Origin = "https://8.8.8.8:443" },
		} {
			q := cCfg
			change(&q)
			if n, e := NewStockFeeOrderedReviewClientV1(q); e == nil {
				n.Close()
				t.Fatal("aliased role or public origin accepted")
			}
		}
		calls, changed := 0, false
		c.http = &http.Client{Transport: slReadRTV1(func(req *http.Request) (*http.Response, error) {
			calls++
			b, e := io.ReadAll(req.Body)
			want, _ := json.Marshal(StockFeeOrderedReviewRequestV1{r.Head.Symbol})
			if e != nil || req.URL.Path != StockFeeOrderedReviewPathV1 || req.Method != http.MethodPost || !bytes.Equal(b, want) || req.GetBody != nil || len(req.Header) != 1 || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("not exact no-token read-only review request")
			}
			out := bytes.Clone(raw)
			if changed && calls%2 == 0 {
				out[0] ^= 1
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(out)), ContentLength: int64(len(out))}, nil
		})}
		v, e := c.ReadAndVerifyNext(t.Context(), p, state)
		if e != nil || calls != 2 {
			t.Fatal("two pinned exact native review reads", calls, e)
		}
		if n, a, event, ok := v.NativeEventForReview(now); !ok || n != 1 || a != "FEE_OPEN" || !bytes.Equal(event, r.EventOriginal) {
			t.Fatal("exact event available for review only")
		}
		bad := p
		bad.IndependentSameXIDProofSHA256 = rnTestHash("alternate same-XID evidence")
		if _, e = c.ReadAndVerifyNext(t.Context(), bad, state); e == nil || calls != 2 {
			t.Fatal("runtime repin attempted a review read")
		}
		changed = true
		if _, e = c.ReadAndVerifyNext(t.Context(), p, state); e == nil || calls != 4 {
			t.Fatal("changed second read accepted")
		}
	})
}
