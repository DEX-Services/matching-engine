//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type freshSyntheticBI2XPrestate struct {
	raw   []byte
	scope futuresV2Scope
	calls int
}

func (r *freshSyntheticBI2XPrestate) ReadBI2XNativePrestate(ctx context.Context, l wallet.BI2XAtomicRecoveryLeaseV1) ([]byte, error) {
	if ctx.Err() != nil || !l.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	return bytes.Clone(r.raw), nil
}
func TestNativeFirstDispatchBI2XSameOriginalMark(t *testing.T) {
	now := time.Now().UTC()
	s := standardExecutionScope()
	s.Symbol = "BI2X-BI2XUSD"
	token := strings.Repeat("a", 43)
	lease, e := wallet.NewBI2XAtomicRecoveryLeaseV1(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("b", 64)
	i := wallet.OwnerModeIntentV3{Version: 4, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9, OwnerID: "fixture-owner", ClientID: "fixture-client", IntentRef: "fixture-intent", PolicyRef: "policy", PolicySHA256: d, CustodyRef: "custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true, NotBeforeUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 10}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	ih, e := wallet.BI2XAtomicIntentDigestV1(i)
	if e != nil {
		t.Fatal(e)
	}
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	markKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32))
	policyKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	readerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	recKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	b := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 1, "orders": []any{}})
	bh := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "version": 1, "custodySha256": d}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	sh := v3RecoveryTestDigest(src)
	pin := wallet.NativePlanPrestatePinV1{Version: 4, Lane: wallet.BI2XAtomicCustodyLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointSignerRef: "fixture-checkpoint", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: now.Unix() + 10}
	cp := v3RecoveryTestJSON(t, wallet.NativePlanCheckpointV1{Version: 4, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 8})
	rawReader := v3RecoveryTestJSON(t, map[string]any{"version": 4, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": base64.StdEncoding.EncodeToString(src), "bookBytes": base64.StdEncoding.EncodeToString(b)})
	mark := wallet.BI2XAtomicNativeMarkV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Symbol: s.Symbol, Asset: "BI2X", Quote: "BI2XUSD", RedisKey: "v2mark:BI2X", Source: "bitdxfeed:BI2X", HostRef: "fixture-host", ReleaseRef: s.Release, ReleaseEpoch: 9, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceHeadSHA256: sh, BookHeadSHA256: bh, PriceRaw: 100, OriginalTimestampMillis: now.Add(-100 * time.Millisecond).UnixMilli(), ReadAtMillis: now.Add(-50 * time.Millisecond).UnixMilli(), ExpiresMillis: now.Add(3 * time.Second).UnixMilli(), RawFrameSHA256: d, ReaderPolicySHA256: d, ReaderLeaseGeneration: 1, ReaderLeaseStartMillis: now.Add(-time.Second).UnixMilli(), ReaderLeaseEndMillis: now.Add(10 * time.Second).UnixMilli(), MarkSignerRef: "fixture-mark"}
	markRaw, e := wallet.BI2XAtomicMarkSignBytesV1(mark)
	if e != nil {
		t.Fatal(e)
	}
	markProof := wallet.NativePlanPreparationMarkV1{Mark: mark, Signature: ed25519.Sign(markKey, markRaw)}
	// Exact independently signed synthetic original standing reader lease
	// accepted by the actual transport's configured issuer verification.
	// No external Redis read or actual native authority is created.
	readerLeaseFixture := func(signer ed25519.PrivateKey, generation uint64) []byte {
		claims := v3RecoveryTestJSON(t, struct {
			Version         int    `json:"version"`
			Role            string `json:"role"`
			HostRef         string `json:"hostRef"`
			ReleaseRef      string `json:"releaseRef"`
			PolicySHA256    string `json:"policySha256"`
			Generation      uint64 `json:"generation"`
			NotBeforeUnixMS int64  `json:"notBeforeUnixMs"`
			ExpiresUnixMS   int64  `json:"expiresUnixMs"`
			Status          string `json:"status"`
		}{1, "BI2X_MARK_READER", mark.HostRef, mark.ReleaseRef, mark.ReaderPolicySHA256, generation, mark.ReaderLeaseStartMillis, mark.ReaderLeaseEndMillis, "active"})
		return append(v3RecoveryTestJSON(t, struct {
			Claims    []byte `json:"claims"`
			Signature []byte `json:"signature"`
		}{claims, ed25519.Sign(signer, append([]byte("BITDX_BI2X_STANDING_MARK_LEASE_V1\n"), claims...))}), '\n')
	}
	exactLease := readerLeaseFixture(readerKey, mark.ReaderLeaseGeneration)
	ob := &standardBI2XAtomicObservation{pin: standardBI2XAtomicObservationPin{HostRef: mark.HostRef, ReleaseRef: mark.ReleaseRef, ReaderPolicySHA256: mark.ReaderPolicySHA256, MarkSignerRef: mark.MarkSignerRef, MarkSigner: markKey.Public().(ed25519.PublicKey)}, observation: wallet.BI2XStandingObservationV1{HostRef: mark.HostRef, ReleaseRef: mark.ReleaseRef, ReaderPolicySHA256: mark.ReaderPolicySHA256, ReaderLeaseGeneration: mark.ReaderLeaseGeneration, ReaderLeaseStartMillis: mark.ReaderLeaseStartMillis, ReaderLeaseEndMillis: mark.ReaderLeaseEndMillis, PriceRaw: mark.PriceRaw, SourceTimestampMillis: mark.OriginalTimestampMillis, ReadAtMillis: mark.ReadAtMillis, RawFrameSHA256: mark.RawFrameSHA256}, readerLease: exactLease}
	grant := v3RecoveryTestJSON(t, wallet.NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep", Intent: i, IntentSHA256: ih, PlanRef: "plan", ApprovalRef: "approval", ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "reserve", Fills: []wallet.NativePlanFillAllocationV1{}, MarkSHA256: v3RecoveryTestDigest(markRaw), ObservedUnix: now.Unix(), ExpiresUnix: now.Unix() + 2})
	in := standardNativePlanPreparationInput{checkpoint: cp, checkpointSignature: ed25519.Sign(cpKey, append([]byte(wallet.BI2XAtomicCheckpointDomainV1), cp...)), grant: grant, grantSignature: ed25519.Sign(prepKey, append([]byte(wallet.NativePlanPreparationDomainV1), grant...)), preparationPin: wallet.NativePlanPreparationPinV1{SignerRef: "prep", GrantRef: "grant", IntentSHA256: ih, Signer: prepKey.Public().(ed25519.PublicKey)}, mark: &markProof, observation: ob}
	reader := &freshSyntheticBI2XPrestate{raw: rawReader, scope: s}
	bnd, e := bindBI2XNativePrestate(s, 9, pin, lease, reader)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := bnd.prepare(t.Context(), in)
	if e != nil || reader.calls != 2 || ob.used {
		t.Fatal("read-only proposal consumed mark", e)
	}
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/bi2x-fresh/matcher", false)
	c, e := wallet.NewAtomicBI2XV4Client(wallet.AtomicBI2XV4ClientConfig{TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/bi2x-fresh/wallet", WriterURI: "spiffe://fixture.local/bi2x-fresh/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, ReleaseRef: s.Release, ReleaseEpoch: 9, CheckpointSignerRef: pin.CheckpointSignerRef, RecoverySignerRef: "fixture-recovery", MarkSignerRef: mark.MarkSignerRef, ReaderIssuerRef: "fixture-reader", MarkHostRef: mark.HostRef, ReaderPolicySHA256: d, CheckpointSigner: pin.CheckpointSigner, RecoverySigner: recKey.Public().(ed25519.PublicKey), MarkSigner: markKey.Public().(ed25519.PublicKey), ReaderIssuer: readerKey.Public().(ed25519.PublicKey)})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	gate, e := newStandardFreshBI2XOpening(bnd, lease, c, freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner-final", Key: ownerKey.Public().(ed25519.PublicKey)}}, Policy: freshNativeSignerPin{Ref: "policy-final", Key: policyKey.Public().(ed25519.PublicKey)}}, freshNativeSignerPin{Ref: in.preparationPin.SignerRef, Key: prepKey.Public().(ed25519.PublicKey)})
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	gate.bi2xSend = func(ctx context.Context, l wallet.BI2XAtomicRecoveryLeaseV1, q wallet.AtomicBI2XV4OpenRequest, sample wallet.BI2XStandingObservationV1) (wallet.AtomicBI2XV4SubmittedOriginal, error) {
		calls++
		if ctx.Err() != nil || !l.Matches(s.Symbol, s.Writer, s.Epoch) || !bytes.Equal(q.Plan, plan) || !bytes.Equal(q.ReaderLeaseBytes, ob.readerLease) || sample != ob.observation {
			t.Fatal("not same exact original protected sample/plan")
		}
		return wallet.AtomicBI2XV4SubmittedOriginal{}, wallet.ErrUnknown
	}
	req := wallet.AtomicBI2XV4OpenRequest{Symbol: s.Symbol, Plan: plan, OwnerSignature: ed25519.Sign(ownerKey, append([]byte(wallet.BI2XAtomicOwnerDomainV1), plan...)), PolicySignature: ed25519.Sign(policyKey, append([]byte(wallet.BI2XAtomicPolicyDomainV1), plan...)), CheckpointManifest: in.checkpoint, CheckpointSignature: in.checkpointSignature, Makers: []wallet.AtomicBI2XV4MakerSignature{}}
	for _, badLease := range [][]byte{
		readerLeaseFixture(recKey, mark.ReaderLeaseGeneration),      // valid but wrong independent issuer
		readerLeaseFixture(readerKey, mark.ReaderLeaseGeneration+1), // valid issuer, wrong captured generation
	} {
		ob.readerLease = badLease
		reader.calls = 0
		refused, e := gate.submitBI2X(t.Context(), in, req)
		if e == nil || refused != nil || ob.used || gate.used || gate.pending != nil || calls != 0 || reader.calls != 2 {
			t.Fatal("unauthorized standing reader lease consumed observation or attempt", e, ob.used, gate.used, calls, reader.calls)
		}
	}
	ob.readerLease = exactLease
	reader.calls = 0
	pending, e := gate.submitBI2X(t.Context(), in, req)
	if e != wallet.ErrUnknown || pending == nil || pending.digest != v3RecoveryTestDigest(plan) || !ob.used || calls != 1 || reader.calls != 2 {
		t.Fatal("current marked first dispatch", e, calls, reader.calls)
	}
	if _, e = gate.submitBI2X(t.Context(), in, req); e != wallet.ErrUnknown || calls != 1 || reader.calls != 2 {
		t.Fatal("same mark or unknown plan retried")
	}
}

func TestNativeFirstDispatchExactMakerApproval(t *testing.T) {
	a, _, _ := v3RecoveryTestAttempt(t, false, false)
	p, e := wallet.DecodeOwnerModePlanV3(a.plan)
	if e != nil {
		t.Fatal(e)
	}
	i := p.Intent
	i.PostOnly = false
	i.TimeInForce = "IOC"
	i.QtyRaw = 1
	p.Intent = i
	p.IntentSHA256, e = wallet.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	makerID := "fixture-maker"
	p.BestOpposingPriceRaw = 0
	p.MatchableQtyRaw = 1
	p.Fills = []wallet.OwnerModeFillV3{{MakerOrderID: wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, makerID, "maker-client"), MakerOwnerID: makerID, MakerOrderVersion: 1, MakerCustodyVersion: 1, MakerCustodySHA256: d, MakerPolicySHA256: d, MakerSide: "SHORT", MakerAvailableQtyRaw: 1, TradeID: "trade", EvidenceID: "evidence", EvidenceSHA256: d, Effect: wallet.OwnerModeEffectV3{EffectID: "effect", CommandSHA256: d}, PriceRaw: i.LimitPriceRaw, QtyRaw: 1}}
	raw, e := wallet.EncodeOwnerModePlanV3(p)
	if e != nil {
		t.Fatal(e)
	}
	owner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	policy := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, 32))
	maker := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32))
	pins := freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner", Key: owner.Public().(ed25519.PublicKey)}, makerID: {Ref: "maker", Key: maker.Public().(ed25519.PublicKey)}}, Policy: freshNativeSignerPin{Ref: "policy", Key: policy.Public().(ed25519.PublicKey)}}
	os := ed25519.Sign(owner, append([]byte("BITDX_FUTURES_V3_OWNER_PLAN_V1\n"), raw...))
	ps := ed25519.Sign(policy, append([]byte("BITDX_FUTURES_V3_POLICY_PLAN_V1\n"), raw...))
	ms := ed25519.Sign(maker, append([]byte("BITDX_FUTURES_V3_MAKER_PLAN_V1\neffect\n"+makerID+"\n"), raw...))
	if !verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"effect", ms}}, pins, false) {
		t.Fatal("actual exact native maker role signature rejected")
	}
	if verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"wrong-effect", ms}}, pins, false) || verifyFreshFinalOpening(p, raw, os, ps, nil, pins, false) || verifyFreshFinalOpening(p, raw, os, ps, []freshNativeMakerProof{{"effect", ms}}, pins, true) {
		t.Fatal("wrong/missing maker or wrong lane accepted")
	}
}
