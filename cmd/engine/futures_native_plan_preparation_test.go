package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type syntheticStockPrestateReader struct {
	raw          []byte
	scope        futuresV2Scope
	calls        int
	changeSecond bool
}

func (r *syntheticStockPrestateReader) ReadStockNativePrestate(ctx context.Context, l wallet.Lease) ([]byte, error) {
	if ctx.Err() != nil || !l.Matches(r.scope.Symbol, r.scope.Writer, r.scope.Epoch) {
		return nil, wallet.ErrUnknown
	}
	r.calls++
	q := bytes.Clone(r.raw)
	if r.changeSecond && r.calls == 2 {
		q = append(q, ' ')
	}
	return q, nil
}

// Independent synthetic preparation for a genuinely different same-head
// candidate. Tests use the real current reader and real owner/policy keys.
func alternateStockPreparationFixtureV1(t *testing.T, in standardNativePlanPreparationInput, key ed25519.PrivateKey, tag string) standardNativePlanPreparationInput {
	t.Helper()
	var grant wallet.NativePlanPreparationV1
	if e := json.Unmarshal(in.grant, &grant); e != nil {
		t.Fatal(e)
	}
	grant.GrantRef = tag + "-grant"
	grant.PlanRef = tag + "-plan"
	grant.ReserveEffectID = tag + "-reserve"
	in.grant = v3RecoveryTestJSON(t, grant)
	in.grantSignature = ed25519.Sign(key, append([]byte(wallet.NativePlanPreparationDomainV1), in.grant...))
	in.preparationPin.GrantRef = grant.GrantRef
	return in
}

// Synthetic fixture only: no real/canonical storage is ever modified.
func tamperStockAttemptFixtureV1(t *testing.T, pin wallet.StockAttemptJournalPinV1) {
	t.Helper()
	f, e := os.OpenFile(filepath.Join(pin.Directory, "stock-attempts.v1.jsonl"), os.O_WRONLY|os.O_APPEND, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.Write([]byte("X")); e != nil {
		t.Fatal(e)
	}
	if e = f.Sync(); e != nil {
		t.Fatal(e)
	}
}
func TestNativePlanPreparationPrivateBookAndTwoCurrentReads(t *testing.T) {
	t.Run("intact_exact_reopen", func(t *testing.T) { runNativePlanPreparationPrivateBookAndTwoCurrentReads(t, false) })
	t.Run("tampered_pending_hold", func(t *testing.T) { runNativePlanPreparationPrivateBookAndTwoCurrentReads(t, true) })
}
func runNativePlanPreparationPrivateBookAndTwoCurrentReads(t *testing.T, tamper bool) {
	now := time.Now().UTC().Unix()
	s := standardExecutionScope()
	token := strings.Repeat("a", 43)
	l, e := wallet.NewLease(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("b", 64)
	i := wallet.OwnerModeIntentV3{Version: 3, Symbol: s.Symbol, ReleaseRef: s.Release, ReleaseEpoch: 9, OwnerID: "fixture-owner", ClientID: "fixture-client", IntentRef: "intent", PolicyRef: "policy", PolicySHA256: d, CustodyRef: "custody", CustodyVersion: 1, CustodySHA256: d, Side: "LONG", OrderType: "LIMIT", TimeInForce: "GTC", MarginMode: "ISOLATED", QtyRaw: 5, Leverage: 10, LimitPriceRaw: 100, MaxPriceRaw: 100, PostOnly: true, NotBeforeUnix: now - 10, ExpiresUnix: now + 40}
	i.OrderID = wallet.OwnerModeOrderIDV3(i.Symbol, i.ReleaseRef, i.OwnerID, i.ClientID)
	ih, e := wallet.OwnerModeIntentDigestV3(i)
	if e != nil {
		t.Fatal(e)
	}
	cpKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	prepKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, 32))
	b := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 1, "orders": []any{}})
	bh := v3RecoveryTestDigest(b)
	src := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": i.OwnerID, "custodyRef": i.CustodyRef, "version": 1, "custodySha256": d}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	sh := v3RecoveryTestDigest(src)
	pin := wallet.NativePlanPrestatePinV1{Version: 3, Lane: wallet.NativeStockPlanLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointSignerRef: "checkpoint", CheckpointSigner: cpKey.Public().(ed25519.PublicKey), ExpiresUnix: now + 30}
	cp := v3RecoveryTestJSON(t, wallet.NativePlanCheckpointV1{Version: 3, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 3, ExpiresUnix: now + 25})
	read := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": base64.StdEncoding.EncodeToString(src), "bookBytes": base64.StdEncoding.EncodeToString(b)})
	grant := v3RecoveryTestJSON(t, wallet.NativePlanPreparationV1{Version: 1, Lane: pin.Lane, GrantRef: "grant", SignerRef: "prep", Intent: i, IntentSHA256: ih, PlanRef: "plan", ApprovalRef: "approval", ApprovalSHA256: d, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: pin.LeaseSHA256, ReserveEffectID: "preallocated-reserve", Fills: []wallet.NativePlanFillAllocationV1{}, ObservedUnix: now - 1, ExpiresUnix: now + 20})
	in := standardNativePlanPreparationInput{checkpoint: cp, checkpointSignature: ed25519.Sign(cpKey, append([]byte("BITDX_FUTURES_V3_CHECKPOINT_V1\n"), cp...)), grant: grant, grantSignature: ed25519.Sign(prepKey, append([]byte(wallet.NativePlanPreparationDomainV1), grant...)), preparationPin: wallet.NativePlanPreparationPinV1{SignerRef: "prep", GrantRef: "grant", IntentSHA256: ih, Signer: prepKey.Public().(ed25519.PublicKey)}}
	reader := &syntheticStockPrestateReader{raw: read, scope: s}
	binding, e := bindStockNativePrestate(s, 9, pin, l, reader)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := binding.prepare(context.Background(), in)
	if e != nil || reader.calls != 2 {
		t.Fatal("actual current private Book plan", e, reader.calls)
	}
	p, e := wallet.DecodeOwnerModePlanV3(raw)
	if e != nil || p.Intent != i || p.Reserve == nil || p.Reserve.EffectID != "preallocated-reserve" {
		t.Fatal("exact unsigned current plan", e)
	}
	reader.calls = 0
	reader.changeSecond = true
	if raw, e := binding.prepare(context.Background(), in); e == nil || raw != nil {
		t.Fatal("changed second current read accepted")
	}
	if _, e = bindStockNativePrestate(s, 9, pin, l, (*syntheticStockPrestateReader)(nil)); e == nil {
		t.Fatal("typed nil accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if raw, e := binding.prepare(ctx, in); e == nil || raw != nil {
		t.Fatal("cancelled prepare accepted")
	}

	// Final independent owner/policy signatures over the exact proposal.
	// Actual approved current-source read is repeated after these signatures;
	// the concrete production client is constructed with synthetic TLS but
	// never connects. The private method value is a no-network test double
	// for an ambiguous acknowledgement, not a real signer or execution.
	ownerKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	policyKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, 32))
	keys := freshNativeFinalPins{Owners: map[string]freshNativeSignerPin{i.OwnerID: {Ref: "owner-final", Key: ownerKey.Public().(ed25519.PublicKey)}}, Policy: freshNativeSignerPin{Ref: "policy-final", Key: policyKey.Public().(ed25519.PublicKey)}}
	journal, jpin, roster := engineStockAttemptFixtureV1(t, wallet.NativeStockPlanLaneV1, pin)
	defer roster.Close()
	defer journal.Close()
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/fresh-first/matcher", false)
	rk, _ := stageTestKey(t)
	client, e := wallet.NewAtomicV3Client(wallet.AtomicV3ClientConfig{Journal: journal, TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/fresh-first/wallet", WriterURI: "spiffe://fixture.local/fresh-first/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, ReleaseRef: s.Release, ReleaseEpoch: 9, CheckpointSignerRef: pin.CheckpointSignerRef, RecoverySignerRef: "fixture-recovery", CheckpointSigner: pin.CheckpointSigner, RecoverySigner: rk})
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	gate, e := newStandardFreshStockOpening(binding, l, client, keys, freshNativeSignerPin{Ref: in.preparationPin.SignerRef, Key: prepKey.Public().(ed25519.PublicKey)})
	if e != nil {
		t.Fatal(e)
	}
	sends := 0
	gate.stockSend = func(ctx context.Context, lease wallet.Lease, q wallet.AtomicV3OpenRequest) (wallet.AtomicV3SubmittedOriginal, error) {
		sends++
		if sha, kind, ok := journal.PendingOriginal(); !ok || sha != standardV2PreflightDigest(q.Plan) || kind != "V3_OPEN" || !client.MatchesRetainedStockOriginal("OPEN", q.Plan) {
			t.Fatal("transport called before exact durable OPEN identity")
		}
		if ctx.Err() != nil || !lease.Matches(s.Symbol, s.Writer, s.Epoch) || !bytes.Equal(q.Plan, raw) {
			t.Fatal("exact one final approved send")
		}
		return wallet.AtomicV3SubmittedOriginal{}, wallet.ErrUnknown
	}
	approved := wallet.AtomicV3OpenRequest{Symbol: s.Symbol, Plan: raw, OwnerSignature: ed25519.Sign(ownerKey, append([]byte("BITDX_FUTURES_V3_OWNER_PLAN_V1\n"), raw...)), PolicySignature: ed25519.Sign(policyKey, append([]byte("BITDX_FUTURES_V3_POLICY_PLAN_V1\n"), raw...)), CheckpointManifest: in.checkpoint, CheckpointSignature: in.checkpointSignature, Makers: []wallet.AtomicV3MakerSignature{}}
	// Distinct genuinely prepared and independently signed original at
	// the same scope/head, not merely a tampered old signature.
	otherIn := alternateStockPreparationFixtureV1(t, in, prepKey, "unrelated-stock")
	reader.changeSecond = false
	reader.calls = 0
	otherPlan, e := binding.prepare(t.Context(), otherIn)
	if e != nil || bytes.Equal(otherPlan, raw) || reader.calls != 2 {
		t.Fatal("alternate actual plan fixture", e)
	}
	other := approved
	other.Plan = otherPlan
	other.OwnerSignature = ed25519.Sign(ownerKey, append([]byte("BITDX_FUTURES_V3_OWNER_PLAN_V1\n"), otherPlan...))
	other.PolicySignature = ed25519.Sign(policyKey, append([]byte("BITDX_FUTURES_V3_POLICY_PLAN_V1\n"), otherPlan...))

	bad := approved
	bad.OwnerSignature = bytes.Clone(bad.OwnerSignature)
	bad.OwnerSignature[0] ^= 1
	reader.calls = 0
	reader.changeSecond = false
	if pending, e := gate.submitStock(t.Context(), in, bad); e == nil || pending != nil || reader.calls != 0 || sends != 0 {
		t.Fatal("invalid final signature triggered native read")
	}
	rogue := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{15}, 32))
	invalidPrep := in
	invalidPrep.preparationPin.Signer = rogue.Public().(ed25519.PublicKey)
	invalidPrep.grantSignature = ed25519.Sign(rogue, append([]byte(wallet.NativePlanPreparationDomainV1), invalidPrep.grant...))
	if pending, e := gate.submitStock(t.Context(), invalidPrep, approved); e == nil || pending != nil || reader.calls != 0 || sends != 0 {
		t.Fatal("unconfigured preparation signer triggered read")
	}
	// Even an otherwise independently valid signature under the original
	// key with a caller-selected role ref is not the configured identity.
	var altered wallet.NativePlanPreparationV1
	if json.Unmarshal(in.grant, &altered) != nil {
		t.Fatal("grant fixture")
	}
	altered.SignerRef = "wrong-prep-ref"
	invalidPrep = in
	invalidPrep.preparationPin.SignerRef = altered.SignerRef
	invalidPrep.grant = v3RecoveryTestJSON(t, altered)
	invalidPrep.grantSignature = ed25519.Sign(prepKey, append([]byte(wallet.NativePlanPreparationDomainV1), invalidPrep.grant...))
	if pending, e := gate.submitStock(t.Context(), invalidPrep, approved); e == nil || pending != nil || reader.calls != 0 || sends != 0 {
		t.Fatal("unconfigured preparation ref triggered read")
	}
	reader.changeSecond = true
	if pending, e := gate.submitStock(t.Context(), in, approved); e == nil || pending != nil || reader.calls != 2 || sends != 0 || gate.used {
		t.Fatal("changed current read dispatched")
	}
	reader.calls = 0
	reader.changeSecond = false
	pending, e := gate.submitStock(t.Context(), in, approved)
	if e != wallet.ErrUnknown || pending == nil || !gate.used || pending.digest != standardV2PreflightDigest(raw) || !bytes.Equal(pending.plan, raw) || sends != 1 || reader.calls != 2 {
		t.Fatal("approved current first attempt did not hold exact original", e)
	}
	pending.plan[0] ^= 1
	again, e := gate.submitStock(t.Context(), in, approved)
	if e != wallet.ErrUnknown || again == nil || !bytes.Equal(again.plan, raw) || sends != 1 || reader.calls != 2 {
		t.Fatal("ambiguous first dispatch retried or pending mutated", e)
	}
	if v, e := gate.submitStock(t.Context(), otherIn, other); e != wallet.ErrUnknown || v != nil || sends != 1 || reader.calls != 2 {
		t.Fatal("different independently signed plan exposed prior identity", e)
	}
	if v := verifiedFreshStockPendingIdentity(again, client, "EXIT", raw); v != nil {
		t.Fatal("OPEN identity returned as EXIT")
	}
	// Even a separately constructed exact gate with this valid alternate
	// admission cannot create another entry while the first is unresolved.
	second, e := newStandardFreshStockOpening(binding, l, client, keys, freshNativeSignerPin{Ref: in.preparationPin.SignerRef, Key: prepKey.Public().(ed25519.PublicKey)})
	if e != nil {
		t.Fatal(e)
	}
	second.stockSend = gate.stockSend
	if v, e := second.submitStock(t.Context(), otherIn, other); e != wallet.ErrUnknown || v != nil || !second.used || sends != 1 || reader.calls != 4 {
		t.Fatal("unpersisted alternate claim exposed handle/sent", e)
	}
	if tamper {
		tamperStockAttemptFixtureV1(t, jpin)
		if v, e := gate.submitStock(t.Context(), in, approved); e != wallet.ErrUnknown || v != nil || sends != 1 || reader.calls != 4 {
			t.Fatal("tampered file exposed trusted pending or retried", e)
		}
		return
	}
	journal.Close()
	if v, e := gate.submitStock(t.Context(), in, approved); e != wallet.ErrUnknown || v != nil || sends != 1 || reader.calls != 4 {
		t.Fatal("closed journal exposed identity", e)
	}
	reopened, e := wallet.OpenStockAttemptJournalV1(jpin)
	if e != nil {
		t.Fatal("actual reopen", e)
	}
	defer reopened.Close()
	if e = reopened.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	if sha, _, ok := reopened.PendingOriginal(); !ok || sha != standardV2PreflightDigest(raw) {
		t.Fatal("native unknown not retained across reopen")
	}
}
