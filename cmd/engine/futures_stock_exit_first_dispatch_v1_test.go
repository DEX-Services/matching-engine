//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

func TestStockExitFirstDispatchDurableV1(t *testing.T) {
	t.Run("intact_exact_reopen", func(t *testing.T) { runStockExitFirstDispatchDurableV1(t, false) })
	t.Run("tampered_pending_hold", func(t *testing.T) { runStockExitFirstDispatchDurableV1(t, true) })
}
func runStockExitFirstDispatchDurableV1(t *testing.T, tamper bool) {
	now := time.Now().Unix()
	s := standardExecutionScope()
	d := strings.Repeat("a", 64)
	token := strings.Repeat("a", 43)
	l, e := wallet.NewLease(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	mk := func(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
	ck, rk, okey, pk := mk(3), mk(4), mk(5), mk(6)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	leg := wallet.AtomicV3ExitLeg{OwnerID: "fixture-owner", OrderID: wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, "fixture-owner", "fixture-client"), Side: "LONG", Version: 1, QtyRaw: 100000000, RiskRaw: 10000000, FeeRaw: 2000000, CustodyRef: "fixture-custody", CustodyVersion: 2, CustodySHA256: d, PolicyRef: "fixture-policy", PolicySHA256: d}
	row := wallet.OwnerModeRecoveryBookRowV3{ID: leg.OrderID, Account: leg.OwnerID, ClientID: "fixture-client", Side: leg.Side, PriceRaw: 10000000000, MaxPriceRaw: 10000000000, QtyRaw: leg.QtyRaw, RemainingRaw: leg.QtyRaw, Leverage: 10, HeldRaw: json.Number("12000000"), HeldRiskRaw: leg.RiskRaw, HeldFeeRaw: leg.FeeRaw, CreatedNS: 1, Version: leg.Version, PolicyRef: leg.PolicyRef, PolicySHA256: d, CustodyRef: leg.CustodyRef, CustodyVersion: leg.CustodyVersion, CustodySHA256: d}
	book := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 1, "orders": []wallet.OwnerModeRecoveryBookRowV3{row}})
	bh := v3RecoveryTestDigest(book)
	source := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "bookSha256": bh, "custody": []any{map[string]any{"ownerId": leg.OwnerID, "custodyRef": leg.CustodyRef, "version": leg.CustodyVersion, "custodySha256": d}}, "positions": []any{}, "effects": []any{}, "outcomes": []any{}, "outbox": []any{}})
	sh := v3RecoveryTestDigest(source)
	pin := wallet.NativePlanPrestatePinV1{Version: 3, Lane: wallet.NativeStockPlanLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, LeaseSHA256: v3RecoveryTestDigest([]byte(token)), CheckpointSignerRef: "checkpoint", CheckpointSigner: pub(ck), ExpiresUnix: now + 60}
	cp := v3RecoveryTestJSON(t, wallet.NativePlanCheckpointV1{Version: 3, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 5, ExpiresUnix: now + 40})
	enc := base64.StdEncoding.EncodeToString
	read := v3RecoveryTestJSON(t, map[string]any{"version": 3, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "writerId": s.Writer, "writerGeneration": s.Epoch, "sourceSequence": 1, "bookSequence": 1, "sourceSha256": sh, "bookSha256": bh, "sourceBytes": enc(source), "bookBytes": enc(book)})
	i := wallet.AtomicV3ExitPlan{Version: 3, ActionRef: "exit-fixture", EffectID: "exit-fixture-effect", Kind: "CANCEL", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, ApprovalRef: "fixture-approval", ApprovalSHA256: d, CheckpointRef: s.Checkpoint, SourceSequence: 1, BookSequence: 1, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 2, ExpiresUnix: now + 30, First: leg}
	makeRequest := func(p wallet.AtomicV3ExitPlan) wallet.AtomicV3ExitRequest {
		plan, e := wallet.EncodeAtomicV3ExitPlan(p)
		if e != nil {
			t.Fatal(e)
		}
		return wallet.AtomicV3ExitRequest{Symbol: s.Symbol, Plan: plan, FirstSignature: sign(okey, "BITDX_FUTURES_V3_EXIT_V1/OWNER\n", plan), PolicySignature: sign(pk, "BITDX_FUTURES_V3_EXIT_V1/POLICY\n", plan), CheckpointManifest: cp, CheckpointSignature: sign(ck, "BITDX_FUTURES_V3_CHECKPOINT_V1\n", cp)}
	}
	q := makeRequest(i)
	alternate := i
	alternate.ActionRef, alternate.EffectID = "exit-other-action", "exit-other-effect"
	other := makeRequest(alternate)

	reader := &syntheticStockPrestateReader{raw: read, scope: s}
	b, e := bindStockNativePrestate(s, 9, pin, l, reader)
	if e != nil {
		t.Fatal(e)
	}
	journal, jpin, roster := engineStockAttemptFixtureV1(t, wallet.NativeStockPlanLaneV1, pin)
	defer roster.Close()
	defer journal.Close()
	leaf, ca, _ := protectedTestTLSPair(t)
	cert, key := leaf("spiffe://fixture.local/stock-exit/matcher", false)
	config := wallet.AtomicV3ClientConfig{Journal: journal, TLS: wallet.Config{Origin: "https://127.0.0.1:1", ServerName: "127.0.0.1", WalletURI: "spiffe://fixture.local/stock-exit/wallet", WriterURI: "spiffe://fixture.local/stock-exit/matcher", Symbol: s.Symbol, Writer: s.Writer, ServerCAPEM: ca, WriterCertPEM: cert, WriterKeyPEM: key}, ServerSPKISHA256: d, ReleaseRef: s.Release, ReleaseEpoch: 9, CheckpointSignerRef: "checkpoint", CheckpointSigner: pub(ck), RecoverySignerRef: "recovery", RecoverySigner: pub(rk)}
	c, e := wallet.NewAtomicV3Client(config)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	final := wallet.StockAttemptPinsV1{Owners: map[string]wallet.OwnerFeeSignerPinV1{leg.OwnerID: {Ref: "owner", Key: pub(okey)}}, Policy: wallet.OwnerFeeSignerPinV1{Ref: "policy", Key: pub(pk)}}
	g, e := newStandardFreshStockExit(b, l, c, final)
	if e != nil {
		t.Fatal(e)
	}
	sends := 0
	g.send = func(ctx context.Context, l wallet.Lease, r wallet.AtomicV3ExitRequest) (wallet.AtomicV3SubmittedOriginal, error) {
		sends++
		if sha, kind, ok := journal.PendingOriginal(); !ok || sha != standardV2PreflightDigest(r.Plan) || kind != "V3_EXIT" || !c.MatchesRetainedStockOriginal("EXIT", r.Plan) {
			t.Fatal("transport before exact durable EXIT identity")
		}
		if ctx.Err() != nil || !bytes.Equal(r.Plan, q.Plan) {
			t.Fatal("unexpected send")
		}
		return wallet.AtomicV3SubmittedOriginal{}, wallet.ErrUnknown
	}
	bad := q
	bad.FirstSignature = bytes.Clone(q.FirstSignature)
	bad.FirstSignature[0] ^= 1
	if v, e := g.submit(t.Context(), bad); e == nil || v != nil || reader.calls != 0 || sends != 0 {
		t.Fatal("wrong inner consent reached read")
	}
	badP := i
	badP.First.RiskRaw++
	if v, e := g.submit(t.Context(), makeRequest(badP)); e == nil || v != nil || reader.calls != 1 || sends != 0 {
		t.Fatal("extra original risk hold release reached dispatch")
	}
	reader.calls = 0
	reader.changeSecond = true
	if v, e := g.submit(t.Context(), q); e == nil || v != nil || reader.calls != 2 || sends != 0 || g.used {
		t.Fatal("changed source dispatched")
	}
	reader.calls = 0
	reader.changeSecond = false
	pending, e := g.submit(t.Context(), q)
	if e != wallet.ErrUnknown || pending == nil || reader.calls != 2 || sends != 1 || !g.used {
		t.Fatal("one unknown attempt", e)
	}
	pending.plan[0] ^= 1
	again, e := g.submit(t.Context(), q)
	if e != wallet.ErrUnknown || again == nil || !bytes.Equal(again.plan, q.Plan) || reader.calls != 2 || sends != 1 {
		t.Fatal("ambiguous retry")
	}
	// Use actual native proof validator, not a modified invalid signature.
	if _, e = c.VerifyStockExitAdmission(l, other, g.pins, time.Now().UnixMilli()); e != nil || bytes.Equal(other.Plan, q.Plan) {
		t.Fatal("alternate independently signed exit fixture", e)
	}
	if v, e := g.submit(t.Context(), other); e != wallet.ErrUnknown || v != nil || reader.calls != 2 || sends != 1 {
		t.Fatal("different signed exit exposed prior identity", e)
	}
	if v := verifiedFreshStockPendingIdentity(again, c, "OPEN", q.Plan); v != nil {
		t.Fatal("EXIT identity returned as OPEN")
	}
	second, e := newStandardFreshStockExit(b, l, c, final)
	if e != nil {
		t.Fatal(e)
	}
	second.send = g.send
	if v, e := second.submit(t.Context(), other); e != wallet.ErrUnknown || v != nil || !second.used || reader.calls != 4 || sends != 1 {
		t.Fatal("unpersisted alternate exit claim exposed handle or sent", e)
	}
	if tamper {
		tamperStockAttemptFixtureV1(t, jpin)
		if v, e := g.submit(t.Context(), q); e != wallet.ErrUnknown || v != nil || reader.calls != 4 || sends != 1 {
			t.Fatal("tampered exit journal exposed pending", e)
		}
		return
	}
	journal.Close()
	if v, e := g.submit(t.Context(), q); e != wallet.ErrUnknown || v != nil || reader.calls != 4 || sends != 1 {
		t.Fatal("closed exit journal exposed pending", e)
	}
	reopened, e := wallet.OpenStockAttemptJournalV1(jpin)
	if e != nil {
		t.Fatal("actual reopen", e)
	}
	defer reopened.Close()
	if e = reopened.BindNativeAttemptRoster(roster); e != nil {
		t.Fatal(e)
	}
	if sha, _, ok := reopened.PendingOriginal(); !ok || sha != standardV2PreflightDigest(q.Plan) {
		t.Fatal("native unknown not retained across reopen")
	}
}
