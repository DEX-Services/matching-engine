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
func TestNativePlanPreparationPrivateBookAndTwoCurrentReads(t *testing.T) {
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
}
