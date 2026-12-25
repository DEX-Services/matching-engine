//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// Synthetic fixture only; these role doubles never connect to native data,
// obtain a lease or supply a positive signed original.
type syntheticV8FreshReader struct {
	raw          []byte
	calls        int
	changeSecond bool
}

func (r *syntheticV8FreshReader) ReadCurrentBI2XFeeV8(ctx context.Context, _ wallet.BI2XFeeRecoveryLeaseV8) ([]byte, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	r.calls++
	raw := bytes.Clone(r.raw)
	if r.changeSecond && r.calls == 2 {
		raw[0] ^= 1
	}
	return raw, nil
}

type syntheticV8FreshExecutor struct {
	plan  []byte
	calls int
	t     *testing.T
}

func (x *syntheticV8FreshExecutor) SubmitBI2XFeeV8(ctx context.Context, _ wallet.BI2XFeeRecoveryLeaseV8, kind string, plan []byte, proof wallet.BI2XFeeNativeProofV8) ([]byte, error) {
	x.calls++
	if ctx.Err() != nil || kind != "CANCEL" || !bytes.Equal(plan, x.plan) || proof.Exit == nil || proof.ReaderLeaseBytes != nil || proof.RecipientBytes != nil {
		x.t.Fatal("unexpected synthetic native request")
	}
	return nil, wallet.ErrUnknown
}

type syntheticV8FreshOriginal struct{ calls int }

func (x *syntheticV8FreshOriginal) ReadOriginalBI2XFeeV8(context.Context, wallet.BI2XFeeRecoveryLeaseV8, string) ([]byte, error) {
	x.calls++
	return nil, wallet.ErrUnknown
}

func TestBI2XFeeFreshFirstDispatchV8OneUse(t *testing.T) {
	now := time.Now().UTC().Unix()
	s := futuresV2Scope{Symbol: "BI2X-BI2XUSD", Release: "release-1", Writer: "writer-a", Checkpoint: "prestate-checkpoint", Epoch: 7}
	token := strings.Repeat("a", 43)
	leaseSHA := v3RecoveryTestDigest([]byte(token))
	l, e := wallet.NewBI2XFeeRecoveryLeaseV8(s.Symbol, s.Writer, s.Epoch, token)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	prior := strings.Repeat("b", 64)
	owner, client := "fixture-owner", "fixture-client"
	id := wallet.OwnerModeOrderIDV3(s.Symbol, s.Release, owner, client)
	leg := wallet.AtomicV3ExitLeg{OwnerID: owner, OrderID: id, Side: "LONG", Version: 1, QtyRaw: 100000000, RiskRaw: 10000000, FeeRaw: 2000000, CustodyRef: "fixture-custody", CustodyVersion: 2, CustodySHA256: d, PolicyRef: "fixture-policy", PolicySHA256: d}
	o := map[string]any{"order_id": id, "release_ref": s.Release, "release_epoch": 9, "symbol": s.Symbol, "owner_id": owner, "client_id": client, "side": "LONG", "plan_ref": "prior-plan", "policy_ref": leg.PolicyRef, "policy_digest": "\\x" + d, "terms_digest": "\\x" + d, "order_type": "LIMIT", "time_in_force": "GTC", "limit_raw": 10000000000, "ceiling_raw": 10000000000, "leverage": 10, "qty_raw": leg.QtyRaw, "filled_raw": 0, "remaining_raw": leg.QtyRaw, "canceled_raw": 0, "risk_raw": leg.RiskRaw, "position_fee_raw": leg.FeeRaw, "opening_fee_raw": 1000, "version": leg.Version, "created_ns": 1, "state": "OPEN"}
	scope := map[string]any{"version": 8, "lane": wallet.BI2XFeeLaneV1, "custodyLane": wallet.BI2XAtomicCustodyLaneV1, "releaseRef": s.Release, "releaseEpoch": 9, "symbol": s.Symbol, "bookSequence": 2}
	copyMap := func(in map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range in {
			out[k] = v
		}
		return out
	}
	bookMap := copyMap(scope)
	bookMap["orders"] = []any{map[string]any{"order": o, "custodyVersion": leg.CustodyVersion, "custodySha256": d}}
	book := v3RecoveryTestJSON(t, bookMap)
	bh := v3RecoveryTestDigest(book)
	sourceMap := copyMap(scope)
	sourceMap["writerId"], sourceMap["writerGeneration"], sourceMap["sourceSequence"], sourceMap["bookSha256"] = s.Writer, s.Epoch, 2, bh
	sourceMap["custody"] = []any{map[string]any{"ownerId": owner, "custodyRef": leg.CustodyRef, "revision": leg.CustodyVersion, "custodySha256": d, "totalRaw": "100000000", "heldRaw": "12001000"}}
	sourceMap["identities"] = []any{map[string]any{"orderId": id, "ownerId": owner, "clientId": client, "outerPlanSha256": prior}}
	sourceMap["orders"] = []any{o}
	for _, name := range []string{"positions", "feeRecipients", "clearing", "feePostings"} {
		sourceMap[name] = []any{}
	}
	sourceMap["effects"] = []any{map[string]any{"effectId": "prior-reserve", "role": "OWNER", "outerPlanSha256": prior, "receiptSha256": d}}
	sourceMap["outcomes"] = []any{map[string]any{"outerPlanSha256": prior, "outcomeSha256": d}}
	sourceMap["outbox"] = []any{map[string]any{"outerPlanSha256": prior, "dispatchNo": 1, "eventSha256": d}}
	source := v3RecoveryTestJSON(t, sourceMap)
	sh := v3RecoveryTestDigest(source)
	cp := wallet.BI2XFeeCheckpointV8{Version: 8, Lane: wallet.BI2XFeeLaneV1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, CheckpointRef: s.Checkpoint, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 2, BookSequence: 2, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 2, ExpiresUnix: now + 30}
	read := v3RecoveryTestJSON(t, wallet.BI2XFeeNativePrestateReadV8{Version: 8, Lane: wallet.BI2XFeeLaneV1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, SourceSequence: 2, BookSequence: 2, SourceSHA256: sh, BookSHA256: bh, SourceBytes: source, BookBytes: book})
	i := wallet.AtomicBI2XExitCoreV4{Version: 4, ActionRef: "exit-fixture", EffectID: "exit-fixture-effect", Kind: "CANCEL", ReleaseRef: s.Release, ReleaseEpoch: 9, Symbol: s.Symbol, WriterID: s.Writer, WriterGeneration: s.Epoch, ApprovalRef: "fixture-approval", ApprovalSHA256: d, CheckpointRef: s.Checkpoint, SourceSequence: 2, BookSequence: 2, SourceSHA256: sh, BookSHA256: bh, ObservedUnix: now - 1, ExpiresUnix: now + 20, First: leg}
	inner, e := wallet.EncodeBI2XAtomicExitPlanV1(wallet.BI2XAtomicExitPlanV1{Version: 1, CustodyLane: wallet.BI2XAtomicCustodyLaneV1, Plan: i})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := wallet.EncodeBI2XFeeExitPlanV1(wallet.BI2XFeeExitPlanV1{Version: 1, Lane: wallet.BI2XFeeLaneV1, InnerExitPlan: inner, InnerExitPlanSHA256: v3RecoveryTestDigest(inner), CancelOriginalTermsSHA256: d, CancelOpeningFeeRaw: 1000})
	if e != nil {
		t.Fatal(e)
	}
	mk := func(n byte, ref string) (wallet.OwnerFeeSignerPinV1, ed25519.PrivateKey) {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32))
		return wallet.OwnerFeeSignerPinV1{Ref: ref, Key: k.Public().(ed25519.PublicKey)}, k
	}
	sign := func(k ed25519.PrivateKey, domain string, raw []byte) []byte {
		return ed25519.Sign(k, append([]byte(domain), raw...))
	}
	checkpoint, ck := mk(81, "v8-checkpoint")
	recovery, _ := mk(82, "v8-recovery")
	ownerPin, okey := mk(83, "v8-owner")
	policy, pk := mk(84, "v8-policy")
	cpRaw := v3RecoveryTestJSON(t, cp)
	proof := wallet.BI2XFeeNativeProofV8{Exit: &wallet.OwnerFeeExitProofV1{FirstSignature: sign(okey, wallet.BI2XFeeExitDomainV1+"first\n", plan), PolicySignature: sign(pk, wallet.BI2XFeeExitDomainV1+"policy\n", plan)}, CheckpointBytes: cpRaw, CheckpointSignature: sign(ck, wallet.BI2XFeeCheckpointDomainV8, cpRaw)}
	head := wallet.OwnerModeRecoveryPinV3{ReleaseRef: s.Release, Symbol: s.Symbol, WriterID: s.Writer, CurrentCheckpointRef: s.Checkpoint, ReleaseEpoch: 9, WriterGeneration: s.Epoch, CurrentSourceSequence: 2, CurrentBookSequence: 2, CurrentSourceSHA256: sh, CurrentBookSHA256: bh, LeaseSHA256: leaseSHA, RecoverySignerRef: recovery.Ref, CheckpointSignerRef: checkpoint.Ref, CheckpointSignerSHA256: v3RecoveryTestDigest(checkpoint.Key), RecoverySigner: recovery.Key, ExpiresUnix: now + 30}
	a, e := wallet.NewBI2XFeeFreshAuthorityV8(wallet.BI2XFeeFreshPinV8{Head: head, NativePins: wallet.BI2XFeeNativePinsV8{Policy: policy, Checkpoint: checkpoint, Owners: map[string]wallet.OwnerFeeSignerPinV1{owner: ownerPin}}, Kind: "CANCEL", OuterPlanSHA256: v3RecoveryTestDigest(plan)}, time.Now().UnixMilli())
	if e != nil {
		t.Fatal("fresh authority fixture", e)
	}
	reader := &syntheticV8FreshReader{raw: read}
	executor := &syntheticV8FreshExecutor{plan: plan, t: t}
	original := &syntheticV8FreshOriginal{}
	g, e := newStandardBI2XFeeFreshDispatchV8(s, 9, l, leaseSHA, "CANCEL", a, reader, executor, original)
	if e != nil {
		t.Fatal(e)
	}
	bad := proof
	bad.Exit = &wallet.OwnerFeeExitProofV1{FirstSignature: bytes.Clone(proof.Exit.FirstSignature), PolicySignature: proof.Exit.PolicySignature}
	bad.Exit.FirstSignature[0] ^= 1
	if p, e := g.submit(t.Context(), nil, plan, bad); e == nil || p != "" || reader.calls != 0 || executor.calls != 0 {
		t.Fatal("bad independently signed proof reached read")
	}
	if p, e := g.submit(t.Context(), &standardBI2XAtomicObservation{}, plan, proof); e == nil || p != "" || reader.calls != 0 {
		t.Fatal("mark supplied for safety cancel")
	}
	reader.changeSecond = true
	if p, e := g.submit(t.Context(), nil, plan, proof); e == nil || p != "" || reader.calls != 2 || executor.calls != 0 || g.used {
		t.Fatal("changed second native source reached execute")
	}
	reader.calls = 0
	reader.changeSecond = false
	p, e := g.submit(t.Context(), nil, plan, proof)
	if e != wallet.ErrUnknown || p != v3RecoveryTestDigest(plan) || reader.calls != 2 || executor.calls != 1 || !g.used || g.pending == nil || original.calls != 0 {
		t.Fatal("exact original unknown not preserved")
	}
	if p, e = g.submit(t.Context(), nil, plan, proof); e != wallet.ErrUnknown || p != v3RecoveryTestDigest(plan) || reader.calls != 2 || executor.calls != 1 {
		t.Fatal("lost ACK was resent")
	}
	changed := bytes.Clone(plan)
	changed[0] ^= 1
	if p, e = g.submit(t.Context(), nil, changed, proof); e != wallet.ErrUnknown || p != "" || executor.calls != 1 {
		t.Fatal("other original got pending identity or send")
	}
	if _, e = g.recoverCurrent(t.Context(), head, nil, nil, nil, nil); e == nil || original.calls != 0 {
		t.Fatal("unsigned recovery read or adopted")
	}
}
