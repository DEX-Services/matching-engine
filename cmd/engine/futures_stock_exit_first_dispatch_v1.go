//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"sync"
	"time"
)

// Fresh independently approved ordinary stock exit, separate from the old
// recovered mirror path and other actors. Requires the original durable
// journal and two exact signed current native source reads.
type standardFreshStockExit struct {
	mu      sync.Mutex
	used    bool
	binding standardNativePlanReadBinding
	lease   wallet.Lease
	client  *wallet.AtomicV3Client
	pins    wallet.StockAttemptPinsV1
	send    func(context.Context, wallet.Lease, wallet.AtomicV3ExitRequest) (wallet.AtomicV3SubmittedOriginal, error)
	pending *standardFreshNativePending
}

func newStandardFreshStockExit(b standardNativePlanReadBinding, l wallet.Lease, c *wallet.AtomicV3Client, p wallet.StockAttemptPinsV1) (*standardFreshStockExit, error) {
	if b.pin.Version != 3 || b.pin.Lane != wallet.NativeStockPlanLaneV1 || b.read == nil || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || c == nil || !c.HasStockAttemptJournal() || !c.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.epoch) || !l.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) || !l.MatchesCommitment(b.pin.LeaseSHA256) {
		return nil, errV2LaneAuthority
	}
	p, e := c.OwnStockExitPins(p)
	if e != nil || p.Checkpoint.Ref != b.pin.CheckpointSignerRef || !bytes.Equal(p.Checkpoint.Key, b.pin.CheckpointSigner) {
		return nil, errV2LaneAuthority
	}
	return &standardFreshStockExit{binding: b, lease: l, client: c, pins: p, send: c.SubmitExitOriginal}, nil
}
func (g *standardFreshStockExit) submit(ctx context.Context, r wallet.AtomicV3ExitRequest) (*standardFreshNativePending, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || g.client == nil || g.send == nil || r.Symbol != g.binding.pin.Symbol || len(r.Plan) == 0 || len(r.Plan) > 16384 || len(r.FirstSignature) != 64 || len(r.PolicySignature) != 64 || len(r.CheckpointManifest) == 0 || len(r.CheckpointManifest) > 8192 || len(r.CheckpointSignature) != 64 || len(r.SecondSignature) > 64 || len(r.ClearingSignature) > 64 || len(r.MatchSignature) > 64 {
		return nil, errV2LaneAuthority
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 48<<10 {
		return nil, errV2LaneAuthority
	}
	var q wallet.AtomicV3ExitRequest
	if json.Unmarshal(raw, &q) != nil {
		return nil, errV2LaneAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		return verifiedFreshStockPendingIdentity(g.pending, g.client, "EXIT", q.Plan), wallet.ErrUnknown
	}
	i, e := g.client.VerifyStockExitAdmission(g.lease, q, g.pins, time.Now().UnixMilli())
	if e != nil {
		return nil, errV2LaneAuthority
	}
	bound, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	checked, end := context.WithDeadline(bound, time.Unix(min(i.ExpiresUnix, g.binding.pin.ExpiresUnix), 0))
	defer end()
	var first []byte
	var current [2]wallet.NativePlanVerifiedPrestateV1
	for j := 0; j < 2; j++ {
		readCtx, cancel := context.WithTimeout(checked, 5*time.Second)
		raw, err := g.binding.read(readCtx)
		expired := readCtx.Err() != nil
		cancel()
		if err != nil || expired || len(raw) == 0 || len(raw) > 4<<20 {
			return nil, errV2LaneAuthority
		}
		raw = bytes.Clone(raw)
		v, err := wallet.VerifyNativePlanPrestateV1(g.binding.pin, raw, q.CheckpointManifest, q.CheckpointSignature, time.Now().Unix())
		if err != nil {
			return nil, errV2LaneAuthority
		}
		exp, err := wallet.VerifyStockExitAgainstPrestateV1(v, q.Plan, time.Now().Unix())
		if err != nil || exp != i.ExpiresUnix {
			return nil, errV2LaneAuthority
		}
		current[j] = v
		rows, ok := v.CurrentBook(time.Now().Unix())
		if !ok {
			return nil, errV2LaneAuthority
		}
		book, err := restoreVerifiedStandardV3Book(i.Symbol, rows)
		if err != nil {
			return nil, errV2LaneAuthority
		}
		book.Stop()
		if j == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			return nil, errV2LaneAuthority
		}
	}
	if checked.Err() != nil {
		return nil, errV2LaneAuthority
	}
	if _, e = g.client.VerifyStockExitAdmission(g.lease, q, g.pins, time.Now().UnixMilli()); e != nil {
		return nil, errV2LaneAuthority
	}
	g.used = true
	g.pending = &standardFreshNativePending{plan: bytes.Clone(q.Plan), digest: standardV2PreflightDigest(q.Plan), version: 3, stockClient: g.client}
	if e = g.client.ClaimStockExit(g.lease, q, g.pins, current); e != nil {
		g.client.DiscardStockAttemptPermit(g.pending.digest)
		return verifiedFreshStockPendingIdentity(g.pending, g.client, "EXIT", q.Plan), wallet.ErrUnknown
	}
	defer g.client.DiscardStockAttemptPermit(g.pending.digest)
	if held := verifiedFreshStockPendingIdentity(g.pending, g.client, "EXIT", q.Plan); held == nil || checked.Err() != nil {
		return held, wallet.ErrUnknown
	}
	sent, _ := g.send(checked, g.lease, q)
	g.pending.stock = sent
	return verifiedFreshStockPendingIdentity(g.pending, g.client, "EXIT", q.Plan), wallet.ErrUnknown
}
func (g *standardFreshStockExit) recover(ctx context.Context, b *standardV3ProtectedTransport, cp, sig []byte) (*standardV3ExitRecoveryAttempt, error) {
	if g == nil || b == nil || ctx == nil || ctx.Err() != nil || len(cp) == 0 || len(cp) > 8192 || len(sig) != 64 {
		return nil, wallet.ErrUnknown
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.used || g.pending == nil || verifiedFreshStockPendingIdentity(g.pending, g.client, "EXIT", g.pending.plan) == nil || !g.client.SharesStockAttemptJournal(b.client) {
		return nil, wallet.ErrUnknown
	}
	q := wallet.AtomicV3ObservationRequest{Symbol: g.binding.pin.Symbol, Plan: bytes.Clone(g.pending.plan), CurrentCheckpointManifest: bytes.Clone(cp), CurrentCheckpointSignature: bytes.Clone(sig)}
	var pending *standardV3PendingNativeDecision
	if g.pending.stock.PlanSHA256() != "" {
		pending = &standardV3PendingNativeDecision{kind: "EXIT", plan: bytes.Clone(g.pending.plan), submitted: g.pending.stock, origin: g.client}
	}
	return b.exitRecovery(ctx, q, pending)
}
