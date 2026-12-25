//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// On restart, caller obtains the exact RetainedOriginal from the
// independently reopened journal and original independently retained
// public pins. Only an independently admitted current binding/checkpoint
// may reconcile. No reconstruction of the original owner proof or resend.
func recoverRetainedStockV3(ctx context.Context, b *standardV3ProtectedTransport, r wallet.StockRetainedAttemptV1, cp, sig []byte) (*standardV3RecoveryAttempt, *standardV3ExitRecoveryAttempt, error) {
	plan, kind, retained := r.ForRecovery()
	if !retained || b == nil || !b.valid() || !b.client.HasStockAttemptJournal() || !b.client.MatchesRetainedStockAttempt(r) || ctx == nil || ctx.Err() != nil || len(plan) == 0 || len(plan) > 128<<10 || len(cp) == 0 || len(cp) > 8192 || len(sig) != 64 {
		return nil, nil, wallet.ErrUnknown
	}
	q := wallet.AtomicV3ObservationRequest{Symbol: b.scope.Symbol, Plan: bytes.Clone(plan), CurrentCheckpointManifest: bytes.Clone(cp), CurrentCheckpointSignature: bytes.Clone(sig)}
	switch kind {
	case "V3_OPEN":
		if !b.client.MatchesRetainedStockOriginal("OPEN", q.Plan) {
			return nil, nil, wallet.ErrUnknown
		}
		a, e := b.openRecovery(ctx, q, nil)
		return a, nil, e
	case "V3_EXIT":
		if !b.client.MatchesRetainedStockOriginal("EXIT", q.Plan) {
			return nil, nil, wallet.ErrUnknown
		}
		a, e := b.exitRecovery(ctx, q, nil)
		return nil, a, e
	}
	return nil, nil, wallet.ErrUnknown
}
func recoverRetainedStockFeeOpen(ctx context.Context, b standardFeeV5RecoveryBinding, c *wallet.AtomicFeeV5CumulativeClient, r wallet.StockRetainedAttemptV1, cp, sig []byte) (*standardFeeCurrentRecipientRecoveryAttempt, error) {
	plan, kind, retained := r.ForRecovery()
	if !retained || c == nil || !c.HasStockAttemptJournal() || !c.MatchesRetainedStockAttempt(r) || b.reader != c || ctx == nil || ctx.Err() != nil || kind != "V5_OPEN" || len(plan) == 0 || len(plan) > 1<<20 || len(cp) == 0 || len(cp) > 8192 || len(sig) != 64 || !c.MatchesRetainedStockOriginal(plan) {
		return nil, wallet.ErrUnknown
	}
	q := wallet.AtomicFeeV5ObservationRequest{Symbol: b.scope.Symbol, Plan: bytes.Clone(plan), CurrentCheckpointManifest: bytes.Clone(cp), CurrentCheckpointSignature: bytes.Clone(sig)}
	v, e := c.ObserveOpenOriginal(ctx, b.lease, q)
	if e != nil || !v.MatchesOriginalPlan(standardV2PreflightDigest(q.Plan)) {
		return nil, wallet.ErrUnknown
	}
	p, ev, ok := v.Evidence()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	a, e := newStandardFeeCumulativeRecoveryAttempt(b, p, q.Plan, ev.Manifest, ev.Signature)
	if e != nil {
		return nil, e
	}
	a.durable, e = c.StockResolution(b.lease, v)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	return a, nil
}
func recoverRetainedStockFeeExit(ctx context.Context, b standardFeeExitRecoveryBinding, c *wallet.AtomicFeeV5ExitClient, r wallet.StockRetainedAttemptV1, cp, sig []byte) (*standardFeeExitRecoveryAttempt, error) {
	plan, kind, retained := r.ForRecovery()
	if !retained || c == nil || !c.HasStockAttemptJournal() || !c.MatchesRetainedStockAttempt(r) || b.reader != c || ctx == nil || ctx.Err() != nil || kind != "V5_EXIT" || len(plan) == 0 || len(plan) > 1<<20 || len(cp) == 0 || len(cp) > 8192 || len(sig) != 64 || !c.MatchesRetainedStockOriginal(plan) {
		return nil, wallet.ErrUnknown
	}
	q := wallet.AtomicFeeV5ExitObservationRequest{Symbol: b.scope.Symbol, Plan: bytes.Clone(plan), CurrentCheckpointManifest: bytes.Clone(cp), CurrentCheckpointSignature: bytes.Clone(sig)}
	v, e := c.ObserveExitOriginal(ctx, b.lease, q)
	if e != nil || !v.MatchesOriginalPlan(standardV2PreflightDigest(q.Plan)) {
		return nil, wallet.ErrUnknown
	}
	p, ev, ok := v.Evidence()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	a, e := newStandardFeeExitRecoveryAttempt(b, p, q.Plan, ev.Manifest, ev.Signature)
	if e != nil {
		return nil, e
	}
	a.durable, e = c.StockResolution(b.lease, v)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	return a, nil
}
