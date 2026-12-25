package main

import (
	"bytes"
	"context"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"sync"
	"time"
)

// Exactly one independently authorized release-only original action. Fresh
// execution is available solely through the explicitly configured separate
// role and current unexpired original proof. Old original recovery does not
// become new cancellation or trading admission.
type standardHistoricalReleaseTransportAttempt struct {
	mu      sync.Mutex
	used    bool
	client  *wallet.HistoricalReleaseClientV1
	lease   wallet.HistoricalReleaseLeaseV1
	request wallet.HistoricalReleaseCancelRequestV1
	digest  string
	send    func(context.Context, wallet.HistoricalReleaseLeaseV1, wallet.HistoricalReleaseCancelRequestV1) (wallet.HistoricalReleaseSubmittedOriginalV1, error)
	pending wallet.HistoricalReleaseSubmittedOriginalV1
}

func newStandardHistoricalReleaseTransportAttempt(c *wallet.HistoricalReleaseClientV1, l wallet.HistoricalReleaseLeaseV1, r wallet.HistoricalReleaseCancelRequestV1) (*standardHistoricalReleaseTransportAttempt, error) {
	if c == nil || !c.MatchesCurrentLease(l) {
		return nil, errV2LaneAuthority
	}
	q, e := wallet.OwnHistoricalReleaseCancelRequestV1(r)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	if _, e = c.CheckOriginalRequest(q, true); e != nil {
		return nil, errV2LaneAuthority
	}
	return &standardHistoricalReleaseTransportAttempt{client: c, lease: l, request: q, digest: standardV2PreflightDigest(q.Plan), send: c.SubmitCancelOriginal}, nil
}
func (a *standardHistoricalReleaseTransportAttempt) submit(ctx context.Context) (string, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || a.client == nil || a.send == nil {
		return "", errV2LaneAuthority
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.used {
		return a.digest, wallet.ErrUnknown
	}
	if !a.client.CanExecute(a.lease) {
		return "", errV2LaneAuthority
	}
	q, e := wallet.OwnHistoricalReleaseCancelRequestV1(a.request)
	if e != nil {
		return "", errV2LaneAuthority
	}
	p, e := a.client.CheckOriginalRequest(q, false)
	if e != nil || ctx.Err() != nil || p.ExpiresUnix <= time.Now().Unix() {
		return "", errV2LaneAuthority
	}
	a.used = true
	bounded, stop := context.WithDeadline(ctx, time.Unix(p.ExpiresUnix, 0))
	defer stop()
	a.pending, _ = a.send(bounded, a.lease, q)
	return a.digest, wallet.ErrUnknown
}
func (a *standardHistoricalReleaseTransportAttempt) recover(ctx context.Context, checkpoint, releaseSig, checkpointSig []byte) (*standardHistoricalReleaseRecoveryAttempt, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || a.client == nil || len(checkpoint) == 0 || len(checkpoint) > 8192 || len(releaseSig) != 64 || len(checkpointSig) != 64 {
		return nil, wallet.ErrUnknown
	}
	checkpoint, releaseSig, checkpointSig = bytes.Clone(checkpoint), bytes.Clone(releaseSig), bytes.Clone(checkpointSig)
	a.mu.Lock()
	defer a.mu.Unlock()
	obs, e := a.client.ObserveOriginal(ctx, a.lease, wallet.HistoricalReleaseObservationRequestV1{HistoricalReleaseCancelRequestV1: a.request, CurrentCheckpoint: checkpoint, CurrentReleaseSignature: releaseSig, CurrentCheckpointSignature: checkpointSig})
	if e != nil || !obs.MatchesOriginalPlan(a.digest) {
		return nil, wallet.ErrUnknown
	}
	// An actual independently verified original means this local action must
	// never dispatch anew, even if the subsequent cleanup read is refused.
	a.used = true
	if a.pending.PlanSHA256() != "" && !obs.MatchesSubmitted(a.pending) {
		return nil, wallet.ErrUnknown
	}
	pin, orig, proof, ev, ok := obs.Evidence()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	reader, e := a.client.BindOriginalReader(a.request.Plan)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	b := standardHistoricalReleaseBinding{lane: pin.Lane, release: pin.ReleaseRef, symbol: pin.Symbol, authority: pin.AuthorityRef, writer: pin.CancelWriterID, epoch: pin.ReleaseEpoch, generation: pin.CancelWriterGeneration, lease: a.lease, reader: reader}
	var r *standardHistoricalReleaseRecoveryAttempt
	if obs.CumulativeFeeSource() {
		r, e = newStandardHistoricalReleaseFeeCumulativeAttempt(b, pin, orig, proof, a.request.Plan, ev.Manifest, ev.Signature)
	} else {
		r, e = newStandardHistoricalReleaseRecoveryAttempt(b, pin, orig, proof, a.request.Plan, ev.Manifest, ev.Signature)
	}
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	return r, nil
}

// Only a distinct release-cleanup view; never passed to opening or trading
// consumers. Historical receipts may be recovered through originalReplay on
// the independently signed attempt, but an old Book may not be adopted.
func (a *standardHistoricalReleaseTransportAttempt) restoreCurrentReleaseCleanup(ctx context.Context, checkpoint, releaseSig, checkpointSig []byte) (*standardHistoricalReleaseCleanupMirror, error) {
	r, e := a.recover(ctx, checkpoint, releaseSig, checkpointSig)
	if e != nil {
		return nil, e
	}
	return r.restoreCurrentReleaseCleanup(ctx)
}
func (a *standardHistoricalReleaseTransportAttempt) originalReplay(ctx context.Context, checkpoint, releaseSig, checkpointSig []byte) ([]byte, error) {
	r, e := a.recover(ctx, checkpoint, releaseSig, checkpointSig)
	if e != nil {
		return nil, e
	}
	return r.originalReplay(ctx)
}
