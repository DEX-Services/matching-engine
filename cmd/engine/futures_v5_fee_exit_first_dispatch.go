//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"sync"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

// One protected cumulative fee exit decision. No Book mutation during
// submission, no fallback, no new signer or runtime registration.
type standardFreshFeeExit struct {
	mu           sync.Mutex
	used         bool
	binding      standardNativePlanReadBinding
	lease        wallet.OwnerFeeRecoveryLeaseV5
	client       *wallet.AtomicFeeV5ExitClient
	pins         wallet.OwnerFeeExitPinsV1
	recipient    wallet.OwnerFeeSignerPinV1
	closeEnabled bool
	pending      *standardFreshFeeExitPending
	send         func(context.Context, wallet.OwnerFeeRecoveryLeaseV5, wallet.AtomicFeeV5ExitRequest) (wallet.AtomicFeeV5ExitSubmittedOriginal, error)
}
type standardFreshFeeExitPending struct {
	plan      []byte
	digest    string
	submitted wallet.AtomicFeeV5ExitSubmittedOriginal
}

func cloneFreshFeeExitPending(p *standardFreshFeeExitPending) *standardFreshFeeExitPending {
	if p == nil {
		return nil
	}
	q := *p
	q.plan = bytes.Clone(p.plan)
	return &q
}

// Verify the retained exact original native attempt before exposing a
// pending identity, even after a local used latch. Invalid/missing journal
// evidence is an unknown hold, never a new send or positive receipt.
func verifiedFreshFeeExitPendingIdentity(p *standardFreshFeeExitPending, c *wallet.AtomicFeeV5ExitClient, plan []byte) *standardFreshFeeExitPending {
	if p == nil || c == nil || len(plan) == 0 || !bytes.Equal(p.plan, plan) || p.digest != standardV2PreflightDigest(plan) || !c.MatchesRetainedStockOriginal(plan) {
		return nil
	}
	return cloneFreshFeeExitPending(p)
}
func newStandardFreshFeeExit(b standardNativePlanReadBinding, l wallet.OwnerFeeRecoveryLeaseV5, c *wallet.AtomicFeeV5ExitClient, p wallet.OwnerFeeExitPinsV1, recipient wallet.OwnerFeeSignerPinV1, closeEnabled bool) (*standardFreshFeeExit, error) {
	if b.pin.Version != 5 || b.pin.Lane != wallet.OwnerFeeLaneV1 || b.read == nil || c == nil || !c.HasStockAttemptJournal() || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || !l.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) || !l.MatchesCommitment(b.pin.LeaseSHA256) || len(b.pin.CheckpointSigner) != 32 || len(p.Owners) == 0 || len(p.Owners) > 4096 || len(p.Clearing) > 9 {
		return nil, errV2LaneAuthority
	}
	b.pin.CheckpointSigner = bytes.Clone(b.pin.CheckpointSigner)
	if closeEnabled {
		if len(recipient.Key) != 32 || len(p.Clearing) == 0 || len(p.Match.Key) != 32 {
			return nil, errV2LaneAuthority
		}
		recipient.Key = bytes.Clone(recipient.Key)
	} else if recipient.Ref != "" || len(recipient.Key) != 0 || len(p.Clearing) != 0 || p.Match.Ref != "" || len(p.Match.Key) != 0 {
		return nil, errV2LaneAuthority
	}
	if !c.MatchesFreshExitPins(b.pin, recipient, closeEnabled) {
		return nil, errV2LaneAuthority
	}
	refs := map[string]bool{b.pin.CheckpointSignerRef: true}
	keys := map[string]bool{string(b.pin.CheckpointSigner): true}
	own := func(x wallet.OwnerFeeSignerPinV1) (wallet.OwnerFeeSignerPinV1, bool) {
		if len(x.Key) != 32 || !v2DispatchID.MatchString(x.Ref) {
			return wallet.OwnerFeeSignerPinV1{}, false
		}
		x.Key = bytes.Clone(x.Key)
		if bytes.Equal(x.Key, make([]byte, 32)) || refs[x.Ref] || keys[string(x.Key)] || !c.RecoveryDistinctFrom(x) {
			return wallet.OwnerFeeSignerPinV1{}, false
		}
		refs[x.Ref], keys[string(x.Key)] = true, true
		return x, true
	}
	q := wallet.OwnerFeeExitPinsV1{Owners: map[string]wallet.OwnerFeeSignerPinV1{}, Clearing: map[string]wallet.OwnerFeeSignerPinV1{}}
	var ok bool
	q.Policy, ok = own(p.Policy)
	if !ok {
		return nil, errV2LaneAuthority
	}
	for id, x := range p.Owners {
		if !v2DispatchID.MatchString(id) {
			return nil, errV2LaneAuthority
		}
		q.Owners[id], ok = own(x)
		if !ok {
			return nil, errV2LaneAuthority
		}
	}
	if closeEnabled {
		q.Match, ok = own(p.Match)
		if !ok {
			return nil, errV2LaneAuthority
		}
		for id, x := range p.Clearing {
			if !v2DispatchID.MatchString(id) || q.Owners[id].Ref != "" {
				return nil, errV2LaneAuthority
			}
			q.Clearing[id], ok = own(x)
			if !ok {
				return nil, errV2LaneAuthority
			}
		}
	}
	return &standardFreshFeeExit{binding: b, lease: l, client: c, pins: q, recipient: recipient, closeEnabled: closeEnabled, send: c.SubmitExitOriginal}, nil
}

func (g *standardFreshFeeExit) verifyFinal(q wallet.AtomicFeeV5ExitRequest, now int64) (wallet.AtomicV3ExitPlan, int64, bool) {
	var z wallet.AtomicV3ExitPlan
	p, e := wallet.DecodeOwnerFeeExitPlanV1(q.Plan)
	if e != nil {
		return z, 0, false
	}
	i, e := wallet.DecodeAtomicV3ExitPlan(p.InnerExitPlan)
	if e != nil || i.Kind != "CANCEL" && !g.closeEnabled || i.ObservedUnix > now || i.ExpiresUnix <= now {
		return z, 0, false
	}
	b := g.binding.pin
	if i.ReleaseRef != b.ReleaseRef || i.ReleaseEpoch != b.ReleaseEpoch || i.Symbol != b.Symbol || i.WriterID != b.WriterID || i.WriterGeneration != b.WriterGeneration || i.CheckpointRef != b.CheckpointRef || i.SourceSequence != b.SourceSequence || i.BookSequence != b.BookSequence || i.SourceSHA256 != b.SourceSHA256 || i.BookSHA256 != b.BookSHA256 || i.ExpiresUnix > b.ExpiresUnix {
		return z, 0, false
	}
	var cp wallet.OwnerFeeCheckpointManifestV5
	if json.Unmarshal(q.CheckpointManifest, &cp) != nil {
		return z, 0, false
	}
	canon, e := json.Marshal(cp)
	if e != nil || !bytes.Equal(canon, q.CheckpointManifest) || cp.Version != 5 || cp.Lane != wallet.OwnerFeeLaneV1 || cp.ReleaseRef != i.ReleaseRef || cp.ReleaseEpoch != i.ReleaseEpoch || cp.Symbol != i.Symbol || cp.WriterID != i.WriterID || cp.WriterGeneration != i.WriterGeneration || cp.CheckpointRef != i.CheckpointRef || cp.SourceSequence != i.SourceSequence || cp.BookSequence != i.BookSequence || cp.SourceSHA256 != i.SourceSHA256 || cp.BookSHA256 != i.BookSHA256 || cp.ObservedUnix < 1 || cp.ObservedUnix > i.ObservedUnix || cp.ExpiresUnix < i.ExpiresUnix || cp.ExpiresUnix > b.ExpiresUnix || cp.ExpiresUnix > 999999999999 || !ed25519.Verify(b.CheckpointSigner, append([]byte(wallet.OwnerFeeCheckpointDomainV5), q.CheckpointManifest...), q.CheckpointSignature) {
		return z, 0, false
	}
	proof := wallet.OwnerFeeExitProofV1{FirstSignature: q.OuterFirstSignature, SecondSignature: q.OuterSecondSignature, PolicySignature: q.OuterPolicySignature, ClearingSignature: q.OuterClearingSignature, MatchSignature: q.OuterMatchSignature, FirstTermsSignature: q.FirstTermsSignature, SecondTermsSignature: q.SecondTermsSignature}
	if !wallet.VerifyOwnerFeeExitProofV1(q.Plan, proof, g.pins, now) {
		return z, 0, false
	}
	verify := func(role string, pin wallet.OwnerFeeSignerPinV1, sig []byte) bool {
		return len(pin.Key) == 32 && ed25519.Verify(pin.Key, append([]byte("BITDX_FUTURES_V3_EXIT_V1/"+role+"\n"), p.InnerExitPlan...), sig)
	}
	if !verify("POLICY", g.pins.Policy, q.InnerPolicySignature) {
		return z, 0, false
	}
	if i.Kind == "CANCEL" {
		if !verify("OWNER", g.pins.Owners[i.First.OwnerID], q.InnerFirstSignature) {
			return z, 0, false
		}
		return i, i.ExpiresUnix, true
	}
	if i.Second == nil || i.Clearing == nil || !verify("LONG", g.pins.Owners[i.First.OwnerID], q.InnerFirstSignature) || !verify("SHORT", g.pins.Owners[i.Second.OwnerID], q.InnerSecondSignature) || !verify("CLEARING", g.pins.Clearing[i.Clearing.OwnerID], q.InnerClearingSignature) || !verify("MATCH", g.pins.Match, q.InnerMatchSignature) {
		return z, 0, false
	}
	r, e := wallet.VerifyOwnerFeeExitCurrentRecipientsV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, g.recipient, b.LeaseSHA256, now)
	if e != nil {
		return z, 0, false
	}
	return i, min(i.ExpiresUnix, r.ExpiryUnix()), true
}

func (g *standardFreshFeeExit) submit(ctx context.Context, r wallet.AtomicFeeV5ExitRequest) (*standardFreshFeeExitPending, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || g.client == nil || g.send == nil || r.Symbol != g.binding.scope.Symbol {
		return nil, errV2LaneAuthority
	}
	q, e := wallet.OwnAtomicFeeV5ExitRequest(r)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		return verifiedFreshFeeExitPendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
	}
	i, expiry, ok := g.verifyFinal(q, time.Now().Unix())
	if !ok {
		return nil, errV2LaneAuthority
	}
	signer := g.recipient
	if i.Kind == "CANCEL" {
		signer = wallet.OwnerFeeSignerPinV1{}
	}
	bounded, stop := context.WithTimeout(ctx, 12*time.Second)
	defer stop()
	checked, finish := context.WithDeadline(bounded, time.Unix(expiry, 0))
	defer finish()
	var first []byte
	var current [2]wallet.NativePlanVerifiedPrestateV1
	for j := 0; j < 2; j++ {
		readCtx, end := context.WithTimeout(checked, 5*time.Second)
		raw, e := g.binding.read(readCtx)
		expired := readCtx.Err() != nil
		end()
		if e != nil || expired || len(raw) == 0 || len(raw) > 4<<20 {
			return nil, errV2LaneAuthority
		}
		raw = bytes.Clone(raw)
		v, e := wallet.VerifyNativeFeeCumulativePrestateV1(g.binding.pin, raw, q.CheckpointManifest, q.CheckpointSignature, time.Now().Unix())
		if e != nil {
			return nil, errV2LaneAuthority
		}
		exp, e := wallet.VerifyOwnerFeeExitAgainstCumulativePrestateV5(v, q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, signer, time.Now().Unix())
		if e != nil || exp != expiry {
			return nil, errV2LaneAuthority
		}
		current[j] = v
		rows, ok := v.CurrentBook(time.Now().Unix())
		if !ok {
			return nil, errV2LaneAuthority
		}
		book, e := restoreVerifiedStandardV3Book(i.Symbol, rows)
		if e != nil {
			return nil, errV2LaneAuthority
		}
		book.Stop()
		if checked.Err() != nil {
			return nil, errV2LaneAuthority
		}
		if j == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			return nil, errV2LaneAuthority
		}
	}
	if _, exp, ok := g.verifyFinal(q, time.Now().Unix()); !ok || exp != expiry || checked.Err() != nil || time.Now().Unix() >= expiry {
		return nil, errV2LaneAuthority
	}
	pins := wallet.StockAttemptPinsV1{Owners: g.pins.Owners, Policy: g.pins.Policy, Clearing: g.pins.Clearing, Match: g.pins.Match}
	if e = g.client.ClaimStockExit(g.lease, q, pins, current); e != nil {
		g.used = true
		g.pending = &standardFreshFeeExitPending{plan: bytes.Clone(q.Plan), digest: standardV2PreflightDigest(q.Plan)}
		g.client.DiscardStockAttemptPermit(g.pending.digest)
		return verifiedFreshFeeExitPendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
	}
	defer g.client.DiscardStockAttemptPermit(standardV2PreflightDigest(q.Plan))
	g.used = true
	g.pending = &standardFreshFeeExitPending{plan: bytes.Clone(q.Plan), digest: standardV2PreflightDigest(q.Plan)}
	if held := verifiedFreshFeeExitPendingIdentity(g.pending, g.client, q.Plan); held == nil || checked.Err() != nil {
		return held, wallet.ErrUnknown
	}
	sent, _ := g.send(checked, g.lease, q)
	g.pending.submitted = sent
	return verifiedFreshFeeExitPendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
}
func (g *standardFreshFeeExit) recoverCurrent(ctx context.Context, currentCheckpoint, signature []byte) (*standardFeeExitRecoveredMirror, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || g.client == nil || len(currentCheckpoint) == 0 || len(currentCheckpoint) > 8192 || len(signature) != 64 {
		return nil, wallet.ErrUnknown
	}
	currentCheckpoint, signature = bytes.Clone(currentCheckpoint), bytes.Clone(signature)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.used || g.pending == nil {
		return nil, wallet.ErrUnknown
	}
	if verifiedFreshFeeExitPendingIdentity(g.pending, g.client, g.pending.plan) == nil {
		return nil, wallet.ErrUnknown
	}
	observed, e := g.client.ObserveExitOriginal(ctx, g.lease, wallet.AtomicFeeV5ExitObservationRequest{Symbol: g.binding.scope.Symbol, Plan: bytes.Clone(g.pending.plan), CurrentCheckpointManifest: currentCheckpoint, CurrentCheckpointSignature: signature})
	if e != nil || !observed.MatchesOriginalPlan(g.pending.digest) || g.pending.submitted.PlanSHA256() != "" && !observed.MatchesSubmitted(g.pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	p, ev, ok := observed.Evidence()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	scope := g.binding.scope
	scope.Checkpoint = p.CurrentCheckpointRef
	a, e := newStandardFeeExitRecoveryAttempt(standardFeeExitRecoveryBinding{scope: scope, releaseEpoch: g.binding.epoch, lease: g.lease, reader: g.client}, p, g.pending.plan, ev.Manifest, ev.Signature)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	a.durable, e = g.client.StockResolution(g.lease, observed)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	if raw, ok := g.pending.submitted.UnverifiedOriginal(); ok {
		a.provisionalSHA = standardV2PreflightDigest(raw)
	}
	m, e := a.restoreCurrent(ctx)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	return m, nil
}
