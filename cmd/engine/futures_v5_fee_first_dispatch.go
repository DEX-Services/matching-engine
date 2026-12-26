//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"sync"
	"time"
)

// Only exact cumulative fee current read-role + explicitly configured fee
// executor client, independently pinned owner/maker, policy, preparation,
// recipient and checkpoint roles. No ambient provider, no live registration.
type standardFreshFeeCumulativeOpening struct {
	mu          sync.Mutex
	used        bool
	binding     standardNativePlanReadBinding
	lease       wallet.OwnerFeeRecoveryLeaseV5
	client      *wallet.AtomicFeeV5CumulativeClient
	final       freshNativeFinalPins
	preparation freshNativeSignerPin
	recipient   wallet.OwnerFeeSignerPinV1
	send        func(context.Context, wallet.OwnerFeeRecoveryLeaseV5, wallet.AtomicFeeV5CurrentOpenRequest) (wallet.AtomicFeeV5SubmittedOriginal, error)
	pending     *standardFreshFeePending
}
type standardFreshFeePending struct {
	plan      []byte
	digest    string
	submitted wallet.AtomicFeeV5SubmittedOriginal
}

func cloneFreshFeePending(p *standardFreshFeePending) *standardFreshFeePending {
	if p == nil {
		return nil
	}
	v := *p
	v.plan = bytes.Clone(p.plan)
	return &v
}

// Verify the retained exact original native attempt before exposing a
// pending identity, even after a local used latch. Invalid/missing journal
// evidence is an unknown hold, never a new send or positive receipt.
func verifiedFreshFeePendingIdentity(p *standardFreshFeePending, c *wallet.AtomicFeeV5CumulativeClient, plan []byte) *standardFreshFeePending {
	if p == nil || c == nil || len(plan) == 0 || !bytes.Equal(p.plan, plan) || p.digest != standardV2PreflightDigest(plan) || !c.MatchesRetainedStockOriginal(plan) {
		return nil
	}
	return cloneFreshFeePending(p)
}
func newStandardFreshFeeCumulativeOpening(b standardNativePlanReadBinding, l wallet.OwnerFeeRecoveryLeaseV5, c *wallet.AtomicFeeV5CumulativeClient, p freshNativeFinalPins, prep freshNativeSignerPin, recipient wallet.OwnerFeeSignerPinV1) (*standardFreshFeeCumulativeOpening, error) {
	if b.pin.Version != 5 || b.pin.Lane != wallet.OwnerFeeLaneV1 || b.read == nil || c == nil || !c.HasStockAttemptJournal() || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || !l.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) || !l.MatchesCommitment(b.pin.LeaseSHA256) || len(recipient.Key) != 32 || len(b.pin.CheckpointSigner) != 32 {
		return nil, errV2LaneAuthority
	}
	b.pin.CheckpointSigner = bytes.Clone(b.pin.CheckpointSigner)
	recipient.Key = bytes.Clone(recipient.Key)
	p, ok := ownFreshFinalPins(p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	prep, ok = ownFreshPreparationSigner(prep, p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	if !c.MatchesFreshAdmissionPins(b.pin, recipient) || !v2DispatchID.MatchString(recipient.Ref) || bytes.Equal(recipient.Key, make([]byte, 32)) || recipient.Ref == prep.Ref || bytes.Equal(recipient.Key, prep.Key) || recipient.Ref == b.pin.CheckpointSignerRef || bytes.Equal(recipient.Key, b.pin.CheckpointSigner) || !p.distinctPreparation(wallet.NativePlanPreparationPinV1{SignerRef: recipient.Ref, Signer: recipient.Key}, nil, nil) {
		return nil, errV2LaneAuthority
	}
	for _, k := range p.Owners {
		if !c.RecoveryDistinctFrom(wallet.OwnerFeeSignerPinV1{Ref: k.Ref, Key: k.Key}) {
			return nil, errV2LaneAuthority
		}
	}
	if !c.RecoveryDistinctFrom(wallet.OwnerFeeSignerPinV1{Ref: p.Policy.Ref, Key: p.Policy.Key}) || !c.RecoveryDistinctFrom(wallet.OwnerFeeSignerPinV1{Ref: prep.Ref, Key: prep.Key}) {
		return nil, errV2LaneAuthority
	}
	return &standardFreshFeeCumulativeOpening{binding: b, lease: l, client: c, final: p, preparation: prep, recipient: recipient, send: c.SubmitOpenOriginal}, nil
}
func (g *standardFreshFeeCumulativeOpening) submit(ctx context.Context, in standardNativePlanPreparationInput, r wallet.AtomicFeeV5CurrentOpenRequest) (*standardFreshFeePending, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || g.client == nil || g.send == nil || r.Symbol != g.binding.scope.Symbol {
		return nil, errV2LaneAuthority
	}
	var ok bool
	in, ok = ownFreshPreparationInput(in)
	if !ok || in.mark != nil || in.observation != nil {
		return nil, errV2LaneAuthority
	}
	q, e := wallet.OwnAtomicFeeV5CurrentOpenRequest(r)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		return verifiedFreshFeePendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
	}
	if in.preparationPin.SignerRef != g.preparation.Ref || !bytes.Equal(in.preparationPin.Signer, g.preparation.Key) || !bytes.Equal(q.CheckpointManifest, in.checkpoint) || !bytes.Equal(q.CheckpointSignature, in.checkpointSignature) {
		return nil, errV2LaneAuthority
	}
	now := time.Now().UTC().Unix()
	proof, e := wallet.VerifyOwnerFeeCurrentRecipientProofV1(q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, g.recipient, g.binding.pin.LeaseSHA256, now)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	p, e := proof.Plan()
	if e != nil {
		return nil, errV2LaneAuthority
	}
	i, e := wallet.DecodeOwnerModePlanV3(p.InnerPlan)
	if e != nil || i.Intent.ReduceOnly || i.ExpiresUnix <= now || len(q.InnerMakers) != len(i.Fills) {
		return nil, errV2LaneAuthority
	}
	mk := make([]freshNativeMakerProof, len(q.InnerMakers))
	for j, x := range q.InnerMakers {
		mk[j] = freshNativeMakerProof{x.EffectID, x.Signature}
	}
	if !verifyFreshFinalOpening(i, p.InnerPlan, q.InnerOwnerSignature, q.InnerPolicySignature, mk, g.final, false) {
		return nil, errV2LaneAuthority
	}
	owners := map[string]wallet.OwnerFeeSignerPinV1{}
	for id, k := range g.final.Owners {
		owners[id] = wallet.OwnerFeeSignerPinV1{Ref: k.Ref, Key: k.Key}
	}
	policy := wallet.OwnerFeeSignerPinV1{Ref: g.final.Policy.Ref, Key: g.final.Policy.Key}
	cp := wallet.OwnerFeeSignerPinV1{Ref: g.binding.pin.CheckpointSignerRef, Key: g.binding.pin.CheckpointSigner}
	fees := wallet.OwnerFeePlanProofV1{PolicySignature: q.OuterPolicySignature, OwnerSignature: q.OuterOwnerSignature, TakerTermsSignature: q.TakerTermsSignature, Makers: q.FeeMakers}
	if !proof.VerifyPlanProof(fees, policy, cp, owners, now) {
		return nil, errV2LaneAuthority
	}
	// These two fresh exact native-specific reads occur after all final proof
	// signatures have been checked. Both plans and recipient heads must match.
	var current [2]wallet.NativePlanVerifiedPrestateV1
	prepared, e := g.binding.prepareMode(ctx, in, true, true, &standardFeeCumulativeFinalProof{q.Plan, q.CurrentRecipientProof, q.CurrentRecipientSignature, g.recipient}, &current)
	now = time.Now().UTC().Unix()
	if e != nil || !bytes.Equal(prepared, q.Plan) || ctx.Err() != nil || i.ExpiresUnix <= now || g.binding.pin.ExpiresUnix <= now || proof.ExpiryUnix() <= now || !proof.VerifyPlanProof(fees, policy, cp, owners, now) {
		return nil, errV2LaneAuthority
	}
	pins := wallet.StockAttemptPinsV1{Owners: owners, Policy: policy, Preparation: wallet.OwnerFeeSignerPinV1{Ref: g.preparation.Ref, Key: g.preparation.Key}}
	if e = g.client.ClaimStockOpen(g.lease, q, pins, wallet.StockAttemptPreparationV1{Grant: in.grant, Signature: in.grantSignature, Pin: in.preparationPin}, current); e != nil {
		g.used = true
		g.pending = &standardFreshFeePending{plan: bytes.Clone(q.Plan), digest: standardV2PreflightDigest(q.Plan)}
		g.client.DiscardStockAttemptPermit(g.pending.digest)
		return verifiedFreshFeePendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
	}
	defer g.client.DiscardStockAttemptPermit(standardV2PreflightDigest(q.Plan))
	g.used = true
	g.pending = &standardFreshFeePending{plan: bytes.Clone(q.Plan), digest: standardV2PreflightDigest(q.Plan)}
	bound, stop := context.WithDeadline(ctx, time.Unix(min(i.ExpiresUnix, g.binding.pin.ExpiresUnix, proof.ExpiryUnix()), 0))
	defer stop()
	if held := verifiedFreshFeePendingIdentity(g.pending, g.client, q.Plan); held == nil || bound.Err() != nil {
		return held, wallet.ErrUnknown
	}
	sent, _ := g.send(bound, g.lease, q)
	g.pending.submitted = sent
	// Even an original response is provisional. Never report successful or
	// no-effect submission here. Original independently signed recovery only.
	return verifiedFreshFeePendingIdentity(g.pending, g.client, q.Plan), wallet.ErrUnknown
}
func (g *standardFreshFeeCumulativeOpening) recoverCurrent(ctx context.Context, currentCheckpoint, signature []byte) (*standardFeeCurrentRecipientRecoveredMirror, error) {
	if g == nil || ctx == nil || ctx.Err() != nil || g.client == nil || len(currentCheckpoint) == 0 || len(currentCheckpoint) > 8192 || len(signature) != ed25519.SignatureSize {
		return nil, wallet.ErrUnknown
	}
	currentCheckpoint, signature = bytes.Clone(currentCheckpoint), bytes.Clone(signature)
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.used || g.pending == nil {
		return nil, wallet.ErrUnknown
	}
	q := wallet.AtomicFeeV5ObservationRequest{Symbol: g.binding.scope.Symbol, Plan: bytes.Clone(g.pending.plan), CurrentCheckpointManifest: currentCheckpoint, CurrentCheckpointSignature: signature}
	if verifiedFreshFeePendingIdentity(g.pending, g.client, g.pending.plan) == nil {
		return nil, wallet.ErrUnknown
	}
	observed, e := g.client.ObserveOpenOriginal(ctx, g.lease, q)
	if e != nil || !observed.MatchesOriginalPlan(g.pending.digest) {
		return nil, wallet.ErrUnknown
	}
	if g.pending.submitted.PlanSHA256() != "" && !observed.MatchesSubmitted(g.pending.submitted) {
		return nil, wallet.ErrUnknown
	}
	p, ev, ok := observed.Evidence()
	if !ok {
		return nil, wallet.ErrUnknown
	}
	scope := g.binding.scope
	scope.Checkpoint = p.CurrentCheckpointRef
	// No old startup checkpoint repin: the actual separately signed current
	// head is the only source, with original plan/receipt and two exact reads.
	a, e := newStandardFeeCumulativeRecoveryAttempt(standardFeeV5RecoveryBinding{scope: scope, releaseEpoch: g.binding.epoch, lease: g.lease, reader: g.client}, p, g.pending.plan, ev.Manifest, ev.Signature)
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
	v, e := a.restoreCurrent(ctx)
	if e != nil {
		return nil, wallet.ErrUnknown
	}
	return v, nil
}
