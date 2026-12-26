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

// Actual independently pinned final owner/maker/policy roles, supplied
// only by protected registration. Public keys do not themselves establish
// independent organizational custody or native admission.
type freshNativeSignerPin struct {
	Ref string
	Key ed25519.PublicKey
}
type freshNativeFinalPins struct {
	Owners map[string]freshNativeSignerPin
	Policy freshNativeSignerPin
}

func ownFreshFinalPins(p freshNativeFinalPins, checkpoint wallet.NativePlanPrestatePinV1) (freshNativeFinalPins, bool) {
	var zero freshNativeFinalPins
	if len(p.Owners) == 0 || len(p.Owners) > 4096 || len(checkpoint.CheckpointSigner) != 32 {
		return zero, false
	}
	refs := map[string]bool{checkpoint.CheckpointSignerRef: true}
	keys := map[string]bool{string(checkpoint.CheckpointSigner): true}
	own := func(pin freshNativeSignerPin) (freshNativeSignerPin, bool) {
		if len(pin.Key) != 32 || !v2DispatchID.MatchString(pin.Ref) {
			return freshNativeSignerPin{}, false
		}
		pin.Key = bytes.Clone(pin.Key)
		if bytes.Equal(pin.Key, make([]byte, 32)) || refs[pin.Ref] || keys[string(pin.Key)] {
			return freshNativeSignerPin{}, false
		}
		refs[pin.Ref] = true
		keys[string(pin.Key)] = true
		return pin, true
	}
	o, ok := own(p.Policy)
	if !ok {
		return zero, false
	}
	out := freshNativeFinalPins{Owners: make(map[string]freshNativeSignerPin, len(p.Owners)), Policy: o}
	for id, k := range p.Owners {
		if !v2DispatchID.MatchString(id) {
			return zero, false
		}
		q, ok := own(k)
		if !ok {
			return zero, false
		}
		out.Owners[id] = q
	}
	return out, true
}
func (final freshNativeFinalPins) distinctPreparation(p wallet.NativePlanPreparationPinV1, mark *wallet.NativePlanPreparationMarkV1, obs *standardBI2XAtomicObservation) bool {
	if len(p.Signer) != 32 || p.SignerRef == final.Policy.Ref || bytes.Equal(p.Signer, final.Policy.Key) {
		return false
	}
	for _, k := range final.Owners {
		if p.SignerRef == k.Ref || bytes.Equal(p.Signer, k.Key) {
			return false
		}
	}
	if mark != nil && obs != nil {
		if obs.pin.MarkSignerRef == final.Policy.Ref || bytes.Equal(obs.pin.MarkSigner, final.Policy.Key) {
			return false
		}
		for _, k := range final.Owners {
			if obs.pin.MarkSignerRef == k.Ref || bytes.Equal(obs.pin.MarkSigner, k.Key) {
				return false
			}
		}
	}
	return true
}

// Independent protected preparation signer is fixed by the first-dispatch
// registration, not chosen by the input carrying the preparation grant.
func ownFreshPreparationSigner(p freshNativeSignerPin, final freshNativeFinalPins, checkpoint wallet.NativePlanPrestatePinV1) (freshNativeSignerPin, bool) {
	if len(p.Key) != 32 || !v2DispatchID.MatchString(p.Ref) {
		return freshNativeSignerPin{}, false
	}
	p.Key = bytes.Clone(p.Key)
	if bytes.Equal(p.Key, make([]byte, 32)) || p.Ref == checkpoint.CheckpointSignerRef || bytes.Equal(p.Key, checkpoint.CheckpointSigner) || !final.distinctPreparation(wallet.NativePlanPreparationPinV1{SignerRef: p.Ref, Signer: p.Key}, nil, nil) {
		return freshNativeSignerPin{}, false
	}
	return p, true
}

type freshNativeMakerProof struct {
	effect    string
	signature []byte
}

func verifyFreshFinalOpening(p wallet.OwnerModePlanV3, raw, owner, policy []byte, m []freshNativeMakerProof, pins freshNativeFinalPins, bi2x bool) bool {
	if p.Intent.ReduceOnly || len(raw) == 0 || len(raw) > 128<<10 || len(owner) != 64 || len(policy) != 64 || len(m) != len(p.Fills) || len(m) > 64 {
		return false
	}
	od, pd, md := "BITDX_FUTURES_V3_OWNER_PLAN_V1\n", "BITDX_FUTURES_V3_POLICY_PLAN_V1\n", "BITDX_FUTURES_V3_MAKER_PLAN_V1\n"
	if bi2x {
		od, pd, md = wallet.BI2XAtomicOwnerDomainV1, wallet.BI2XAtomicPolicyDomainV1, wallet.BI2XAtomicMakerDomainV1
	}
	k, ok := pins.Owners[p.Intent.OwnerID]
	if !ok || !ed25519.Verify(k.Key, append([]byte(od), raw...), owner) || !ed25519.Verify(pins.Policy.Key, append([]byte(pd), raw...), policy) {
		return false
	}
	for j, f := range p.Fills {
		k, ok := pins.Owners[f.MakerOwnerID]
		q := m[j]
		if !ok || q.effect != f.Effect.EffectID || len(q.signature) != 64 || !ed25519.Verify(k.Key, append([]byte(md+f.Effect.EffectID+"\n"+f.MakerOwnerID+"\n"), raw...), q.signature) {
			return false
		}
	}
	return true
}

// A first-dispatch gate belongs to one exact protected current scope.
// Once an authorized native send is attempted, this gate never sends
// again. Independent original read/current recovery is the only way to
// resume with a new verified private lane. This local guard is not a
// substitute for durable native cross-mode identity or restart proof.
type standardFreshNativeOpening struct {
	mu                sync.Mutex
	used              bool
	binding           standardNativePlanReadBinding
	pins              freshNativeFinalPins
	preparationSigner freshNativeSignerPin
	stockLease        wallet.Lease
	bi2xLease         wallet.BI2XAtomicRecoveryLeaseV1
	stock             *wallet.AtomicV3Client
	bi2x              *wallet.AtomicBI2XV4Client
	bi2xJournal       *wallet.BI2XZeroAttemptJournalV4
	// Bound only by concrete protected client constructors in production.
	// The private method-value seam enables no-network synthetic dispatch
	// acknowledgement tests without a listener or fabricated authority.
	stockSend func(context.Context, wallet.Lease, wallet.AtomicV3OpenRequest) (wallet.AtomicV3SubmittedOriginal, error)
	bi2xSend  func(context.Context, wallet.BI2XAtomicRecoveryLeaseV1, wallet.AtomicBI2XV4OpenRequest, wallet.BI2XStandingObservationV1) (wallet.AtomicBI2XV4SubmittedOriginal, error)
	// Observation-only synthetic interruption seam. The concrete journal
	// has already fsynced/latching happened; no proof or send permit can
	// be returned here. Protected constructors always leave it nil.
	afterZeroPending func()

	pending *standardFreshNativePending
}
type standardFreshNativePending struct {
	stockClient     *wallet.AtomicV3Client
	plan            []byte
	digest          string
	stock           wallet.AtomicV3SubmittedOriginal
	bi2x            wallet.AtomicBI2XV4SubmittedOriginal
	version         int
	bi2xJournal     *wallet.BI2XZeroAttemptJournalV4
	bi2xContentsSHA string
}

func newStandardFreshStockOpening(b standardNativePlanReadBinding, l wallet.Lease, c *wallet.AtomicV3Client, p freshNativeFinalPins, prep freshNativeSignerPin) (*standardFreshNativeOpening, error) {
	if b.pin.Version != 3 || b.read == nil || c == nil || !c.HasStockAttemptJournal() || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || !c.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.epoch) || !l.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) || !l.MatchesCommitment(b.pin.LeaseSHA256) {
		return nil, errV2LaneAuthority
	}
	p, ok := ownFreshFinalPins(p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	prep, ok = ownFreshPreparationSigner(prep, p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	return &standardFreshNativeOpening{binding: b, pins: p, preparationSigner: prep, stockLease: l, stock: c, stockSend: c.SubmitOpenOriginal}, nil
}

// The dedicated V4 first-dispatch entry cannot start without an existing
// independently pinned separate V4 file. A cold reopened pending file is
// readback-only, even if the previous process never received a send ACK.
func newStandardFreshBI2XOpening(b standardNativePlanReadBinding, l wallet.BI2XAtomicRecoveryLeaseV1, c *wallet.AtomicBI2XV4Client, p freshNativeFinalPins, prep freshNativeSignerPin, journal *wallet.BI2XZeroAttemptJournalV4) (*standardFreshNativeOpening, error) {
	if b.pin.Version != 4 || b.read == nil || c == nil || journal == nil || !nativePlanPinMatches(b.scope, b.epoch, b.pin) || !c.MatchesBinding(b.scope.Symbol, b.scope.Writer, b.scope.Release, b.epoch) || !l.Matches(b.scope.Symbol, b.scope.Writer, b.scope.Epoch) || !l.MatchesCommitment(b.pin.LeaseSHA256) {
		return nil, errV2LaneAuthority
	}
	p, ok := ownFreshFinalPins(p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	prep, ok = ownFreshPreparationSigner(prep, p, b.pin)
	if !ok {
		return nil, errV2LaneAuthority
	}
	original, _, ok := journal.AuthorityPins()
	if !ok || !c.MatchesZeroAttemptPins(original) || !sameFreshBI2XJournalPins(original, b.pin, p, prep) {
		return nil, errV2LaneAuthority
	}
	plan, digest, contents, known := journal.ReadState()
	if !known {
		return nil, wallet.ErrUnknown
	}
	g := &standardFreshNativeOpening{binding: b, pins: p, preparationSigner: prep, bi2xLease: l, bi2x: c, bi2xJournal: journal, bi2xSend: c.SubmitOpenOriginal}
	if len(plan) > 0 {
		pending, err := newStandardFreshBI2XPendingRecovery(journal)
		if err != nil || pending.digest != digest || pending.bi2xContentsSHA != contents || !bytes.Equal(pending.plan, plan) {
			return nil, wallet.ErrUnknown
		}
		g.used = true
		g.pending = pending
	}
	return g, nil
}

// Cold reconciliation does not require keeping an expired old writer token
// alive or re-signing the original. Reopen the exact independently pinned
// journal with its own retained original public authority; the existing V4
// outcome reader separately verifies its independently admitted current lease
// and checkpoint. This returns no submission capability.
func newStandardFreshBI2XPendingRecovery(j *wallet.BI2XZeroAttemptJournalV4) (*standardFreshNativePending, error) {
	if j == nil {
		return nil, errV2LaneAuthority
	}
	pins, _, ok := j.AuthorityPins()
	plan, digest, contents, known := j.ReadState()
	if !ok || !known || len(plan) == 0 || digest != standardV2PreflightDigest(plan) {
		return nil, wallet.ErrUnknown
	}
	marked, e := wallet.DecodeBI2XAtomicPlanV1(plan)
	if e != nil || marked.Plan.Intent.ReleaseRef != pins.Prestate.ReleaseRef || marked.Plan.Intent.ReleaseEpoch != pins.Prestate.ReleaseEpoch ||
		marked.Plan.Intent.Symbol != pins.Prestate.Symbol || marked.Plan.WriterID != pins.Prestate.WriterID || marked.Plan.WriterGeneration != pins.Prestate.WriterGeneration {
		return nil, wallet.ErrUnknown
	}
	return &standardFreshNativePending{plan: bytes.Clone(plan), digest: digest, version: 4, bi2xJournal: j, bi2xContentsSHA: contents}, nil
}

func sameFreshBI2XJournalPins(p wallet.BI2XZeroAttemptPinsV4, b wallet.NativePlanPrestatePinV1, final freshNativeFinalPins, prep freshNativeSignerPin) bool {
	a, e := json.Marshal(p.Prestate)
	bb, e2 := json.Marshal(b)
	if e != nil || e2 != nil || !bytes.Equal(a, bb) || p.Preparation.Ref != prep.Ref || !bytes.Equal(p.Preparation.Key, prep.Key) || p.Policy.Ref != final.Policy.Ref || !bytes.Equal(p.Policy.Key, final.Policy.Key) || len(p.Owners) != len(final.Owners) {
		return false
	}
	for id, k := range final.Owners {
		v, ok := p.Owners[id]
		if !ok || v.Ref != k.Ref || !bytes.Equal(v.Key, k.Key) {
			return false
		}
	}
	return true
}
func freshOpeningWireBounds(plan, owner, policy, cp, cps []byte, makers int) bool {
	return len(plan) > 0 && len(plan) <= 128<<10 && len(owner) == 64 && len(policy) == 64 && len(cp) > 0 && len(cp) <= 8192 && len(cps) == 64 && makers >= 0 && makers <= 64
}

// Capture bounded caller bytes before approval comparison or native reads.
// The actual private reader observation pointer is deliberately not copied.
func ownFreshPreparationInput(in standardNativePlanPreparationInput) (standardNativePlanPreparationInput, bool) {
	var zero standardNativePlanPreparationInput
	if len(in.checkpoint) == 0 || len(in.checkpoint) > 8192 || len(in.checkpointSignature) != 64 || len(in.grant) == 0 || len(in.grant) > 128<<10 || len(in.grantSignature) != 64 || len(in.preparationPin.Signer) != 32 || len(in.feeTerms.Taker) > 8192 || len(in.feeTerms.Makers) > 64 {
		return zero, false
	}
	for _, mr := range in.feeTerms.Makers {
		if len(mr) > 8192 {
			return zero, false
		}
	}
	in.checkpoint, in.checkpointSignature, in.grant, in.grantSignature = bytes.Clone(in.checkpoint), bytes.Clone(in.checkpointSignature), bytes.Clone(in.grant), bytes.Clone(in.grantSignature)
	in.preparationPin.Signer = bytes.Clone(in.preparationPin.Signer)
	in.feeTerms.Taker = bytes.Clone(in.feeTerms.Taker)
	m := make([][]byte, len(in.feeTerms.Makers))
	for j, x := range in.feeTerms.Makers {
		m[j] = bytes.Clone(x)
	}
	in.feeTerms.Makers = m
	if in.mark != nil {
		if len(in.mark.Signature) != 64 {
			return zero, false
		}
		x := *in.mark
		x.Signature = bytes.Clone(x.Signature)
		in.mark = &x
	}
	return in, true
}
func cloneFreshPending(p *standardFreshNativePending) *standardFreshNativePending {
	if p == nil {
		return nil
	}
	q := *p
	q.plan = bytes.Clone(p.plan)
	return &q
}

// Return a V3 pending identity only for the exact previously retained
// plan and its actual bound kind/client. The existing journal checks its
// immutable file, roster, durable attempt and retained native proof; no
// lookup may recreate, resend, or resolve an unknown attempt.
func verifiedFreshStockPendingIdentity(p *standardFreshNativePending, c *wallet.AtomicV3Client, kind string, plan []byte) *standardFreshNativePending {
	if p == nil || p.version != 3 || p.stockClient != c || c == nil || (kind != "OPEN" && kind != "EXIT") || len(plan) == 0 || !bytes.Equal(p.plan, plan) || p.digest != standardV2PreflightDigest(plan) || !c.MatchesRetainedStockOriginal(kind, plan) {
		return nil
	}
	return cloneFreshPending(p)
}

// A previously latched V4 identity remains exposable only while the
// exact physical retained file still verifies. Unavailable/tampered bytes
// do not clear the latch or create a new send.
func verifiedFreshBI2XPendingIdentity(p *standardFreshNativePending) *standardFreshNativePending {
	if p == nil || p.version != 4 || p.bi2xJournal == nil || len(p.plan) == 0 || p.digest != standardV2PreflightDigest(p.plan) {
		return nil
	}
	plan, digest, contents, known := p.bi2xJournal.ReadState()
	if !known || !bytes.Equal(plan, p.plan) || digest != p.digest || contents != p.bi2xContentsSHA {
		return nil
	}
	return cloneFreshPending(p)
}
func (g *standardFreshNativeOpening) beginAttemptLocked(plan []byte, version int) bool {
	if g.used || len(plan) == 0 {
		return false
	}
	g.used = true
	g.pending = &standardFreshNativePending{plan: bytes.Clone(plan), digest: standardV2PreflightDigest(plan), version: version}
	if version == 3 {
		g.pending.stockClient = g.stock
	}
	return true
}
func (g *standardFreshNativeOpening) submitStock(ctx context.Context, in standardNativePlanPreparationInput, r wallet.AtomicV3OpenRequest) (*standardFreshNativePending, error) {
	var own bool
	in, own = ownFreshPreparationInput(in)
	if !own {
		return nil, errV2LaneAuthority
	}
	if g == nil || g.stock == nil || g.stockSend == nil || ctx == nil || ctx.Err() != nil || r.Symbol != g.binding.scope.Symbol || r.Makers == nil || !freshOpeningWireBounds(r.Plan, r.OwnerSignature, r.PolicySignature, r.CheckpointManifest, r.CheckpointSignature, len(r.Makers)) {
		return nil, errV2LaneAuthority
	}
	for _, x := range r.Makers {
		if len(x.Signature) != 64 || !v2DispatchID.MatchString(x.EffectID) {
			return nil, errV2LaneAuthority
		}
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 256<<10 {
		return nil, errV2LaneAuthority
	}
	var q wallet.AtomicV3OpenRequest
	if json.Unmarshal(raw, &q) != nil {
		return nil, errV2LaneAuthority
	}
	p, e := wallet.DecodeOwnerModePlanV3(q.Plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	maker := make([]freshNativeMakerProof, 0, len(q.Makers))
	for _, x := range q.Makers {
		maker = append(maker, freshNativeMakerProof{x.EffectID, x.Signature})
	}
	if g.preparationSigner.Ref != in.preparationPin.SignerRef || !bytes.Equal(g.preparationSigner.Key, in.preparationPin.Signer) || !g.pins.distinctPreparation(in.preparationPin, nil, nil) || !bytes.Equal(q.CheckpointManifest, in.checkpoint) || !bytes.Equal(q.CheckpointSignature, in.checkpointSignature) || !verifyFreshFinalOpening(p, q.Plan, q.OwnerSignature, q.PolicySignature, maker, g.pins, false) {
		return nil, errV2LaneAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		return verifiedFreshStockPendingIdentity(g.pending, g.stock, "OPEN", q.Plan), wallet.ErrUnknown
	}
	// Actual new plan preparation is repeated AFTER final independent
	// signatures, with two exact current native reads and verified private
	// Book price/FIFO. No original outcome or stale historical mirror.
	var current [2]wallet.NativePlanVerifiedPrestateV1
	prepared, e := g.binding.prepareMode(ctx, in, false, false, nil, &current)
	if e != nil || !bytes.Equal(prepared, q.Plan) || ctx.Err() != nil || p.ExpiresUnix <= time.Now().Unix() {
		return nil, errV2LaneAuthority
	}
	// This call is the single admitted attempt. Even a returned transport
	// error/no receipt is an unresolved plan, never evidence of no effect.
	owners := map[string]wallet.OwnerFeeSignerPinV1{}
	for id, k := range g.pins.Owners {
		owners[id] = wallet.OwnerFeeSignerPinV1{Ref: k.Ref, Key: k.Key}
	}
	pins := wallet.StockAttemptPinsV1{Owners: owners, Policy: wallet.OwnerFeeSignerPinV1{Ref: g.pins.Policy.Ref, Key: g.pins.Policy.Key}, Preparation: wallet.OwnerFeeSignerPinV1{Ref: g.preparationSigner.Ref, Key: g.preparationSigner.Key}}
	if e = g.stock.ClaimStockOpen(g.stockLease, q, pins, wallet.StockAttemptPreparationV1{Grant: in.grant, Signature: in.grantSignature, Pin: in.preparationPin}, current); e != nil {
		g.beginAttemptLocked(q.Plan, 3)
		g.stock.DiscardStockAttemptPermit(standardV2PreflightDigest(q.Plan))
		return verifiedFreshStockPendingIdentity(g.pending, g.stock, "OPEN", q.Plan), wallet.ErrUnknown
	}
	defer g.stock.DiscardStockAttemptPermit(standardV2PreflightDigest(q.Plan))
	if !g.beginAttemptLocked(q.Plan, 3) {
		return verifiedFreshStockPendingIdentity(g.pending, g.stock, "OPEN", q.Plan), wallet.ErrUnknown
	}
	bound, stop := context.WithDeadline(ctx, time.Unix(min(p.ExpiresUnix, g.binding.pin.ExpiresUnix), 0))
	defer stop()
	if held := verifiedFreshStockPendingIdentity(g.pending, g.stock, "OPEN", q.Plan); held == nil || bound.Err() != nil {
		return held, wallet.ErrUnknown
	}
	sent, _ := g.stockSend(bound, g.stockLease, q)
	g.pending.stock = sent
	return verifiedFreshStockPendingIdentity(g.pending, g.stock, "OPEN", q.Plan), wallet.ErrUnknown
}
func (g *standardFreshNativeOpening) submitBI2X(ctx context.Context, in standardNativePlanPreparationInput, r wallet.AtomicBI2XV4OpenRequest) (*standardFreshNativePending, error) {
	var own bool
	in, own = ownFreshPreparationInput(in)
	if !own {
		return nil, errV2LaneAuthority
	}
	if g == nil || g.bi2x == nil || g.bi2xSend == nil || g.bi2xJournal == nil || ctx == nil || ctx.Err() != nil || r.Symbol != "BI2X-BI2XUSD" || r.ReaderLeaseBytes != nil || in.observation == nil || in.mark == nil || r.Makers == nil || !freshOpeningWireBounds(r.Plan, r.OwnerSignature, r.PolicySignature, r.CheckpointManifest, r.CheckpointSignature, len(r.Makers)) {
		return nil, errV2LaneAuthority
	}
	for _, x := range r.Makers {
		if len(x.Signature) != 64 || !v2DispatchID.MatchString(x.EffectID) {
			return nil, errV2LaneAuthority
		}
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > 256<<10 {
		return nil, errV2LaneAuthority
	}
	var q wallet.AtomicBI2XV4OpenRequest
	if json.Unmarshal(raw, &q) != nil {
		return nil, errV2LaneAuthority
	}
	marked, e := wallet.DecodeBI2XAtomicPlanV1(q.Plan)
	if e != nil {
		return nil, errV2LaneAuthority
	}
	p := marked.Plan
	maker := make([]freshNativeMakerProof, 0, len(q.Makers))
	for _, x := range q.Makers {
		maker = append(maker, freshNativeMakerProof{x.EffectID, x.Signature})
	}
	if g.preparationSigner.Ref != in.preparationPin.SignerRef || !bytes.Equal(g.preparationSigner.Key, in.preparationPin.Signer) || g.preparationSigner.Ref == in.observation.pin.MarkSignerRef || bytes.Equal(g.preparationSigner.Key, in.observation.pin.MarkSigner) || !g.pins.distinctPreparation(in.preparationPin, in.mark, in.observation) || !bytes.Equal(q.CheckpointManifest, in.checkpoint) || !bytes.Equal(q.CheckpointSignature, in.checkpointSignature) || !verifyFreshFinalOpening(p, q.Plan, q.OwnerSignature, q.PolicySignature, maker, g.pins, true) {
		return nil, errV2LaneAuthority
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.used {
		if g.pending != nil && g.pending.version == 4 && bytes.Equal(g.pending.plan, q.Plan) && g.pending.digest == standardV2PreflightDigest(q.Plan) {
			return verifiedFreshBI2XPendingIdentity(g.pending), wallet.ErrUnknown
		}
		return nil, wallet.ErrUnknown
	}
	// Native V4 source-image reader refuses persistent V8 enrollment;
	// no V8 source, cached replay, or alternate partition is used here.
	var exactReads [2][]byte
	prepared, e := g.binding.prepareBI2XZeroCapture(ctx, in, &exactReads)
	if e != nil || !bytes.Equal(prepared, q.Plan) || ctx.Err() != nil || p.ExpiresUnix <= time.Now().Unix() {
		return nil, errV2LaneAuthority
	}
	journalPins, pinsDigest, ok := g.bi2xJournal.AuthorityPins()
	if !ok || !g.bi2x.MatchesZeroAttemptPins(journalPins) || !sameFreshBI2XJournalPins(journalPins, g.binding.pin, g.pins, g.preparationSigner) {
		return nil, wallet.ErrUnknown
	}
	lease, sample, e := in.observation.claimMarkedPlan(ctx, marked, func(raw []byte, sample wallet.BI2XStandingObservationV1) error {
		check := q
		check.ReaderLeaseBytes = raw
		if e := g.bi2x.CheckOpenOriginal(ctx, g.bi2xLease, check, sample); e != nil {
			return e
		}
		original, err := json.Marshal(check)
		if err != nil || ctx.Err() != nil {
			return errV2LaneAuthority
		}
		proof := wallet.BI2XZeroAttemptProofV4{OriginalPinsSHA256: pinsDigest, Partition: wallet.BI2XZeroAttemptPartitionV4, AuthenticationMillis: time.Now().UTC().UnixMilli(), Request: original, Preparation: in.grant, PreparationSignature: in.grantSignature, FirstPrestate: exactReads[0], SecondPrestate: exactReads[1], Observation: sample}
		contents, err := g.bi2xJournal.RecordPending(proof)
		if err != nil {
			// A failed/ambiguous physical write must permanently hold this gate;
			// an invalid pre-write proof is not a send or a mark consumption.
			if err == wallet.ErrUnknown {
				g.used = true
			}
			return err
		}
		// The write was fsynced and exact file readback verified. The pending
		// identity remains held even if context expires before mark claim/send.
		if !g.beginAttemptLocked(q.Plan, 4) {
			return wallet.ErrUnknown
		}
		g.pending.bi2xJournal = g.bi2xJournal
		g.pending.bi2xContentsSHA = contents
		if g.afterZeroPending != nil {
			g.afterZeroPending()
		}
		return nil
	})
	if e != nil {
		if g.used {
			return verifiedFreshBI2XPendingIdentity(g.pending), wallet.ErrUnknown
		}
		return nil, e
	}
	q.ReaderLeaseBytes = lease
	if g.pending == nil {
		return nil, wallet.ErrUnknown
	}
	durable, digest, contents, known := g.bi2xJournal.ReadState()
	if !known || !bytes.Equal(durable, q.Plan) || digest != g.pending.digest || contents != g.pending.bi2xContentsSHA {
		return nil, wallet.ErrUnknown
	}
	if ctx.Err() != nil {
		return verifiedFreshBI2XPendingIdentity(g.pending), wallet.ErrUnknown
	}
	expiry := time.Unix(min(p.ExpiresUnix, g.binding.pin.ExpiresUnix), 0)
	if m := time.UnixMilli(marked.Mark.ExpiresMillis); m.Before(expiry) {
		expiry = m
	}
	bound, stop := context.WithDeadline(ctx, expiry)
	defer stop()
	sent, _ := g.bi2xSend(bound, g.bi2xLease, q, sample)
	g.pending.bi2x = sent
	return verifiedFreshBI2XPendingIdentity(g.pending), wallet.ErrUnknown
}

// Independently supplied current POST checkpoint/binding can resolve this
// exact pending original. No old scope, new client ID, fresh mark, or raw
// provisional receipt can replace it. Existing recovery must then perform
// its exact two reads and current private Book readback.
func (p *standardFreshNativePending) recoverStock(ctx context.Context, b *standardV3ProtectedTransport, q wallet.AtomicV3ObservationRequest) (*standardV3RecoveryAttempt, error) {
	if p == nil || b == nil || verifiedFreshStockPendingIdentity(p, p.stockClient, "OPEN", q.Plan) == nil || !p.stockClient.SharesStockAttemptJournal(b.client) {
		return nil, wallet.ErrUnknown
	}
	if p.stock.PlanSHA256() == "" {
		return b.openRecovery(ctx, q, nil)
	}
	return b.openRecovery(ctx, q, &standardV3PendingNativeDecision{kind: "OPEN", plan: bytes.Clone(p.plan), submitted: p.stock, origin: p.stockClient})
}
func (p *standardFreshNativePending) recoverBI2X(ctx context.Context, b *standardBI2XProtectedTransport, q wallet.AtomicBI2XV4ObservationRequest) (*standardBI2XRecoveryAttempt, error) {
	if p == nil || p.version != 4 || b == nil || p.bi2xJournal == nil || len(p.plan) == 0 || !bytes.Equal(p.plan, q.Plan) || p.digest != standardV2PreflightDigest(q.Plan) {
		return nil, wallet.ErrUnknown
	}
	durable, digest, contents, known := p.bi2xJournal.ReadState()
	if !known || !bytes.Equal(durable, p.plan) || digest != p.digest || contents != p.bi2xContentsSHA {
		return nil, wallet.ErrUnknown
	}
	// The exact native V4 original reader refuses persistent V8 enrollment.
	// No positive recovery outcome, absent reply, rotated approval, or
	// unknown error clears the immutable dedicated V4 pending file.
	if p.bi2x.PlanSHA256() == "" {
		return b.openRecovery(ctx, q, nil)
	}
	return b.openRecovery(ctx, q, &standardBI2XPendingNativeOpening{plan: bytes.Clone(p.plan), submitted: p.bi2x})
}
