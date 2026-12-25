package futuresv2wallet

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"time"
)

// The caller retains exact opaque observation from the fixed client and two
// matching actual native reads. Current authority comes from that client's
// independent current checkpoint/recovery pin, not from the journal.
// Opaque two-read capability. The raw observation cannot be supplied twice
// by a caller to manufacture an actual original query. The engine's
// existing two reads use this fixed client-owned original read method.
type StockAttemptResolutionV1 struct {
	mu            sync.Mutex
	read          func(context.Context) ([]byte, error)
	resolve       func(context.Context, []byte, []byte, string) error
	expected      []byte
	first, second []byte
	expiry        int64
	failed, done  bool
}

func (r *StockAttemptResolutionV1) ReadOriginal(ctx context.Context) ([]byte, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || r.done || r.read == nil || r.second != nil || time.Now().Unix() >= r.expiry {
		return nil, ErrUnknown
	}
	raw, e := r.read(ctx)
	if e != nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > 10<<20 || time.Now().Unix() >= r.expiry {
		r.failed = true
		return nil, ErrUnknown
	}
	raw = bytes.Clone(raw)
	if !bytes.Equal(raw, r.expected) {
		r.failed = true
		return nil, ErrUnknown
	}
	if r.first == nil {
		r.first = raw
	} else if bytes.Equal(raw, r.first) {
		r.second = raw
	} else {
		r.failed = true
		return nil, ErrUnknown
	}
	return bytes.Clone(raw), nil
}
func (r *StockAttemptResolutionV1) Resolve(ctx context.Context, provisional string) error {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnknown
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || r.done || r.resolve == nil || len(r.first) == 0 || len(r.second) == 0 || time.Now().Unix() >= r.expiry {
		return ErrUnknown
	}
	// Neither read can be substituted by caller bytes. A resolved or failed
	// capability is never reused; a new independent observation is needed.
	r.done = true
	return r.resolve(ctx, r.first, r.second, provisional)
}

func (s *StockAttemptJournalV1) resolve(ctx context.Context, kind, planSHA string, p OwnerModeRecoveryPinV3, first, second, expected, manifest, signature []byte, provisional string, verify func(stockAttemptJournalAttemptV1, []byte, []byte, []byte, int64) ([]byte, int64, bool)) error {
	if s == nil || ctx == nil || ctx.Err() != nil || len(first) == 0 || len(first) > 10<<20 || len(second) != len(first) || len(expected) != len(first) || len(manifest) == 0 || len(manifest) > 8192 || len(signature) != 64 {
		return ErrUnknown
	}
	first, second, manifest, signature = bytes.Clone(first), bytes.Clone(second), bytes.Clone(manifest), bytes.Clone(signature)
	if !bytes.Equal(first, second) || !bytes.Equal(first, expected) {
		return ErrUnknown
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.entries[planSHA]
	if !ok || !s.rosterValidV1() || !s.unchangedV1() || s.pending != "" && s.pending != planSHA || a.attempt.Kind != kind || p.ReleaseRef != s.pin.ReleaseRef || p.ReleaseEpoch != s.pin.ReleaseEpoch || p.Symbol != s.pin.Symbol || p.WriterGeneration < a.attempt.WriterGeneration || p.WriterGeneration == a.attempt.WriterGeneration && (p.WriterID != a.attempt.WriterID || p.LeaseSHA256 != a.attempt.LeaseSHA256) || !stockAttemptSameSignerV1(a.attempt.Proof.Pins.Recovery, OwnerFeeSignerPinV1{Ref: p.RecoverySignerRef, Key: p.RecoverySigner}) {
		return ErrUnknown
	}
	// A rotated current checkpoint cannot alias an original participant,
	// preparation or recipient signer. The original checkpoint itself may
	// remain independently provisioned or rotate.
	old := a.attempt.Proof.Pins
	roles := []OwnerFeeSignerPinV1{old.Policy, old.Recovery, old.Recipient, old.Preparation, old.Match}
	for _, k := range old.Owners {
		roles = append(roles, k)
	}
	for _, k := range old.Clearing {
		roles = append(roles, k)
	}
	for _, k := range roles {
		if k.Ref != "" && (k.Ref == p.CheckpointSignerRef || ownerModeDigestV3(k.Key) == p.CheckpointSignerSHA256) {
			return ErrUnknown
		}
	}
	now := time.Now().UTC().Unix()
	if _, _, ok = verifyStockAttemptProofV1(a.attempt.Proof, a.attempt.LeaseSHA256, a.attempt.AuthenticationMillis); !ok {
		return ErrUnknown
	}
	outcome, expiry, ok := verify(a.attempt, first, manifest, signature, now)
	if !ok || ctx.Err() != nil || time.Now().Unix() >= expiry || len(outcome) == 0 || len(outcome) > stockAttemptOutcomeMaxV1 || !validStockAttemptOutcomeV1(a.attempt, outcome) || (provisional != "" && (!ownerModeDigestsV3(provisional) || ownerModeDigestV3(outcome) != provisional)) {
		return ErrUnknown
	}
	if a.outcome != nil {
		if bytes.Equal(a.outcome, outcome) {
			return nil
		}
		return ErrUnknown
	}
	head := nativeAttemptHeadFromRecoveryV1(p)
	if s.pending != planSHA || !nativeAttemptFenceAdvanceV1(s.latestHead, head, true) {
		return ErrUnknown
	}
	if e := s.appendV1(stockAttemptJournalEventV1{Version: 1, PreviousSHA256: s.lastSHA, RosterSHA256: s.roster.identityV1(), ResolutionHead: &head, OriginalPlanSHA256: planSHA, OriginalOutcomeSHA256: ownerModeDigestV3(outcome), OriginalOutcome: outcome, RecoveryManifestSHA256: ownerModeDigestV3(manifest)}); e != nil {
		return e
	}
	s.permit = ""
	if ctx.Err() != nil || time.Now().Unix() >= expiry {
		return ErrUnknown
	}
	return nil
}

func (c *AtomicV3Client) StockResolution(l Lease, v AtomicV3ObservedOriginal) (*StockAttemptResolutionV1, error) {
	if c == nil || c.journal == nil || !c.bound(l) || !c.journal.Matches(NativeStockPlanLaneV1, c.release, c.symbol, c.releaseEpoch) {
		return nil, ErrAuthority
	}
	p, e, ok := v.Evidence()
	if !ok || !l.MatchesCommitment(p.LeaseSHA256) || p.RecoverySignerRef != c.recoveryRef || !bytes.Equal(p.RecoverySigner, c.recoveryKey) || p.CheckpointSignerRef != c.checkpointRef || p.CheckpointSignerSHA256 != ownerModeDigestV3(c.checkpointKey) {
		return nil, ErrUnknown
	}
	kind := "V3_" + v.kind
	if (kind != "V3_OPEN" && kind != "V3_EXIT") || !c.journal.matchesRetainedDigest(kind, v.planSHA) {
		return nil, ErrUnknown
	}
	read := func(ctx context.Context) ([]byte, error) {
		if !c.journal.matchesRetainedDigest(kind, v.planSHA) {
			return nil, ErrUnknown
		}
		if kind == "V3_OPEN" {
			return c.ReadOriginalOwnerMode(ctx, l, v.planSHA)
		}
		return c.ReadOriginalOwnerExit(ctx, l, v.planSHA)
	}
	return &StockAttemptResolutionV1{read: read, expected: bytes.Clone(e.Reader), expiry: min(p.ExpiresUnix, v.expires), resolve: func(ctx context.Context, a, b []byte, prov string) error {
		return c.journal.resolve(ctx, kind, v.planSHA, p, a, b, e.Reader, e.Manifest, e.Signature, prov, func(r stockAttemptJournalAttemptV1, raw, manifest, sig []byte, now int64) ([]byte, int64, bool) {
			if kind == "V3_OPEN" {
				o, err := VerifyOwnerModeRecoveryV3(p, r.Plan, raw, manifest, sig, now)
				if err != nil {
					return nil, 0, false
				}
				x, ok := o.OriginalOutcome()
				exp, good := o.ObservationExpiresUnix()
				return x, exp, ok && good
			}
			o, err := VerifyAtomicV3ExitRecovery(p, r.Plan, raw, manifest, sig, now)
			if err != nil {
				return nil, 0, false
			}
			x, ok := o.OriginalReceipt()
			exp, good := o.ObservationExpiresUnix()
			return x, exp, ok && good
		})
	}}, nil
}
func (c *AtomicFeeV5CumulativeClient) StockResolution(l OwnerFeeRecoveryLeaseV5, v AtomicFeeV5ObservedOriginal) (*StockAttemptResolutionV1, error) {
	if c == nil || c.journal == nil || !c.bound(l) || !c.journal.Matches(OwnerFeeLaneV1, c.release, c.symbol, c.releaseEpoch) {
		return nil, ErrAuthority
	}
	p, e, ok := v.Evidence()
	if !ok || !l.MatchesCommitment(p.LeaseSHA256) || p.RecoverySignerRef != c.recoveryRef || !bytes.Equal(p.RecoverySigner, c.recoveryKey) || p.CheckpointSignerRef != c.checkpointRef || p.CheckpointSignerSHA256 != ownerModeDigestV3(c.checkpointKey) || p.OriginalLeaseSHA256 != c.originalLeaseSHA || !stockAttemptSameSignerV1(p.OriginalRecipientSigner, OwnerFeeSignerPinV1{Ref: c.recipientRef, Key: c.recipientKey}) {
		return nil, ErrUnknown
	}
	if !c.journal.matchesRetainedDigest("V5_OPEN", v.planSHA) {
		return nil, ErrUnknown
	}
	return &StockAttemptResolutionV1{read: func(ctx context.Context) ([]byte, error) {
		if !c.journal.matchesRetainedDigest("V5_OPEN", v.planSHA) {
			return nil, ErrUnknown
		}
		return c.ReadOriginalOwnerFee(ctx, l, v.planSHA)
	}, expected: bytes.Clone(e.Reader), expiry: min(p.ExpiresUnix, v.expires), resolve: func(ctx context.Context, a, b []byte, prov string) error {
		return c.journal.resolve(ctx, "V5_OPEN", v.planSHA, p.OwnerModeRecoveryPinV3, a, b, e.Reader, e.Manifest, e.Signature, prov, func(r stockAttemptJournalAttemptV1, raw, manifest, sig []byte, now int64) ([]byte, int64, bool) {
			if p.OriginalLeaseSHA256 != r.LeaseSHA256 || !stockAttemptSameSignerV1(p.OriginalRecipientSigner, r.Proof.Pins.Recipient) {
				return nil, 0, false
			}
			o, err := VerifyOwnerFeeCurrentRecipientCumulativeRecoveryV5(p, r.Plan, raw, manifest, sig, now)
			if err != nil {
				return nil, 0, false
			}
			var rr ownerFeeRecoveryReadV5
			var w ownerFeeCurrentConservationV5
			var q AtomicFeeV5CurrentOpenRequest
			if json.Unmarshal(raw, &rr) != nil || !ownerModeDecodeV3(r.Proof.Request, &q, 2<<20) {
				return nil, 0, false
			}
			wb, ok := ownerModeRecoveryB64V3(rr.ConservationBytes, 2<<20)
			if !ok || json.Unmarshal(wb, &w) != nil {
				return nil, 0, false
			}
			pr, ok := ownerModeRecoveryB64V3(w.CurrentRecipientProofBytes, 262144)
			if !ok || !bytes.Equal(pr, q.CurrentRecipientProof) {
				return nil, 0, false
			}
			ps, ok := ownerModeRecoveryB64V3(w.CurrentRecipientSignature, 64)
			if !ok || !bytes.Equal(ps, q.CurrentRecipientSignature) {
				return nil, 0, false
			}
			x, ok := o.OriginalOutcome()
			exp, good := o.ObservationExpiresUnix()
			return x, exp, ok && good
		})
	}}, nil
}
func (c *AtomicFeeV5ExitClient) StockResolution(l OwnerFeeRecoveryLeaseV5, v AtomicFeeV5ExitObservedOriginal) (*StockAttemptResolutionV1, error) {
	if c == nil || c.journal == nil || !c.bound(l) || !c.journal.Matches(OwnerFeeLaneV1, c.release, c.symbol, c.releaseEpoch) {
		return nil, ErrAuthority
	}
	p, e, ok := v.Evidence()
	if !ok || !l.MatchesCommitment(p.LeaseSHA256) || p.RecoverySignerRef != c.recoveryRef || !bytes.Equal(p.RecoverySigner, c.recoveryKey) || p.CheckpointSignerRef != c.checkpointRef || p.CheckpointSignerSHA256 != ownerModeDigestV3(c.checkpointKey) {
		return nil, ErrUnknown
	}
	if !c.journal.matchesRetainedDigest("V5_EXIT", v.planSHA) {
		return nil, ErrUnknown
	}
	return &StockAttemptResolutionV1{read: func(ctx context.Context) ([]byte, error) {
		if !c.journal.matchesRetainedDigest("V5_EXIT", v.planSHA) {
			return nil, ErrUnknown
		}
		return c.ReadOriginalOwnerFeeExit(ctx, l, v.planSHA)
	}, expected: bytes.Clone(e.Reader), expiry: min(p.ExpiresUnix, v.expires), resolve: func(ctx context.Context, a, b []byte, prov string) error {
		return c.journal.resolve(ctx, "V5_EXIT", v.planSHA, p.OwnerModeRecoveryPinV3, a, b, e.Reader, e.Manifest, e.Signature, prov, func(r stockAttemptJournalAttemptV1, raw, manifest, sig []byte, now int64) ([]byte, int64, bool) {
			o, err := VerifyOwnerFeeExitRecoveryV5(p, r.Plan, raw, manifest, sig, now)
			if err != nil {
				return nil, 0, false
			}
			var q AtomicFeeV5ExitRequest
			if !ownerModeDecodeV3(r.Proof.Request, &q, 512<<10) {
				return nil, 0, false
			}
			if len(q.CurrentRecipientProof) > 0 {
				if p.OriginalLeaseSHA256 != r.LeaseSHA256 || !stockAttemptSameSignerV1(p.OriginalRecipientSigner, r.Proof.Pins.Recipient) {
					return nil, 0, false
				}
				var rr ownerFeeExitRecoveryReadV5
				var w feeExitConservationV5
				if json.Unmarshal(raw, &rr) != nil {
					return nil, 0, false
				}
				wb, ok := ownerModeRecoveryB64V3(rr.ConservationBytes, 262144)
				if !ok || json.Unmarshal(wb, &w) != nil || w.CurrentRecipientProofBytes == nil || w.CurrentRecipientSignature == nil {
					return nil, 0, false
				}
				pr, ok := ownerModeRecoveryB64V3(*w.CurrentRecipientProofBytes, 262144)
				if !ok || !bytes.Equal(pr, q.CurrentRecipientProof) {
					return nil, 0, false
				}
				ps, ok := ownerModeRecoveryB64V3(*w.CurrentRecipientSignature, 64)
				if !ok || !bytes.Equal(ps, q.CurrentRecipientSignature) {
					return nil, 0, false
				}
			} else if p.OriginalLeaseSHA256 != "" || p.OriginalRecipientSigner.Ref != "" || r.Proof.Pins.Recipient.Ref != "" {
				return nil, 0, false
			}
			x, ok := o.OriginalReceipt()
			exp, good := o.ObservationExpiresUnix()
			return x, exp, ok && good
		})
	}}, nil
}
