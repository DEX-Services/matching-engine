package main

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/dex/matching-engine/internal/futuresv2scope"
	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

const (
	v2DryRunHeld           = "V1_HELD"
	v2DryRunCandidate      = "V2_CANDIDATE"
	v2DryRunDrain          = "V2_DRAIN"
	v2DryRunRollbackReview = "V1_ROLLBACK_REVIEW"
	v2DryRunMaxEvidence    = 128
)

var errV2DryRunProof = errors.New("Futures V2 dry-run authority or reconciliation is unproved")

// Pins come from independently approved release provisioning. No key, anchor
// or approval is ever discovered in the signed envelope or process env.
type standardV2DryRunPins struct {
	Symbol, Release, ApprovalRef, AnchorDigest, HeadDigest string
	HeadSequence                                           int64
	Wallet, Publisher, Operator                            ed25519.PublicKey
}
type standardV2DryRunLocks struct {
	V1OrderCount, V1PositionCount, V1LockedRaw, V1UnresolvedEffects                                      int64
	V2OrderCount, V2PositionCount, V2OrderLockedRaw, V2PositionLockedRaw                                 int64
	V2FeeLockedRaw, V2ReserveLockedRaw, V2PendingLiabilityRaw, V2UnresolvedEffects, V2ClearingAdvanceRaw int64
}

func (l standardV2DryRunLocks) nonnegative() bool {
	for _, x := range []int64{l.V1OrderCount, l.V1PositionCount, l.V1LockedRaw, l.V1UnresolvedEffects, l.V2OrderCount, l.V2PositionCount,
		l.V2OrderLockedRaw, l.V2PositionLockedRaw, l.V2FeeLockedRaw, l.V2ReserveLockedRaw, l.V2PendingLiabilityRaw, l.V2UnresolvedEffects, l.V2ClearingAdvanceRaw} {
		if x < 0 {
			return false
		}
	}
	return true
}
func (l standardV2DryRunLocks) drainedV1() bool {
	return l.V1OrderCount == 0 && l.V1PositionCount == 0 && l.V1LockedRaw == 0 && l.V1UnresolvedEffects == 0
}

type standardV2DryRunState struct {
	Version                                               int
	Symbol, Release, ApprovalRef, PreviousDigest, Step    string
	Sequence, ObservedUnix, ExpiresUnix, WriterGeneration int64
	V1Held, NewExposure, WriterEnabled                    bool
	OwnedBookDigest, CustodyDigest                        string
	Locks                                                 standardV2DryRunLocks
	WriterID, WalletCheckpoint, LeaseIdentityDigest       string
	ReconciledPriorCustodyDigest, FinalReconciliationRef  string
	// The independent wallet verifies that the prior receipt prefix is still
	// present byte-for-byte. Increased count requires both the retained old
	// prefix and a new archive digest; a count alone cannot prove retention.
	Receipts, PriorReceipts           int64
	ReceiptDigest, PriorReceiptDigest string
	// Contract-local durable outbox cursor (not an in-memory event counter).
	OutboxCursor, PublishedCursor int64
}
type standardV2DryRunEnvelope struct {
	State                                standardV2DryRunState
	WalletSig, PublisherSig, OperatorSig []byte
}
type standardV2DryRunResult struct {
	Symbol, Release, Step, EvidenceDigest string
	KeepV1Held                            bool
	ReadyForHumanRollbackReview           bool
}

func standardV2DryRunDigest(s standardV2DryRunState) string {
	return standardV2Hash(struct {
		Protocol string
		State    standardV2DryRunState
	}{"bitdx-standard-futures-rollout-dry-run-v1", s})
}
func standardV2DryRunKeySet(p standardV2DryRunPins) bool {
	return len(p.Wallet) == ed25519.PublicKeySize && len(p.Publisher) == ed25519.PublicKeySize && len(p.Operator) == ed25519.PublicKeySize &&
		!bytes.Equal(p.Wallet, p.Publisher) && !bytes.Equal(p.Wallet, p.Operator) && !bytes.Equal(p.Publisher, p.Operator)
}

// Rehearse the entire independently signed chain against a registry that
// already holds the exact contract. Verification never moves a lock, changes
// routing, starts a writer, or removes a V1 hold: even an eligible rollback
// requires a separately approved live action and a new registry generation.
func verifyStandardV2RolloutDryRun(p standardV2DryRunPins, now time.Time, legacy *matching.Registry, chain []standardV2DryRunEnvelope) (standardV2DryRunResult, error) {
	out := standardV2DryRunResult{Symbol: p.Symbol, Release: p.Release, KeepV1Held: true}
	if !futuresv2scope.EligibleContract(p.Symbol) || !v2DispatchID.MatchString(p.Release) || !v2DispatchID.MatchString(p.ApprovalRef) ||
		!validStandardV2Digest(p.AnchorDigest) || !validStandardV2Digest(p.HeadDigest) || !standardV2DryRunKeySet(p) || legacy == nil ||
		!errors.Is(legacy.CheckLegacyBook(p.Symbol, models.Futures), matching.ErrFuturesBookHeld) ||
		len(chain) == 0 || len(chain) > v2DryRunMaxEvidence || int64(len(chain)) != p.HeadSequence {
		return out, errV2DryRunProof
	}
	last := standardV2DryRunState{}
	prevDigest := p.AnchorDigest
	for index, env := range chain {
		s := env.State
		digest := standardV2DryRunDigest(s)
		if s.Version != 1 || s.Symbol != p.Symbol || s.Release != p.Release || s.ApprovalRef != p.ApprovalRef || s.PreviousDigest != prevDigest ||
			s.Sequence != int64(index+1) || !s.V1Held || !s.Locks.nonnegative() || !s.Locks.drainedV1() || s.WriterGeneration < 1 ||
			!validStandardV2Digest(s.OwnedBookDigest) || !validStandardV2Digest(s.CustodyDigest) || !validStandardV2Digest(s.ReceiptDigest) ||
			!v2DispatchID.MatchString(s.WriterID) || !v2DispatchID.MatchString(s.WalletCheckpoint) || !validStandardV2Digest(s.LeaseIdentityDigest) ||
			s.ObservedUnix <= 0 || s.ObservedUnix > now.Unix() || s.ObservedUnix < last.ObservedUnix || s.ExpiresUnix <= s.ObservedUnix ||
			s.ExpiresUnix-s.ObservedUnix > int64(time.Hour.Seconds()) || s.WriterGeneration < last.WriterGeneration ||
			s.Receipts < 0 || s.OutboxCursor < last.OutboxCursor || s.PublishedCursor < last.PublishedCursor || s.PublishedCursor > s.OutboxCursor ||
			!ed25519.Verify(p.Wallet, []byte(digest), env.WalletSig) || !ed25519.Verify(p.Publisher, []byte(digest), env.PublisherSig) ||
			!ed25519.Verify(p.Operator, []byte(digest), env.OperatorSig) {
			return out, errV2DryRunProof
		}
		if index == 0 {
			// This verifier handles a drained initial candidate, not a
			// migration of pre-existing V2 obligations.
			if s.Step != v2DryRunHeld || s.PriorReceipts != 0 || s.PriorReceiptDigest != "" || s.Receipts != 0 ||
				s.Locks != (standardV2DryRunLocks{}) || s.OutboxCursor != 0 {
				return out, errV2DryRunProof
			}
		} else {
			if (s.WriterGeneration == last.WriterGeneration && (s.WriterID != last.WriterID || s.LeaseIdentityDigest != last.LeaseIdentityDigest)) ||
				(s.WriterGeneration > last.WriterGeneration && s.LeaseIdentityDigest == last.LeaseIdentityDigest) ||
				s.PriorReceipts != last.Receipts || s.PriorReceiptDigest != last.ReceiptDigest || s.Receipts < last.Receipts ||
				(s.Receipts == last.Receipts && s.ReceiptDigest != last.ReceiptDigest) ||
				(s.Receipts > last.Receipts && s.ReceiptDigest == last.ReceiptDigest) || !standardV2DryRunTransition(last.Step, s.Step) {
				return out, errV2DryRunProof
			}
		}
		switch s.Step {
		case v2DryRunHeld:
			if s.NewExposure || s.WriterEnabled {
				return out, errV2DryRunProof
			}
		case v2DryRunCandidate:
			if !s.NewExposure || !s.WriterEnabled {
				return out, errV2DryRunProof
			}
		case v2DryRunDrain:
			if s.NewExposure {
				return out, errV2DryRunProof
			}
		case v2DryRunRollbackReview:
			if s.NewExposure || s.WriterEnabled || s.Locks != (standardV2DryRunLocks{}) || s.OutboxCursor != s.PublishedCursor ||
				s.ReconciledPriorCustodyDigest != last.CustodyDigest || !v2DispatchID.MatchString(s.FinalReconciliationRef) {
				return out, errV2DryRunProof
			}
		default:
			return out, errV2DryRunProof
		}
		last, prevDigest = s, digest
	}
	// Archived roots must still authenticate, but only the most recent
	// reconciled evidence is required to be current for this dry-run verdict.
	if prevDigest != p.HeadDigest || now.Unix() >= last.ExpiresUnix || now.Unix()-last.ObservedUnix > 300 {
		return out, errV2DryRunProof
	}
	out.Step, out.EvidenceDigest = last.Step, prevDigest
	out.ReadyForHumanRollbackReview = last.Step == v2DryRunRollbackReview
	return out, nil
}
func standardV2DryRunTransition(from, to string) bool {
	switch from {
	case v2DryRunHeld:
		return to == v2DryRunHeld || to == v2DryRunCandidate || to == v2DryRunDrain
	case v2DryRunCandidate:
		return to == v2DryRunCandidate || to == v2DryRunDrain
	case v2DryRunDrain:
		return to == v2DryRunDrain || to == v2DryRunRollbackReview
	case v2DryRunRollbackReview:
		return to == v2DryRunRollbackReview
	}
	return false
}
