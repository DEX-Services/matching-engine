package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/matching"
	"github.com/dex/matching-engine/internal/models"
)

type dryRunTestKeys struct{ w, p, o ed25519.PrivateKey }

func (k dryRunTestKeys) sign(s standardV2DryRunState) standardV2DryRunEnvelope {
	d := []byte(standardV2DryRunDigest(s))
	return standardV2DryRunEnvelope{s, ed25519.Sign(k.w, d), ed25519.Sign(k.p, d), ed25519.Sign(k.o, d)}
}
func dryRunTestChain(t *testing.T) (standardV2DryRunPins, dryRunTestKeys, []standardV2DryRunEnvelope, time.Time) {
	t.Helper()
	key := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		p, s, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		return p, s
	}
	w, wp := key()
	p, pp := key()
	o, op := key()
	k := dryRunTestKeys{wp, pp, op}
	pins := standardV2DryRunPins{Symbol: "BTC-BI2XUSD", Release: "dry-run-release", ApprovalRef: "dry-run-operator-approval",
		AnchorDigest: strings.Repeat("a", 64), Wallet: w, Publisher: p, Operator: o}
	now := time.Now().Truncate(time.Second)
	s := standardV2DryRunState{Version: 1, Symbol: pins.Symbol, Release: pins.Release, ApprovalRef: pins.ApprovalRef,
		PreviousDigest: pins.AnchorDigest, Step: v2DryRunHeld, Sequence: 1, ObservedUnix: now.Unix() - 10, ExpiresUnix: now.Unix() + 60,
		WriterGeneration: 1, V1Held: true, OwnedBookDigest: strings.Repeat("b", 64), CustodyDigest: strings.Repeat("c", 64),
		ReceiptDigest: strings.Repeat("d", 64), WriterID: "fixture-writer-1", WalletCheckpoint: "fixture-canonical-empty",
		LeaseIdentityDigest: strings.Repeat("e", 64)}
	chain := []standardV2DryRunEnvelope{k.sign(s)}
	next := func(step string) {
		s.PreviousDigest = standardV2DryRunDigest(s)
		s.PriorReceipts, s.PriorReceiptDigest = s.Receipts, s.ReceiptDigest
		s.Sequence++
		s.ObservedUnix++
		s.Step = step
	}
	next(v2DryRunCandidate)
	s.NewExposure, s.WriterEnabled = true, true
	s.Locks.V2OrderCount, s.Locks.V2PositionCount, s.Locks.V2OrderLockedRaw, s.Locks.V2PositionLockedRaw = 1, 2, 7_500_000, 5_000_000
	s.Receipts, s.ReceiptDigest = 3, strings.Repeat("f", 64)
	s.OutboxCursor, s.PublishedCursor = 1, 0
	s.CustodyDigest = strings.Repeat("1", 64)
	chain = append(chain, k.sign(s))
	next(v2DryRunDrain)
	s.NewExposure = false
	s.WriterGeneration++
	s.WriterID, s.LeaseIdentityDigest = "fixture-writer-2", strings.Repeat("2", 64)
	s.WalletCheckpoint = "fixture-canonical-draining"
	s.Locks.V2PendingLiabilityRaw = 11
	s.Locks.V2UnresolvedEffects = 1
	s.Locks.V2ClearingAdvanceRaw = 20
	s.CustodyDigest = strings.Repeat("3", 64)
	chain = append(chain, k.sign(s))
	next(v2DryRunRollbackReview)
	s.WriterEnabled = false
	s.ReconciledPriorCustodyDigest = s.CustodyDigest
	s.FinalReconciliationRef = "fixture-export-and-reconcile"
	s.CustodyDigest = strings.Repeat("4", 64)
	s.WalletCheckpoint = "fixture-canonical-rollback"
	s.Receipts, s.ReceiptDigest = 5, strings.Repeat("5", 64)
	s.OutboxCursor, s.PublishedCursor = 2, 2
	s.Locks = standardV2DryRunLocks{}
	chain = append(chain, k.sign(s))
	pins.HeadDigest, pins.HeadSequence = standardV2DryRunDigest(s), s.Sequence
	return pins, k, chain, now
}

func TestStandardV2DryRunVerifiedCutoverDrainAndRollbackNeverReleasesHold(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", dispatchService)
	p, _, chain, now := dryRunTestChain(t)
	// The fixture saves evidence and reads it back with independent pinned
	// head/keys. No ephemeral matcher's memory can authorize a V1 return.
	raw, e := json.Marshal(chain)
	if e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(t.TempDir(), "rehearsal-evidence.json")
	if e = os.WriteFile(f, raw, 0600); e != nil {
		t.Fatal(e)
	}
	raw, e = os.ReadFile(f)
	if e != nil {
		t.Fatal(e)
	}
	var recovered []standardV2DryRunEnvelope
	if e = json.Unmarshal(raw, &recovered); e != nil {
		t.Fatal(e)
	}
	before := p
	before.HeadSequence = 3
	before.HeadDigest = standardV2DryRunDigest(chain[2].State)
	reg := dispatchRegistry(t)
	out, e := verifyStandardV2RolloutDryRun(before, now, reg, recovered[:3])
	if e != nil || out.ReadyForHumanRollbackReview || !out.KeepV1Held || out.Step != v2DryRunDrain {
		t.Fatalf("pending liability must keep V1 held: %+v %v", out, e)
	}
	// Fresh registry reconstructs the hold independently from the fixture's
	// owner inventory. Even valid rollback evidence cannot remove it.
	after := dispatchRegistry(t)
	out, e = verifyStandardV2RolloutDryRun(p, now, after, recovered)
	if e != nil || !out.ReadyForHumanRollbackReview || !out.KeepV1Held {
		t.Fatalf("fully reconciled candidate not eligible for Human review: %+v %v", out, e)
	}
	dispatch, e := recoverFuturesV2OrderDispatch(t.Context(), after, nil)
	if e != nil {
		t.Fatal(e)
	}
	legacy := 0
	for _, sym := range []string{p.Symbol, "ETH-BI2XUSD", "BI2X-BI2XUSD"} {
		q := dispatchParams("fixture-user", "unchanged-scope")
		q.Set("symbol", sym)
		rec := dispatchHTTP(dispatch, futuresV2Place, q.Encode(), true, &legacy)
		if sym == p.Symbol && rec.Code != 503 {
			t.Fatalf("held exact contract returned %d", rec.Code)
		}
	}
	if legacy != 2 || !errors.Is(after.CheckLegacyBook(p.Symbol, models.Futures), matching.ErrFuturesBookHeld) || len(after.Engines()) != 0 {
		t.Fatal("dry-run changed live routing, held scope or engine inventory")
	}
}

func TestStandardV2DryRunRollbackRejectsUnresolvedOrUnauthenticatedEvidence(t *testing.T) {
	p, k, chain, now := dryRunTestChain(t)
	reg := dispatchRegistry(t)
	for name, mutate := range map[string]func(*standardV2DryRunState){
		"old locks":                      func(s *standardV2DryRunState) { s.Locks.V1LockedRaw = 1 },
		"old positions":                  func(s *standardV2DryRunState) { s.Locks.V1PositionCount = 1 },
		"open order":                     func(s *standardV2DryRunState) { s.Locks.V2OrderCount = 1 },
		"position custody":               func(s *standardV2DryRunState) { s.Locks.V2PositionLockedRaw = 1 },
		"fee lock":                       func(s *standardV2DryRunState) { s.Locks.V2FeeLockedRaw = 1 },
		"reserve lock":                   func(s *standardV2DryRunState) { s.Locks.V2ReserveLockedRaw = 1 },
		"clearing advance":               func(s *standardV2DryRunState) { s.Locks.V2ClearingAdvanceRaw = 1 },
		"pending liability":              func(s *standardV2DryRunState) { s.Locks.V2PendingLiabilityRaw = 1 },
		"ambiguous effect":               func(s *standardV2DryRunState) { s.Locks.V2UnresolvedEffects = 1 },
		"unpublished event":              func(s *standardV2DryRunState) { s.PublishedCursor-- },
		"writer active":                  func(s *standardV2DryRunState) { s.WriterEnabled = true },
		"actor changed":                  func(s *standardV2DryRunState) { s.WriterID = "changed-fixture" },
		"lease reused":                   func(s *standardV2DryRunState) { s.WriterGeneration++ },
		"new exposure":                   func(s *standardV2DryRunState) { s.NewExposure = true },
		"V1 custody bypass":              func(s *standardV2DryRunState) { s.V1Held = false },
		"missing custody reconciliation": func(s *standardV2DryRunState) { s.FinalReconciliationRef = "" },
		"wrong custody history":          func(s *standardV2DryRunState) { s.ReconciledPriorCustodyDigest = strings.Repeat("6", 64) },
		"receipt deletion":               func(s *standardV2DryRunState) { s.Receipts = 2 },
		"receipt history substitution":   func(s *standardV2DryRunState) { s.PriorReceiptDigest = s.ReceiptDigest },
		"expired":                        func(s *standardV2DryRunState) { s.ExpiresUnix = now.Unix() },
		"future evidence":                func(s *standardV2DryRunState) { s.ObservedUnix = now.Unix() + 1 },
		"cross-contract":                 func(s *standardV2DryRunState) { s.Symbol = "ETH-BI2XUSD" },
	} {
		t.Run(name, func(t *testing.T) {
			trial := append([]standardV2DryRunEnvelope(nil), chain...)
			s := trial[3].State
			mutate(&s)
			trial[3] = k.sign(s)
			target := p
			target.HeadDigest = standardV2DryRunDigest(s)
			if got, e := verifyStandardV2RolloutDryRun(target, now, reg, trial); !errors.Is(e, errV2DryRunProof) || !got.KeepV1Held || got.ReadyForHumanRollbackReview {
				t.Fatalf("bad evidence approved: %+v %v", got, e)
			}
		})
	}
	for _, which := range []string{"signature", "duplicate identity", "missing drain", "head rollback", "unheld V1"} {
		t.Run(which, func(t *testing.T) {
			trial := append([]standardV2DryRunEnvelope(nil), chain...)
			target := p
			legacy := reg
			switch which {
			case "signature":
				trial[3].PublisherSig = nil
			case "duplicate identity":
				target.Publisher = target.Wallet
			case "missing drain":
				trial[2] = trial[3]
				trial = trial[:3]
				target.HeadSequence = 3
			case "head rollback":
				trial = trial[:3]
			case "unheld V1":
				legacy = matching.NewRegistry(nil, nil, nil, nil)
				defer legacy.StopAll()
			}
			if got, e := verifyStandardV2RolloutDryRun(target, now, legacy, trial); !errors.Is(e, errV2DryRunProof) || !got.KeepV1Held || got.ReadyForHumanRollbackReview {
				t.Fatalf("bad recovery accepted: %+v %v", got, e)
			}
		})
	}
}
