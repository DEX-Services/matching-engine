package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type approvedPairUnitBridge struct {
	standardPairedTestAuthority
	signed standardV2SignedPairedClose
	calls  int
}

func (a *approvedPairUnitBridge) PrepareApprovedPairedClose(ctx context.Context, c standardV2PairedCloseCandidate, d string, v standardV2SignedPairedClose) (standardV2PreparedExecution, error) {
	a.calls++
	a.signed = v
	return a.PreparePairedClose(ctx, c, d)
}

func syntheticPairedCloseApproval(t *testing.T, pair standardV2ClosePair, now time.Time) (standardV2PairedClosePins, standardV2SignedPairedClose, ed25519.PrivateKey) {
	t.Helper()
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pins := standardV2PairedClosePins{Scope: pair.Scope, ReleaseEpoch: 11, ApprovalRef: "isolated-close-release", FeePolicyRef: "isolated-zero-fee-v1", Key: p}
	a := standardV2PairedCloseApproval{Version: 1, Pair: pair, ReleaseEpoch: pins.ReleaseEpoch, ApprovalRef: pins.ApprovalRef, FeePolicyRef: pins.FeePolicyRef,
		LongConsentRef: "fixture-long-consent", ShortConsentRef: "fixture-short-consent", OrderType: "LIMIT", MarginMode: "ISOLATED", TIF: "GTC",
		Voluntary: true, FullLot: true, ReduceOnly: true, NotBefore: now.Add(-time.Second).Unix(), Expires: now.Add(time.Minute).Unix()}
	return pins, standardV2SignedPairedClose{Approval: a, Signature: ed25519.Sign(k, standardV2PairedCloseApprovalBytes(a))}, k
}

func TestApprovedPairedCloseRejectsEvenSignedUnsupportedOrdersAndAmbiguousScope(t *testing.T) {
	now := time.Now().UTC()
	pair := standardPairedFixture()
	pins, s, k := syntheticPairedCloseApproval(t, pair, now)
	if err := verifyStandardV2PairedCloseApproval(pins, s, now); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*standardV2PairedCloseApproval){
		"market":              func(a *standardV2PairedCloseApproval) { a.OrderType = "MARKET" },
		"cross":               func(a *standardV2PairedCloseApproval) { a.MarginMode = "CROSS" },
		"IOC":                 func(a *standardV2PairedCloseApproval) { a.TIF = "IOC" },
		"partial":             func(a *standardV2PairedCloseApproval) { a.FullLot = false },
		"mixed open":          func(a *standardV2PairedCloseApproval) { a.ReduceOnly = false },
		"involuntary":         func(a *standardV2PairedCloseApproval) { a.Voluntary = false },
		"nonzero fee":         func(a *standardV2PairedCloseApproval) { a.MakerClosingFee = 1 },
		"stale writer":        func(a *standardV2PairedCloseApproval) { a.Pair.Scope.Epoch-- },
		"stale approval":      func(a *standardV2PairedCloseApproval) { a.Expires = now.Unix() },
		"expiry too long":     func(a *standardV2PairedCloseApproval) { a.Expires = now.Add(time.Hour).Unix() },
		"wrong release epoch": func(a *standardV2PairedCloseApproval) { a.ReleaseEpoch++ },
		"wrong fee policy":    func(a *standardV2PairedCloseApproval) { a.FeePolicyRef = "other-fee-policy" },
		"wrong contract":      func(a *standardV2PairedCloseApproval) { a.Pair.Scope.Symbol = "ETH-BI2XUSD" },
		"swapped owner":       func(a *standardV2PairedCloseApproval) { a.Pair.Short.Account = a.Pair.Long.Account },
		"shared consent":      func(a *standardV2PairedCloseApproval) { a.ShortConsentRef = a.LongConsentRef },
		"lot version":         func(a *standardV2PairedCloseApproval) { a.Pair.Long.Version++ },
	} {
		t.Run(name, func(t *testing.T) {
			v := s
			change(&v.Approval)
			v.Signature = ed25519.Sign(k, standardV2PairedCloseApprovalBytes(v.Approval))
			if err := verifyStandardV2PairedCloseApproval(pins, v, now); !errors.Is(err, errV2LaneAuthority) {
				t.Fatal("unsupported signed approval accepted")
			}
		})
	}
	v := s
	v.Approval.Pair.QtyRaw++
	if err := verifyStandardV2PairedCloseApproval(pins, v, now); !errors.Is(err, errV2LaneAuthority) {
		t.Fatal("altered approval reused the original signature")
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pins.Key = other
	if err := verifyStandardV2PairedCloseApproval(pins, s, now); !errors.Is(err, errV2LaneAuthority) {
		t.Fatal("unapproved signer accepted")
	}
}

func TestApprovedNativePairedBookForwardsExactSignedPairAndRequiresAuditedOutbox(t *testing.T) {
	pair := standardPairedFixture()
	pins, s, _ := syntheticPairedCloseApproval(t, pair, time.Now().UTC())
	d, err := recoverFuturesV2OrderDispatch(t.Context(), dispatchRegistry(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	disabled := &standardV2PreparedStartup{dispatch: d}
	if tr, err := disabled.runApprovedPairedClose(t.Context(), pins, s); tr != nil || !errors.Is(err, errV2LaneAuthority) {
		t.Fatal("private close accepted unmounted startup")
	}
	for _, lostProof := range []bool{false, true} {
		a := &approvedPairUnitBridge{standardPairedTestAuthority: standardPairedTestAuthority{fault: lostProof}}
		b := boundStandardV2PairedCloseAuthority{a, s}
		tampered := pair
		tampered.QtyRaw++
		if _, err := b.PreparePairedClose(t.Context(), standardV2PairedCloseCandidate{Pair: tampered}, "ignored"); !errors.Is(err, errV2LaneAuthority) || a.calls != 0 {
			t.Fatal("altered Book pair reached proof issuer")
		}
		p := new(standardV2TestPublisher)
		tr, err := rehearseStandardV2PairedClose(t.Context(), d.legacy, pair, b, a, wallet.Lease{}, p)
		if a.calls != 1 || a.writes != 1 || a.signed.Approval != s.Approval || !ed25519.Verify(pins.Key, standardV2PairedCloseApprovalBytes(a.signed.Approval), a.signed.Signature) {
			t.Fatal("native Book did not forward exact approval once")
		}
		if lostProof {
			if tr != nil || !errors.Is(err, wallet.ErrUnknown) || len(p.trades) != 0 {
				t.Fatal("unproved wallet outbox published a close")
			}
		} else if tr == nil || err != nil || len(p.trades) != 1 {
			t.Fatal("approved native full close failed", err)
		}
	}
}
