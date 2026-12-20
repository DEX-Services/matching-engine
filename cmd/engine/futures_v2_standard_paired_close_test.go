package main

import (
	"context"
	"errors"
	"testing"

	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
)

type standardPairedTestAuthority struct {
	candidate        standardV2PairedCloseCandidate
	digest           string
	fault            bool
	prepares, writes int
}

func (a *standardPairedTestAuthority) AssertCurrent(context.Context, futuresV2Scope) error {
	return nil
}
func (a *standardPairedTestAuthority) PreparePairedClose(_ context.Context, c standardV2PairedCloseCandidate, d string) (standardV2PreparedExecution, error) {
	a.prepares++
	a.candidate, a.digest = c, d
	return standardV2PreparedExecution{Fence: c.Pair.Scope, CandidateDigest: d, EffectID: c.Pair.effectID(), EvidenceID: "approved-close-proof"}, nil
}
func (a *standardPairedTestAuthority) Execute(_ context.Context, _ wallet.Lease, c wallet.Command) (wallet.Receipt, error) {
	a.writes++
	return wallet.Receipt{EffectID: c.EffectID, EvidenceID: c.EvidenceID, Kind: c.Kind, Symbol: c.Symbol, Status: "applied", Version: 1}, nil
}
func (a *standardPairedTestAuthority) ConfirmPairedClose(_ context.Context, s futuresV2Scope, id string) (standardV2CommittedExecution, error) {
	c := a.candidate
	if a.fault {
		c.TradeID = "different"
	}
	return standardV2CommittedExecution{Fence: s, CandidateDigest: a.digest, EffectID: id, EvidenceID: "approved-close-proof", TradeID: c.TradeID}, nil
}
func standardPairedFixture() standardV2ClosePair {
	return standardV2ClosePair{Scope: standardExecutionScope(), QtyRaw: 100_000_000, LongMaker: true,
		Long:  standardV2CloseLeg{LotID: "fixture-long", Account: "long-account", OrderID: "long-close", Version: 1, LimitRaw: 11_000_000_000},
		Short: standardV2CloseLeg{LotID: "fixture-short", Account: "short-account", OrderID: "short-close", Version: 1, LimitRaw: 11_500_000_000}}
}
func TestStandardV2PairedBookRequiresExactScopeAndForceFailsUnprovedOutbox(t *testing.T) {
	p := standardPairedFixture()
	for title, tweak := range map[string]func(*standardV2ClosePair){
		"BI2X disabled":         func(p *standardV2ClosePair) { p.Scope.Symbol = "BI2X-BI2XUSD" },
		"wrong contract":        func(p *standardV2ClosePair) { p.Scope.Symbol = "ETH-BI2XUSD" },
		"wrong lot version":     func(p *standardV2ClosePair) { p.Long.Version++ },
		"self cross":            func(p *standardV2ClosePair) { p.Short.Account = p.Long.Account },
		"same lot":              func(p *standardV2ClosePair) { p.Short.LotID = p.Long.LotID },
		"stale writer":          func(p *standardV2ClosePair) { p.Scope.Epoch = 0 },
		"draining not approved": func(p *standardV2ClosePair) { p.Scope.DrainOnly = true },
		"noncrossing limits":    func(p *standardV2ClosePair) { p.Long.LimitRaw = p.Short.LimitRaw + 1 },
	} {
		t.Run(title, func(t *testing.T) {
			x := p
			tweak(&x)
			a := new(standardPairedTestAuthority)
			pub := new(standardV2TestPublisher)
			if tr, e := rehearseStandardV2PairedClose(t.Context(), dispatchRegistry(t), x, a, a, wallet.Lease{}, pub); tr != nil || !errors.Is(e, errV2LaneAuthority) || a.prepares != 0 || a.writes != 0 || len(pub.trades) != 0 {
				t.Fatal("invalid full-lot request reached the wallet or native publication")
			}
		})
	}
	a := &standardPairedTestAuthority{fault: true}
	pub := new(standardV2TestPublisher)
	tr, e := rehearseStandardV2PairedClose(t.Context(), dispatchRegistry(t), p, a, a, wallet.Lease{}, pub)
	if tr != nil || !errors.Is(e, wallet.ErrUnknown) || a.prepares != 1 || a.writes != 1 || len(pub.trades) != 0 || pub.refused != 1 {
		t.Fatal("could not hold mirror publication after an already successful wallet effect lacked its exact audited outbox")
	}
}
