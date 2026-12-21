package main

import (
	wallet "github.com/dex/matching-engine/internal/futuresv2wallet"
	"github.com/dex/matching-engine/internal/models"
)

// The in-process scope is fenced by the current writer generation. Owned
// canonical proof bytes instead bind the separately attested release epoch;
// a restart must not silently change the economic release in the payload.
// This is a projection only, not gateway or activation authority.
func standardV2OwnedOpeningWire(scope futuresV2Scope, releaseEpoch int64, t *models.Trade) (wallet.OwnedOpeningCandidate, error) {
	if releaseEpoch < 1 || scope.Epoch < 1 {
		return wallet.OwnedOpeningCandidate{}, errV2LaneAuthority
	}
	proof, e := standardV2ExecutionCandidateFor(scope, t)
	if e != nil {
		return wallet.OwnedOpeningCandidate{}, e
	}
	return standardV2OwnedProofWire(proof, releaseEpoch), nil
}

func standardV2OwnedProofWire(proof standardV2ExecutionCandidate, releaseEpoch int64) wallet.OwnedOpeningCandidate {
	leg := func(s standardV2OrderTerms) wallet.OwnedCandidateLeg {
		return wallet.OwnedCandidateLeg{ID: s.ID, Account: s.Account, ClientID: s.ClientID, Side: string(s.Side),
			PriceRaw: s.PriceRaw, QtyRaw: s.QtyRaw, FillRaw: s.FillRaw, Leverage: int64(s.Leverage)}
	}
	return wallet.OwnedOpeningCandidate{Scope: wallet.OwnedCandidateScope{Symbol: proof.Scope.Symbol, Release: proof.Scope.Release,
		Writer: proof.Scope.Writer, Checkpoint: proof.Scope.Checkpoint, ReleaseEpoch: releaseEpoch, DrainOnly: proof.Scope.DrainOnly},
		TradeID: proof.TradeID, Currency: proof.Currency, Buyer: leg(proof.Buyer), Seller: leg(proof.Seller),
		MakerOrderID: proof.MakerOrderID, TakerOrderID: proof.TakerOrderID, PriceRaw: proof.PriceRaw, QtyRaw: proof.QtyRaw,
		ExecutedAt: proof.ExecutedAt}
}
