package orderbook

import (
	"fmt"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// ReplaceSpotLadder admits only a passive replacement. Preflight against
// all other resting orders before changing the book OR the wallet. Once
// confirmed all remaining steps are local and cannot trigger matching.
func (b *Book) ReplaceSpotLadder(account string, next []*models.Order, confirm func([]*models.Order) error) (removed, accepted []*models.Order, err error) {
	if b.market != models.Spot || account == "" || confirm == nil {
		return nil, nil, fmt.Errorf("invalid Spot ladder")
	}
	var bid, ask fixedpoint.Fixed
	include := func(o *models.Order) {
		if o.IsBuy() {
			bid = fixedpoint.Max(bid, o.Price)
		} else if ask == 0 || o.Price < ask {
			ask = o.Price
		}
	}
	var prior []*models.Order
	for _, o := range b.orderIndex {
		if o.AccountID != account {
			include(o)
			continue
		}
		if !o.IsMarketMaker || o.GroupID != "" || o.ProtectionPlan != nil {
			return nil, nil, fmt.Errorf("cannot replace unrelated Spot order")
		}
		prior = append(prior, o.Copy())
	}
	seen := map[string]bool{}
	for _, o := range next {
		if o == nil || validateOrder(o) != nil || !o.IsMarketMaker || o.AccountID != account || o.Symbol != b.symbol || o.Market != models.Spot || o.Type != models.Limit || o.SpotHold == nil || !o.SpotHold.Remaining.IsPositive() || seen[o.ID] || b.orderIndex[o.ID] != nil || b.stopOrders[o.ID] != nil {
			return nil, nil, fmt.Errorf("invalid reserved Spot quote")
		}
		seen[o.ID] = true
		include(o)
	}
	if ask > 0 && bid >= ask {
		return nil, nil, fmt.Errorf("Spot ladder would cross the book")
	}
	if err := confirm(prior); err != nil {
		return nil, nil, err
	}
	for _, o := range prior {
		cancelled, _ := b.Cancel(o.ID)
		removed = append(removed, cancelled)
	}
	for _, o := range next {
		_, _ = b.restOrder(o)
		accepted = append(accepted, o.Copy())
	}
	return removed, accepted, nil
}
