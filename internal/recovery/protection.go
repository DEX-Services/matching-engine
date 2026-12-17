package recovery

import (
	"fmt"
	"strings"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/risk"
	"github.com/dex/matching-engine/internal/settlement"
)

// verifyNativeProtection proves the linkage directly from persisted book
// orders. Unlike legacy attachments, these same two orders are sufficient
// for the book to enforce the linked quantity after restart.
func verifyNativeProtection(orders []*models.Order, positions []settlement.PositionSnapshot) (risk.ReservedKey, fixedpoint.Fixed, error) {
	first := orders[0]
	bad := func(reason string) (risk.ReservedKey, fixedpoint.Fixed, error) {
		return risk.ReservedKey{}, 0, fmt.Errorf("attached group %s: %s", first.GroupID, reason)
	}
	if len(orders) > 2 || (first.Market != models.Futures && first.Market != models.Spot) ||
		(first.Side != models.Buy && first.Side != models.Sell) || !first.RemainingQty().IsPositive() {
		return bad("invalid saved protection")
	}
	roles := map[string]bool{}
	for _, o := range orders {
		if !o.ReduceOnly || o.Market != first.Market || o.AccountID != first.AccountID || o.Symbol != first.Symbol ||
			o.Side != first.Side || o.AttachedParentID != first.AttachedParentID ||
			o.RemainingQty() != first.RemainingQty() || o.IsTerminal() {
			return bad("saved protective legs do not agree")
		}
		valid := (o.GroupRole == "TP" && o.Type == models.Limit && o.Price.IsPositive()) ||
			(o.GroupRole == "SL" && o.Type == models.Stop && o.StopPrice.IsPositive() && o.Price.IsZero())
		if !valid || roles[o.GroupRole] {
			return bad("missing or duplicate protective role")
		}
		roles[o.GroupRole] = true
	}

	if first.Market == models.Spot {
		base, _, ok := strings.Cut(first.Symbol, "-")
		if first.Side != models.Sell || !ok || base == "" {
			return bad("cannot prove the Spot base-asset hold")
		}
		return risk.ReservedKey{Account: first.AccountID, Market: first.Market, Asset: base}, first.RemainingQty(), nil
	}
	for _, snap := range positions {
		p := snap.Position
		if !snap.Closed && p.AccountID == first.AccountID && p.Symbol == first.Symbol &&
			p.Side != first.Side && p.Size.IsPositive() {
			for _, o := range orders {
				if o.ReduceOnlyGeneration != p.ReduceOnlyGeneration() {
					return bad("order belongs to an earlier futures position")
				}
			}
			return risk.ReservedKey{}, 0, nil
		}
	}
	return bad("no matching open futures position")
}
