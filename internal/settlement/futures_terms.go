package settlement

import (
	"fmt"
	"strings"

	"github.com/dex/matching-engine/internal/models"
)

// EffectiveMarginMode gives legacy positions without an explicit mode
// the same isolated default used on their settlement path.
func (p *Position) EffectiveMarginMode() string { return effectiveMarginMode(p.MarginMode) }

func sameOpeningTerms(pos *Position, mode string, leverage int) bool {
	return pos.EffectiveMarginMode() == effectiveMarginMode(mode) &&
		effectiveLeverage(pos.Leverage) == effectiveLeverage(leverage)
}

// ResolveOpeningTerms binds a regular order's terms before reservation.
// Omitted settings inherit from a same-side position; explicit conflicting
// settings are refused. A reversal's new side is a new position and may
// use the separately selected terms for that side.
func (f *FuturesSettlement) ResolveOpeningTerms(o *models.Order) error {
	if !o.ReduceOnly && f.LiquidationHeld(o.AccountID, o.Symbol) {
		return fmt.Errorf("futures liquidation is pending; use reduce-only to close existing exposure")
	}
	mode := strings.ToUpper(strings.TrimSpace(o.MarginMode))
	if mode != "" && mode != models.MarginCross && mode != models.MarginIsolated {
		return fmt.Errorf("futures margin mode must be CROSS or ISOLATED")
	}
	if o.Leverage < 0 {
		return fmt.Errorf("futures leverage must be positive")
	}
	if p := f.GetPosition(o.AccountID, o.Symbol); p != nil && p.Side == o.Side {
		if mode == "" {
			mode = p.EffectiveMarginMode()
		}
		if o.Leverage == 0 {
			o.Leverage = effectiveLeverage(p.Leverage)
		}
		if !sameOpeningTerms(p, mode, o.Leverage) {
			return fmt.Errorf("open futures position uses %s margin at %dx; use the same settings or close it first",
				p.EffectiveMarginMode(), effectiveLeverage(p.Leverage))
		}
	}
	o.MarginMode = effectiveMarginMode(mode)
	o.Leverage = effectiveLeverage(o.Leverage)
	return nil
}
