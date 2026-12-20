package liquidation

import (
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlement"
)

type feeAwareIsolatedAssessment struct {
	equity, maintenance, estimatedPenalty fixedpoint.Fixed
}

// The fee is an estimate against mark notional, never a debit or a hold.
// Use the inclusive boundary for this candidate; equality leaves no room
// above the required amount. Legacy assessment keeps its original rule.
func (a feeAwareIsolatedAssessment) triggered() bool {
	return a.equity.LessThanOrEqual(a.maintenance.Add(a.estimatedPenalty))
}

func assessFeeAwareIsolated(pos *settlement.Position, mark, maintenanceRate, effectivePenaltyRate fixedpoint.Fixed) (feeAwareIsolatedAssessment, bool) {
	if !validFeeAwareIsolatedInputs(pos, maintenanceRate, effectivePenaltyRate) || !mark.IsPositive() {
		return feeAwareIsolatedAssessment{}, false
	}
	notional := pos.Size.Mul(mark)
	if !notional.IsPositive() {
		return feeAwareIsolatedAssessment{}, false
	}
	return feeAwareIsolatedAssessment{
		equity:           pos.Margin.Add(pos.PnL(mark)),
		maintenance:      notional.Mul(maintenanceRate),
		estimatedPenalty: notional.Mul(effectivePenaltyRate),
	}, true
}

func validFeeAwareIsolatedInputs(pos *settlement.Position, maintenanceRate, effectivePenaltyRate fixedpoint.Fixed) bool {
	one := fixedpoint.FromInt64(1)
	return pos != nil && pos.MarginMode == models.MarginIsolated &&
		(pos.Side == models.Buy || pos.Side == models.Sell) &&
		pos.Size.IsPositive() && pos.EntryPrice.IsPositive() && !pos.Margin.IsNegative() &&
		maintenanceRate.IsPositive() && maintenanceRate.LessThan(one) &&
		!effectivePenaltyRate.IsNegative() && effectivePenaltyRate.LessThan(one.Sub(maintenanceRate))
}

// feeAwareIsolatedTrigger is the indicative, un-ticked equality price for
// an isolated position with these terms, not an expected execution price.
// Actual assessment uses mark and actual position equity. Order admission
// cannot treat this estimate as an approved wallet balance or leverage cap.
func feeAwareIsolatedTrigger(pos *settlement.Position, maintenanceRate, effectivePenaltyRate fixedpoint.Fixed) (fixedpoint.Fixed, bool) {
	if !validFeeAwareIsolatedInputs(pos, maintenanceRate, effectivePenaltyRate) {
		return 0, false
	}
	one := fixedpoint.FromInt64(1)
	requirement := maintenanceRate.Add(effectivePenaltyRate)
	marginPerUnit := pos.Margin.Div(pos.Size)
	if pos.Side == models.Sell {
		return pos.EntryPrice.Add(marginPerUnit).Div(one.Add(requirement)), true
	}
	numerator := pos.EntryPrice.Sub(marginPerUnit)
	if !numerator.IsPositive() {
		// No positive trigger under these isolated assumptions.
		return 0, true
	}
	return numerator.Div(one.Sub(requirement)), true
}
