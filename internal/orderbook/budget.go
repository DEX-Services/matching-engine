package orderbook

import (
	"math"
	"math/big"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// aggressorCapacity returns how much more the incoming order may fill. A
// budget order is unbounded by quantity here: each fill is limited by the
// unspent budget instead (see matchAggressively).
func aggressorCapacity(o *models.Order) fixedpoint.Fixed {
	if o.Budget.IsPositive() {
		return fixedpoint.Fixed(math.MaxInt64)
	}
	return o.RemainingQty()
}

// budgetCost returns the margin plus opening fee charged for filling qty at
// price. It must mirror settlement exactly (FuturesSettlement.Settle computes
// notional = price*qty, margin = notional/leverage and fee = notional*rate,
// each truncated separately), otherwise a budget fill could cost more than the
// reservation taken for it.
func budgetCost(qty, price, feeRate fixedpoint.Fixed, leverage int) fixedpoint.Fixed {
	notional := price.Mul(qty)
	margin := notional.Div(fixedpoint.FromInt64(int64(leverage)))
	fee := notional.Mul(feeRate)
	return margin.Add(fee)
}

// affordableBudgetQuantity returns the largest quantity, a whole multiple of
// lotSize, whose exact settlement cost (margin + opening fee at feeRate) fits
// within budget at the given price. The closed-form estimate is refined by
// checking the exact cost, so truncation can never make the result overspend.
func affordableBudgetQuantity(budget, price, feeRate, lotSize fixedpoint.Fixed, leverage int) fixedpoint.Fixed {
	if budget <= 0 || price <= 0 || lotSize <= 0 || leverage <= 0 || feeRate < 0 {
		return 0
	}
	// budget >= price * quantity * (1/leverage + feeRate). Calculate
	// using integers so intermediate products cannot overflow.
	scale := big.NewInt(fixedpoint.Scale)
	lev := big.NewInt(int64(leverage))
	numerator := new(big.Int).Mul(big.NewInt(int64(budget)), scale)
	numerator.Mul(numerator, scale)
	numerator.Mul(numerator, lev)
	denominator := new(big.Int).Mul(big.NewInt(int64(price)), new(big.Int).Add(scale, new(big.Int).Mul(big.NewInt(int64(feeRate)), lev)))
	estimate := new(big.Int).Quo(numerator, denominator)
	if !estimate.IsInt64() {
		return 0
	}
	lot := lotSize
	qty := fixedpoint.Fixed(estimate.Int64())
	qty -= qty % lot

	// Truncation in budgetCost only lowers the exact cost, so the estimate can
	// fall a lot or two short of the true maximum. Step up while the next lot
	// still fits (bounded), then step down while the current quantity does not.
	for i := 0; i < 4 && qty <= math.MaxInt64-lot && budgetCost(qty+lot, price, feeRate, leverage) <= budget; i++ {
		qty += lot
	}
	for qty.IsPositive() && budgetCost(qty, price, feeRate, leverage) > budget {
		qty -= lot
	}
	if !qty.IsPositive() {
		return 0
	}
	return qty
}
