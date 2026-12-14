package orderbook

import (
	"math/big"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

// affordableBudgetQuantity returns the largest quantity, rounded down to the
// lot size, whose notional margin and opening fee fit within the budget.
// Rates and values use the engine's fixed-point scale.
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
	quantity := new(big.Int).Quo(numerator, denominator)
	lot := big.NewInt(int64(lotSize))
	quantity.Quo(quantity, lot).Mul(quantity, lot)
	if !quantity.IsInt64() {
		return 0
	}
	return fixedpoint.Fixed(quantity.Int64())
}
