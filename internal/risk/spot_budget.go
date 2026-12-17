package risk

import (
	"math"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

// SpotBudgetFillCost is shared by order-book planning and settlement. Both the
// notional and fee are truncated independently to exact wallet precision.
func SpotBudgetFillCost(price, qty, rate fixedpoint.Fixed) (notional, fee fixedpoint.Fixed, ok bool) {
	if price <= 0 || qty <= 0 || rate < 0 || SpotWalletAmount(qty) != qty {
		return 0, 0, false
	}
	raw := price.Mul(qty)
	if raw < 0 || raw == math.MaxInt64 {
		return 0, 0, false
	}
	notional = SpotWalletAmount(raw)
	fee = SpotWalletAmount(notional.Mul(rate))
	if fee < 0 || fee > math.MaxInt64-notional {
		return 0, 0, false
	}
	return notional, fee, true
}
