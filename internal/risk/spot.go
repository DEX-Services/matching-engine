package risk

import (
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

// SpotHoldForRemaining uses admission terms, never the current quote.
func SpotHoldForRemaining(o *models.Order, qty fixedpoint.Fixed) fixedpoint.Fixed {
	return notionalFor(o, qty, o.SpotHold.Price)
}

// SpotWalletAmount truncates to the six decimals stored in user_balances.
// Quantize each component before combining it: independently rounding the
// buyer debit, seller credit and fees can create or lose raw quote units.
func SpotWalletAmount(value fixedpoint.Fixed) fixedpoint.Fixed {
	const quantum = fixedpoint.Scale / 1_000_000
	return value - value%quantum
}
