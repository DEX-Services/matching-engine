package risk

import "github.com/dex/matching-engine/internal/fixedpoint"

// SpotWalletAmount truncates to the six decimals stored in user_balances.
// Quantize each component before combining it: independently rounding the
// buyer debit, seller credit and fees can create or lose raw quote units.
func SpotWalletAmount(value fixedpoint.Fixed) fixedpoint.Fixed {
	const quantum = fixedpoint.Scale / 1_000_000
	return value - value%quantum
}
