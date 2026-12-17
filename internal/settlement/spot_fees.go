package settlement

import (
	"errors"

	"github.com/dex/matching-engine/internal/discounts"
	"github.com/dex/matching-engine/internal/feeconfig"
	"github.com/dex/matching-engine/internal/fixedpoint"
)

var ErrSpotFeesUnavailable = errors.New("Spot fee rates are unavailable")

// SpotFeeSnapshot captures one policy for a quote, admission or fill batch.
// A resting order keeps its original reserve, not its original execution fee.
type SpotFeeSnapshot func() (SpotFeeRates, error)
type SpotFeeRates func(account string) (maker, taker fixedpoint.Fixed)

func ReadSpotFeeSnapshot(base *feeconfig.Registry, subscriptions *discounts.Registry) (SpotFeeRates, error) {
	maker, taker, ok := base.SpotRates()
	discount, discountOK := subscriptions.SpotSnapshot()
	if !ok || !discountOK {
		return nil, ErrSpotFeesUnavailable
	}
	return discountedSpotRates(maker, taker, discount), nil
}

func discountedSpotRates(maker, taker fixedpoint.Fixed, discount func(string) fixedpoint.Fixed) SpotFeeRates {
	return func(account string) (fixedpoint.Fixed, fixedpoint.Fixed) {
		one := fixedpoint.FromInt64(1)
		factor := one.Sub(fixedpoint.Max(0, fixedpoint.Min(one, discount(account))))
		return maker.Mul(factor), taker.Mul(factor)
	}
}
