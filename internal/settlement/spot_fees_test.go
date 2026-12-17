package settlement

import (
	"testing"

	"github.com/dex/matching-engine/internal/discounts"
	"github.com/dex/matching-engine/internal/feeconfig"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/stretchr/testify/require"
)

func TestSpotFeePolicyUsesAccountDiscountAndNeverFallsBack(t *testing.T) {
	f := fixedpoint.MustFromString
	rates := discountedSpotRates(f("0.002"), f("0.004"), func(account string) fixedpoint.Fixed {
		if account == "discounted" {
			return f("0.20")
		}
		return 0
	})
	maker, taker := rates("discounted")
	require.Equal(t, f("0.0016"), maker)
	require.Equal(t, f("0.0032"), taker)
	maker, taker = rates("other")
	require.Equal(t, f("0.002"), maker)
	require.Equal(t, f("0.004"), taker)
	_, err := ReadSpotFeeSnapshot(feeconfig.NewInMemoryRegistry(), discounts.NewInMemoryRegistry())
	require.ErrorIs(t, err, ErrSpotFeesUnavailable)
}
