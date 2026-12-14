package orderbook

import (
	"testing"

	"github.com/dex/matching-engine/internal/fixedpoint"
)

func TestAffordableBudgetQuantity(t *testing.T) {
	for _, tc := range []struct{ price, want string }{
		{"50000", "0.00198"},
		{"55000", "0.0018"},
		{"45000", "0.0022"},
	} {
		t.Run(tc.price, func(t *testing.T) {
			got := affordableBudgetQuantity(fixedpoint.MustFromString("10"), fixedpoint.MustFromString(tc.price), fixedpoint.MustFromString("0.001"), fixedpoint.MustFromString("0.00001"), 10)
			if got.String() != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
