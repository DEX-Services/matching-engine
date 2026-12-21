package settlement

import (
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
)

func TestCurrentFundingRate_ZeroIndex_ReturnsZero(t *testing.T) {
	rate := CurrentFundingRate(fixedpoint.MustFromString("50000"), fixedpoint.Zero)
	if !rate.IsZero() {
		t.Fatalf("expected zero rate for zero index price, got %s", rate)
	}
}

func TestCurrentFundingRate_MarkAboveIndex_PositiveRate(t *testing.T) {
	// mark 0.2% above index -> raw rate 0.002, under the 0.75% cap so it passes through uncapped.
	mark := fixedpoint.MustFromString("50100")
	index := fixedpoint.MustFromString("50000")
	rate := CurrentFundingRate(mark, index)
	want := fixedpoint.MustFromString("0.002")
	if !rate.Equal(want) {
		t.Fatalf("rate = %s, want %s", rate, want)
	}
}

func TestCurrentFundingRate_MarkBelowIndex_NegativeRate(t *testing.T) {
	mark := fixedpoint.MustFromString("49900")
	index := fixedpoint.MustFromString("50000")
	rate := CurrentFundingRate(mark, index)
	want := fixedpoint.MustFromString("-0.002")
	if !rate.Equal(want) {
		t.Fatalf("rate = %s, want %s", rate, want)
	}
}

func TestCurrentFundingRate_CapsAtPositiveBound(t *testing.T) {
	// mark 5% above index -> raw rate 0.05, must clamp to the 0.75% cap.
	mark := fixedpoint.MustFromString("52500")
	index := fixedpoint.MustFromString("50000")
	rate := CurrentFundingRate(mark, index)
	if !rate.Equal(fundingRateCap) {
		t.Fatalf("rate = %s, want cap %s", rate, fundingRateCap)
	}
}

func TestCurrentFundingRate_CapsAtNegativeBound(t *testing.T) {
	mark := fixedpoint.MustFromString("47500")
	index := fixedpoint.MustFromString("50000")
	rate := CurrentFundingRate(mark, index)
	if !rate.Equal(fundingRateCap.Neg()) {
		t.Fatalf("rate = %s, want cap %s", rate, fundingRateCap.Neg())
	}
}

func TestCurrentFundingRate_MarkEqualsIndex_ZeroRate(t *testing.T) {
	price := fixedpoint.MustFromString("50000")
	rate := CurrentFundingRate(price, price)
	if !rate.IsZero() {
		t.Fatalf("expected zero rate when mark == index, got %s", rate)
	}
}

// This is the exact bug pattern the seed.go fix addresses: before that fix,
// a futures symbol's UnderlyingSymbol pointed at itself, so callers always
// passed the SAME price as both mark and index — this test documents why
// that's indistinguishable from "no funding ever due" and pins the
// zero-drift behavior so a future regression back to that pattern is caught
// here rather than silently in production.
func TestCurrentFundingRate_SamePriceBothSides_AlwaysZero(t *testing.T) {
	for _, p := range []string{"1", "50000", "0.0001", "999999"} {
		price := fixedpoint.MustFromString(p)
		if rate := CurrentFundingRate(price, price); !rate.IsZero() {
			t.Fatalf("price=%s: expected zero rate when mark==index, got %s", p, rate)
		}
	}
}

// The current platform token is the only shipped Futures market with a
// funding interval. An intentionally held market must not create even an
// empty legacy funding effect or retry a pre-existing one.
func TestLegacyFundingCannotEnterHeldFuturesBook(t *testing.T) {
	const symbol = "BI2X-BI2XUSD"
	cfg := config.NewInMemoryRegistry(&config.SymbolConfig{Symbol: symbol, Market: models.Futures, Active: true, FundingIntervalHours: 8})
	f := NewFundingScheduler(nil, nil, cfg, nil, nil) // any attempted posting/mark lookup is an immediate test failure
	f.Ready = func() bool { return true }
	checked := 0
	f.LegacyMarketAllowed = func(s string) bool {
		if s != symbol {
			t.Fatal("funding ownership checked on the wrong market")
		}
		checked++
		return false
	}
	last := map[string]time.Time{}
	f.tick(t.Context(), last)
	if checked != 1 || len(f.pending) != 0 || len(last) != 0 {
		t.Fatal("held market moved the funding schedule")
	}
	p := &pendingFunding{}
	f.pending[symbol] = p
	f.tick(t.Context(), last)
	if checked != 3 || f.pending[symbol] != p || len(last) != 0 {
		t.Fatal("held market replay altered pre-existing funding")
	}
}
