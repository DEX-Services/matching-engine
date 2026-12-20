package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dex/matching-engine/internal/config"
	"github.com/dex/matching-engine/internal/discounts"
	"github.com/dex/matching-engine/internal/feeconfig"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/stretchr/testify/require"
)

func TestConfiguredFuturesQuotePreservesUnitsAndDiscounts(t *testing.T) {
	fp := fixedpoint.MustFromString
	cfg := &config.SymbolConfig{Symbol: "BI2X-BI2XUSD", MaintenanceMarginRate: fp("0.005")}
	quote, ok := configuredFuturesFeeQuote(cfg, fp("0.00015"), fp("0.00045"), fp("0.02"), 0)
	require.True(t, ok)
	require.Equal(t, "0.00045", quote.TakerRate, "0.045 percent is 0.00045 as a fraction")
	require.Equal(t, "0.02", quote.LiquidationRate)
	require.Equal(t, "0.005", quote.MaintenanceMarginRate)
	require.Equal(t, "maintenance-only", quote.IsolatedTriggerPolicy)
	discounted, ok := configuredFuturesFeeQuote(cfg, fp("0.00015"), fp("0.00045"), fp("0.02"), fp("0.5"))
	require.True(t, ok)
	require.Equal(t, "0.000225", discounted.TakerRate)
	require.Equal(t, "0.01", discounted.LiquidationRate)
	cfg.MakerFee = fp("0.001")
	override, ok := configuredFuturesFeeQuote(cfg, fp("0.00015"), fp("0.00045"), fp("0.02"), fp("0.15"))
	require.True(t, ok)
	require.Equal(t, "0.00085", override.MakerRate)
	require.Equal(t, "0", override.TakerRate, "explicit zero on the opposite side of a symbol override is preserved")
	_, ok = configuredFuturesFeeQuote(cfg, 0, 0, fp("0.02"), fp("1.01"))
	require.False(t, ok)
}

func TestFuturesFeeHandlerRequiresServiceAuthenticationAndFreshTerms(t *testing.T) {
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", "unit-test-secret")
	handler := requireEngineServiceAuth(futuresFeesHandler(func(symbol, account string) (futuresFeeQuote, int) {
		require.Equal(t, "BI2X-BI2XUSD", symbol)
		require.Equal(t, "owner-test", account)
		return readFuturesFeeQuote(config.NewInMemoryRegistry(), feeconfig.NewInMemoryRegistry(),
			discounts.NewInMemoryRegistry(), symbol, account)
	}))
	const target = "/futures-fees?symbol=BI2X-BI2XUSD&account=owner-test"
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, target, nil))
	require.Equal(t, http.StatusForbidden, res.Code)
	res = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("X-Engine-Secret", "unit-test-secret")
	handler.ServeHTTP(res, req)
	require.Equal(t, http.StatusServiceUnavailable, res.Code, "unsupported fresh state may not claim zero fees")
	require.Equal(t, "private, no-store", res.Header().Get("Cache-Control"))
}
