//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestNativePriceFetcherAllFuturesConfiguredMarkScopes(t *testing.T) {
	bin := os.Getenv("BITDX_TEST_REDIS_SERVER")
	if bin == "" {
		t.Skip("native private Redis binary required")
	}
	ctx, db, _, done := setupNativeMarkedGap(t, "redis-all-futures-mark-scopes", 0)
	defer done()
	r := isolatedRealRedis(t, ctx, bin)
	if _, err := db.Exec(ctx, syntheticTrustedMarkDDL, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	const issuer, epoch = "synthetic-all-futures", "parity-and-native"
	for _, base := range []string{"BTC", "ETH", "AVAX", "LINK", "SOL", "DOGE", "TAO", "ADA", "XRP", "BI2X"} {
		t.Run(base, func(t *testing.T) {
			c := PriceFetcherMarkConfig{KeyPrefix: "price", Symbol: base + "-BI2XUSD", BaseAsset: base,
				IndexQuote: "USDT", ContractQuote: "BI2XUSD", QuotePolicy: PriceFetcherBI2XUSDUSDTParity,
				Issuer: issuer, Epoch: epoch, MaxAge: priceFetcherMaxAge}
			source := "binance:" + strings.ToLower(base) + "usdt"
			if base == "BI2X" {
				c.KeyPrefix, c.IndexQuote, c.QuotePolicy = "v2mark", "BI2XUSD", PriceFetcherBI2XNativeQuote
				source = "bitdxfeed:BI2X"
			}
			handler, err := NewPriceFetcherMarkPublisher(c, r)
			if err != nil {
				t.Fatal(err)
			}
			_, cfg := syntheticMarkTLS(t, http.HandlerFunc(handler.ServeHTTP))
			cfg.Symbol, cfg.Issuer, cfg.Epoch, cfg.MaxAge = c.Symbol, issuer, epoch, c.MaxAge
			if _, err = db.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal
				(contract,issuer,epoch,reader_role,active) VALUES ($1,$2,$3,SESSION_USER,true)`, c.Symbol, issuer, epoch); err != nil {
				t.Fatal(err)
			}
			feed, err := NewPriceFetcherTrustedMarkFeed(cfg, db)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().Add(-20 * time.Millisecond).UnixMilli()
			put := func(cx context.Context, provider, quote string, ts int64) {
				t.Helper()
				if err := r.Set(cx, c.KeyPrefix+":"+base, priceFetcherFrame(base, provider, quote, "123.00000001", ts), 10*time.Second).Err(); err != nil {
					t.Fatal(err)
				}
			}
			deny := func() {
				t.Helper()
				if m, e := feed.ReadTrustedMark(ctx, c.Symbol); !errors.Is(e, ErrTrustedMarkDenied) || m != (TrustedMark{}) {
					t.Fatalf("unsafe frame accepted: %+v %v", m, e)
				}
			}
			put(ctx, source, "BIUSDB", now)
			deny()
			put(ctx, source, c.IndexQuote, now)
			if m, e := feed.ReadTrustedMark(ctx, c.Symbol); e != nil || m.MarkPrice.String() != "123.00000001" || m.Sequence != now || m.ObservedAt.UnixMilli() != now {
				t.Fatalf("wrong durable mark: %+v %v", m, e)
			}
			deny()
			if base != "BI2X" && base != "TAO" {
				put(ctx, "coinbase:"+strings.ToLower(base)+"-usdt", c.IndexQuote, now+1)
				if m, e := feed.ReadTrustedMark(ctx, c.Symbol); e != nil || m.Sequence != now+1 {
					t.Fatalf("fallback was not accepted: %+v %v", m, e)
				}
			}
			put(ctx, source, c.IndexQuote, now-5000)
			deny()
		})
	}
}
