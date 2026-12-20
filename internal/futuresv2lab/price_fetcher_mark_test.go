//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func priceFetcherFixtureConfig() PriceFetcherMarkConfig {
	return PriceFetcherMarkConfig{KeyPrefix: "price", Symbol: "BTC-USDT", BaseAsset: "BTC",
		IndexQuote: "USDT", ContractQuote: "USDT", Issuer: markTestIssuer, Epoch: markTestEpoch, MaxAge: priceFetcherMaxAge}
}

func priceFetcherFrame(asset, source, quote, last string, ms int64) string {
	return fmt.Sprintf(`{"asset":%q,"source":%q,"quote_asset":%q,"last":%s,"change_percent":0,"high_24h":90,"low_24h":80,"quote_volume":0,"timestamp_ms":%d}`, asset, source, quote, last, ms)
}

func TestTrustedMarkPriceFetcherWire(t *testing.T) {
	cfg := priceFetcherFixtureConfig()
	var payload atomic.Value
	var reads atomic.Int32
	p, err := newPriceFetcherMarkPublisher(cfg, func(_ context.Context, key string) (string, error) {
		if key != "price:BTC" {
			return "", errors.New("wrong key")
		}
		reads.Add(1)
		return payload.Load().(string), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	valid := priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "85.12345678", now.UnixMilli())
	assert := func(raw string, allowed bool) {
		t.Helper()
		frame, ok := p.decode(raw, now)
		if ok != allowed {
			t.Fatalf("wire acceptance %v expected %v: %s", ok, allowed, raw)
		}
		if !ok && frame != (priceFetcherTrustedReply{}) {
			t.Fatal("rejected wire returned a mark")
		}
	}
	assert(valid, true)
	assert(priceFetcherFrame("BTC", "coinbase:btc-usdt", "USDT", "85", now.UnixMilli()), true)
	assert(priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "1e-7", now.UnixMilli()), true)
	for _, bad := range []string{
		priceFetcherFrame("ETH", "binance:ethusdt", "USDT", "85", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:ethusdt", "USDT", "85", now.UnixMilli()),
		priceFetcherFrame("BTC", "coinbase:btc-usd", "USD", "85", now.UnixMilli()),
		priceFetcherFrame("BTC", "unknown:btc-usdt", "USDT", "85", now.UnixMilli()),
		priceFetcherFrame("BTC", "spot-local:btc-usdt", "USDT", "85", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "85", now.Add(-4*time.Second).UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "85", now.Add(time.Millisecond).UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "85", 0),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "0", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "1e-9", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "85.123456789", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "1e10000000", now.UnixMilli()),
		priceFetcherFrame("BTC", "binance:btcusdt", "USDT", "\"\"85\"\"", now.UnixMilli()),
		strings.Replace(valid, `"source":`, `"source":"coinbase:btc-usdt","source":`, 1),
		strings.Replace(valid, `"quote_asset":`, `"quote":`, 1),
		valid + "{}",
	} {
		assert(bad, false)
	}
	r := httptest.NewRequest(http.MethodGet, TrustedMarkPath+"?symbol=BTC-USDT", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || reads.Load() != 0 {
		t.Fatal("non-mTLS request accessed Redis")
	}
	_, trust := syntheticMarkTLS(t, p)
	trust.Symbol = cfg.Symbol
	trust.MaxAge = cfg.MaxAge
	f, err := newTrustedMarkFeed(trust, func(context.Context, TrustedMark) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	payload.Store(valid)
	mark, err := f.ReadTrustedMark(context.Background(), cfg.Symbol)
	if err != nil || mark.Sequence != now.UnixMilli() || !mark.ObservedAt.Equal(now) ||
		mark.MarkPrice.String() != "85.12345678" || !mark.ExpiresAt.Equal(now.Add(4*time.Second)) {
		t.Fatalf("mTLS handoff lost original time/precision: %v %v", mark, err)
	}
	payload.Store(strings.Repeat(" ", priceFetcherMaxFrame+1))
	if _, err = f.ReadTrustedMark(context.Background(), cfg.Symbol); !errors.Is(err, ErrTrustedMarkDenied) {
		t.Fatal("oversized Redis response admitted")
	}
	for _, bad := range []PriceFetcherMarkConfig{
		func() PriceFetcherMarkConfig {
			c := cfg
			c.Symbol = "BTC-BI2XUSD"
			c.ContractQuote = "BI2XUSD"
			return c
		}(),
		func() PriceFetcherMarkConfig { c := cfg; c.Symbol = "BTC-BI2XUSD"; return c }(),
		func() PriceFetcherMarkConfig { c := cfg; c.IndexQuote = "USD"; return c }(),
		func() PriceFetcherMarkConfig { c := cfg; c.BaseAsset = "ETH"; return c }(),
		func() PriceFetcherMarkConfig { c := cfg; c.MaxAge = 5 * time.Second; return c }(),
	} {
		if _, err = newPriceFetcherMarkPublisher(bad, p.get); !errors.Is(err, ErrPriceFetcherMarkConfig) {
			t.Fatalf("unsafe scope accepted: %+v", bad)
		}
	}
	unusedSocket := redis.NewClient(&redis.Options{Network: "unix", Addr: "/tmp/no-dial-for-rejected-quote.sock"})
	defer unusedSocket.Close()
	badQuote := cfg
	badQuote.Symbol, badQuote.ContractQuote = "BTC-BI2XUSD", "BI2XUSD"
	if reject, e := NewPriceFetcherMarkPublisher(badQuote, unusedSocket); reject != nil || !errors.Is(e, ErrPriceFetcherMarkConfig) {
		t.Fatal("mismatched quote must return no handler")
	}
	plain := redis.NewClient(&redis.Options{Network: "tcp", Addr: "127.0.0.1:0"})
	defer plain.Close()
	if _, err = NewPriceFetcherMarkPublisher(cfg, plain); !errors.Is(err, ErrPriceFetcherMarkConfig) {
		t.Fatal("unauthenticated TCP Redis accepted")
	}
	trust.MaxAge = 5 * time.Second
	if _, err = NewPriceFetcherTrustedMarkFeed(trust, nil); !errors.Is(err, ErrPriceFetcherMarkConfig) {
		t.Fatal("matching-side adapter extended expiry")
	}
}

func TestTrustedMarkPriceFetcherNativeRedis(t *testing.T) {
	bin := os.Getenv("BITDX_PRICE_FETCHER_TEST_REDIS_BIN")
	dir := os.Getenv("BITDX_V2_WALLET_DIR")
	dsn := os.Getenv("BITDX_V2_WALLET_DSN")
	if dir == "" || dsn == "" {
		dir = os.Getenv("BITDX_TRUSTED_MARK_TEST_DIR")
		dsn = os.Getenv("BITDX_TRUSTED_MARK_TEST_DSN")
	}
	if bin == "" || dir == "" || dsn == "" {
		t.Skip("requires disposable PostgreSQL runner and explicit isolated Redis binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("Redis binary path must be absolute")
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 ||
		(!strings.HasPrefix(filepath.Base(dir), "bitdx-trusted-mark-") && !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-")) {
		t.Fatal("not an isolated native PostgreSQL directory")
	}
	dbConf, err := pgxpool.ParseConfig(dsn)
	if err != nil || dbConf.ConnConfig.Host != dir || len(dbConf.ConnConfig.Fallbacks) != 0 || dbConf.ConnConfig.TLSConfig != nil ||
		(dbConf.ConnConfig.User != "trusted_mark_fixture" && dbConf.ConnConfig.User != "bitdx_wallet_v2") {
		t.Fatal("not an isolated native PostgreSQL login")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.NewWithConfig(ctx, dbConf)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	dbName := "bitdx_price_fetcher_mark_test"
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbName}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+pgx.Identifier{dbName}.Sanitize()+" WITH (FORCE)") }()
	dbConf.ConnConfig.Database = dbName
	db, err := pgxpool.NewWithConfig(ctx, dbConf)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := priceFetcherFixtureConfig()
	if _, err = db.Exec(ctx, syntheticTrustedMarkDDL, pgx.QueryExecModeSimpleProtocol); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal(contract,issuer,epoch,reader_role,active) VALUES($1,$2,$3,SESSION_USER,true)`, cfg.Symbol, cfg.Issuer, cfg.Epoch); err != nil {
		t.Fatal(err)
	}
	cacheDir, err := os.MkdirTemp("/tmp", "bitdx-price-index-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(cacheDir)
	sock := filepath.Join(cacheDir, "redis.sock")
	proc := exec.CommandContext(ctx, bin, "--port", "0", "--unixsocket", sock, "--unixsocketperm", "700", "--save", "", "--appendonly", "no", "--dir", cacheDir, "--logfile", filepath.Join(cacheDir, "redis.log"))
	if err = proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.Process.Kill(); _ = proc.Wait() }()
	writer := redis.NewClient(&redis.Options{Network: "unix", Addr: sock, MaxRetries: -1})
	defer writer.Close()
	for end := time.Now().Add(5 * time.Second); ; {
		_, err = writer.Ping(ctx).Result()
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("disposable Redis not listening")
		}
		time.Sleep(25 * time.Millisecond)
	}
	_, err = writer.Do(ctx, "ACL", "SETUSER", "mark-reader", "on", ">fixture-redis-password", "-@all", "+hello", "+getrange", "~price:BTC").Result()
	if err != nil {
		t.Fatal(err)
	}
	readonly := redis.NewClient(&redis.Options{Network: "unix", Addr: sock, Username: "mark-reader", Password: "fixture-redis-password", MaxRetries: -1, Protocol: 2})
	defer readonly.Close()
	p, err := NewPriceFetcherMarkPublisher(cfg, readonly)
	if err != nil {
		t.Fatal(err)
	}
	_, trust := syntheticMarkTLS(t, p)
	trust.Symbol = cfg.Symbol
	trust.MaxAge = cfg.MaxAge
	makeReader := func() *TrustedMarkFeed {
		t.Helper()
		f, e := NewPriceFetcherTrustedMarkFeed(trust, db)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	f := makeReader()
	put := func(source, quote, value string, ms int64) {
		t.Helper()
		if e := writer.Set(ctx, "price:BTC", priceFetcherFrame("BTC", source, quote, value, ms), 30*time.Second).Err(); e != nil {
			t.Fatal(e)
		}
	}
	check := func(wantPrice string, wantSequence int64) {
		t.Helper()
		got, e := f.ReadTrustedMark(ctx, cfg.Symbol)
		if wantSequence == 0 {
			if got != (TrustedMark{}) || !errors.Is(e, ErrTrustedMarkDenied) {
				t.Fatalf("unexpected mark: %+v %v", got, e)
			}
			return
		}
		if e != nil || got.MarkPrice.String() != wantPrice || got.Sequence != wantSequence ||
			got.ObservedAt.UnixMilli() != wantSequence || !got.ExpiresAt.Equal(got.ObservedAt.Add(cfg.MaxAge)) {
			t.Fatalf("wrong mark %v %v", got, e)
		}
	}
	ms := time.Now().Add(-500 * time.Millisecond).UnixMilli()
	put("binance:btcusdt", "USDT", "85.1", ms)
	check("85.1", ms)
	put("coinbase:btc-usdt", "USDT", "85.2", ms+1)
	check("85.2", ms+1)
	// The next reader simulates an adapter/consumer bounce. A provider change
	// or refreshed key TTL must not permit replay or older timestamps.
	f = makeReader()
	put("binance:btcusdt", "USDT", "85.3", ms+1)
	check("", 0)
	put("binance:btcusdt", "USDT", "85.3", ms)
	check("", 0)
	put("coinbase:btc-usd", "USD", "85.4", ms+2)
	check("", 0)
	put("binance:btcusdt", "USDT", "85.4", time.Now().Add(-5*time.Second).UnixMilli())
	check("", 0)
	put("binance:btcusdt", "USDT", "85.5", ms+3)
	check("85.5", ms+3)
	if err = writer.Del(ctx, "price:BTC").Err(); err != nil {
		t.Fatal(err)
	}
	check("", 0)
	if err = readonly.Set(ctx, "price:BTC", "anything", time.Second).Err(); err == nil {
		t.Fatal("read transport could publish price")
	}
	if err = proc.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	check("", 0)
}
