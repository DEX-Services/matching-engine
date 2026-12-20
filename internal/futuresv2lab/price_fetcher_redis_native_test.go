//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
)

// A genuine Redis process is optional for the native regression, never a
// service address from the checkout or a production endpoint.
func isolatedRealRedis(t *testing.T, ctx context.Context, executable string) *redis.Client {
	t.Helper()
	if executable == "" {
		t.Skip("set BITDX_TEST_REDIS_SERVER to a local Redis executable")
	}
	if !filepath.IsAbs(executable) || filepath.Base(executable) != "redis-server" {
		t.Fatal("explicit absolute Redis executable is required")
	}
	st, e := os.Stat(executable)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		t.Fatal("Redis executable unavailable")
	}
	work, e := os.MkdirTemp("/tmp", "bitdx-red-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(work) })
	sock := filepath.Join(work, "r.sock")
	cmd := exec.CommandContext(ctx, executable, "--port", "0", "--unixsocket", sock, "--unixsocketperm", "700",
		"--save", "", "--appendonly", "no", "--daemonize", "no", "--dir", work, "--protected-mode", "yes",
		"--logfile", filepath.Join(work, "redis.log"))
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + work}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	wait := make(chan error, 1)
	go func() { wait <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-wait:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-wait
		}
	})
	c := redis.NewClient(&redis.Options{Network: "unix", Addr: sock, DialTimeout: 250 * time.Millisecond, ReadTimeout: 500 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = c.Close() })
	till := time.After(4 * time.Second)
	for {
		if e = c.Ping(ctx).Err(); e == nil {
			return c
		}
		select {
		case <-till:
			t.Fatalf("private Unix-socket Redis not ready: %v", e)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func TestNativePriceFetcherRedisMarkAndWalletQuoteBoundary(t *testing.T) {
	bin := os.Getenv("BITDX_TEST_REDIS_SERVER")
	if bin == "" {
		t.Skip("optional native Redis executable is required")
	}
	ctx, db, wallet, done := setupNativeMarkedGap(t, "redis-admission", 0)
	defer done()
	r := isolatedRealRedis(t, ctx, bin)
	const serviceSymbol = "BTC-USDT"
	const issuer = "synthetic-price-fetcher-redis"
	const epoch = "native-index-1"
	pc := PriceFetcherMarkConfig{KeyPrefix: "price", Symbol: serviceSymbol, BaseAsset: "BTC", IndexQuote: "USDT", ContractQuote: "USDT",
		Issuer: issuer, Epoch: epoch, MaxAge: 4 * time.Second}
	wrong := pc
	wrong.Symbol, wrong.ContractQuote = "BTC-BI2XUSD", "BI2XUSD"
	if bad, e := NewPriceFetcherMarkPublisher(wrong, r); e == nil || bad != nil {
		t.Fatal("unapproved USDT → BI2XUSD quote alias accepted")
	}
	h, e := NewPriceFetcherMarkPublisher(pc, r)
	if e != nil {
		t.Fatal(e)
	}
	_, cfg := syntheticMarkTLS(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.TLS == nil || len(q.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		h.ServeHTTP(w, q)
	}))
	cfg.Symbol, cfg.Issuer, cfg.Epoch, cfg.MaxAge = serviceSymbol, issuer, epoch, 4*time.Second
	if _, e = db.Exec(ctx, syntheticTrustedMarkDDL, pgx.QueryExecModeSimpleProtocol); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal(contract,issuer,epoch,reader_role,active)
 VALUES($1,$2,$3,SESSION_USER,true)`, serviceSymbol, issuer, epoch); e != nil {
		t.Fatal(e)
	}
	feed, e := NewPriceFetcherTrustedMarkFeed(cfg, db)
	if e != nil {
		t.Fatal(e)
	}
	set := func(source, asset, quote string, price any, ms int64) {
		t.Helper()
		raw, e := json.Marshal(map[string]any{"asset": asset, "source": source, "quote_asset": quote, "last": price,
			"change_percent": 0, "high_24h": 116, "low_24h": 79, "quote_volume": 1, "timestamp_ms": ms})
		if e != nil {
			t.Fatal(e)
		}
		if e = r.Set(ctx, "price:BTC", raw, 15*time.Second).Err(); e != nil {
			t.Fatal(e)
		}
	}
	checking := time.Now().Add(-25 * time.Millisecond).UnixMilli()
	set("binance:btcusdt", "BTC", "USDT", 85, checking)
	v, e := feed.ReadTrustedMark(ctx, serviceSymbol)
	if e != nil || v.MarkPrice != fixedpoint.FromInt64(85) || v.Sequence != checking || v.ObservedAt.UnixMilli() != checking {
		t.Fatalf("actual Redis Binance-selected frame did not enter the durable journal: %+v %v", v, e)
	}
	deny := func(label string, last int64) {
		t.Helper()
		if got, e := feed.ReadTrustedMark(ctx, serviceSymbol); e == nil || got != (TrustedMark{}) {
			t.Fatalf("%s advanced mark admission: %+v %v", label, got, e)
		}
		var seq int64
		if e = db.QueryRow(ctx, `SELECT last_sequence FROM public.futures_v2_trusted_mark_journal WHERE contract=$1`, serviceSymbol).Scan(&seq); e != nil || seq != last {
			t.Fatalf("%s moved its PG cursor: %d %v", label, seq, e)
		}
	}
	set("coinbase:btc-usdt", "BTC", "USDT", 86, checking)
	deny("same-time source reset", checking)
	set("binance:btcusdt", "BTC", "USDT", 81, checking-1)
	deny("timestamp rollback", checking)
	set("coinbase:btc-usdt", "BTC", "USDT", 84, checking-4500)
	deny("expired provider frame", checking)
	set("coinbase:btc-usd", "BTC", "USD", 83, checking+1)
	deny("different settlement quote", checking)
	set("coinbase:btc-usdt", "BTC", "USDT", "not-a-number", checking+2)
	deny("malformed price", checking)
	if e = r.Set(ctx, "price:BTC", `{"asset":"BTC","last":`, 15*time.Second).Err(); e != nil {
		t.Fatal(e)
	}
	deny("broken payload", checking)
	fallback := time.Now().Add(-5 * time.Millisecond).UnixMilli()
	if fallback <= checking {
		fallback = checking + 1
	}
	set("coinbase:btc-usdt", "BTC", "USDT", 85.25, fallback)
	v, e = feed.ReadTrustedMark(ctx, serviceSymbol)
	if e != nil || v.MarkPrice != fixedpoint.MustFromString("85.25") || v.Sequence != fallback || v.ObservedAt.UnixMilli() != fallback {
		t.Fatalf("new valid Coinbase-selected observation was not accepted: %+v %v", v, e)
	}
	// The real tagged wallet fixture is BI2XUSD. Its genuine opposite
	// resting reducer must not use an authenticated BTC-USDT index unless
	// an explicit approved conversion (not part of this work) is provided.
	book, e := openNativeQuoteBoundaryPosition(t, ctx, wallet, pgProofs{db})
	if e != nil {
		t.Fatal(e)
	}
	defer book.Engine.Stop()
	policy := markFixturePolicy{MarkRiskApproval{Symbol: releaseSymbol, PolicyID: releasePolicy, MaintenanceRate: 500_000, ExpiresAt: time.Now().Add(30 * time.Second)}}
	var debtor string
	for _, l := range book.lots {
		if l.Side == "LONG" {
			debtor = l.LotID
		}
	}
	if debtor == "" {
		t.Fatal("missing local owned lot")
	}
	plan := MarkedGapPlan{debtor, "quote-boundary-resting-reducer", "quote-boundary-no-fill"}
	fill, e := book.ExecuteTrustedMarkedGap(ctx, feed, policy, plan)
	if !errors.Is(e, ErrTrustedMarkDenied) || len(fill) != 0 || book.Engine.IsHalted() {
		t.Fatalf("wrong index opened a tentative match: %v", e)
	}
	var evidence, receipt int
	if e = db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM futures_v2_evidence WHERE payload->>'mode'='bankruptcy-gap'),
 (SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'incidentId'=$1)`, plan.IncidentID).Scan(&evidence, &receipt); e != nil || evidence != 0 || receipt != 0 {
		t.Fatalf("wrong quote caused an actual matching proof or wallet receipt: %d/%d %v", evidence, receipt, e)
	}
}

func openNativeQuoteBoundaryPosition(t *testing.T, ctx context.Context, w *Client, proof EvidenceWriter) (*RecoveredBook, error) {
	t.Helper()
	initial, e := w.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil {
		return nil, e
	}
	open, e := RestoreVerifiedBook(ctx, initial, proof, w)
	if e != nil {
		return nil, e
	}
	defer open.Engine.Stop()
	submitNativeRelease(ctx, t, w, open, releaseCmd{"release-maker-first", "quote-test-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000})
	submitNativeRelease(ctx, t, w, open, releaseCmd{"release-buyer-first", "quote-test-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000})
	initial, e = w.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil {
		return nil, e
	}
	b, e := RestoreVerifiedBook(ctx, initial, proof, w)
	if e != nil {
		return nil, e
	}
	for _, l := range b.lots {
		if l.Side != "SHORT" {
			continue
		}
		o, bind, e := b.RecoveredReduceOnly("quote-boundary-resting-reducer", l.UserID, l.LotID, fixedpoint.FromInt64(4), fixedpoint.MustFromString("85.5"))
		if e != nil {
			b.Engine.Stop()
			return nil, e
		}
		o.Type, o.TimeInForce = models.Limit, models.GTC
		if e = b.Settlement.Bind(bind); e != nil {
			b.Engine.Stop()
			return nil, e
		}
		ts, doing, e := b.Engine.SubmitSnapshot(o)
		if e != nil || len(ts) != 0 || doing == nil || doing.Status != models.StatusOpen {
			b.Engine.Stop()
			return nil, errors.New("owned quote-boundary reducer did not rest")
		}
		return b, nil
	}
	b.Engine.Stop()
	return nil, errors.New("quote-boundary fixture owned lots absent")
}
