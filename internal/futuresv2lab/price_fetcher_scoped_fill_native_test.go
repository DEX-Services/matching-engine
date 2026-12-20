//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5"
)

func TestNativePriceFetcherAllFuturesMarkedFillAndPayout(t *testing.T) {
	type scenario struct {
		name, base string
		fund       int64
		short      bool
	}
	var scenarios []scenario
	for i, base := range []string{"BTC", "ETH", "AVAX", "LINK", "SOL", "DOGE", "TAO", "ADA", "XRP", "BI2X"} {
		scenarios = append(scenarios, scenario{"funded-" + base, base, 18_000_000, i%2 == 1})
	}
	scenarios = append(scenarios, scenario{"unfunded-BTC", "BTC", 0, false}, scenario{"unfunded-BI2X", "BI2X", 0, true})
	for _, row := range scenarios {
		t.Run(row.name, func(t *testing.T) {
			bin := os.Getenv("BITDX_TEST_REDIS_SERVER")
			if bin == "" {
				t.Skip("native private Redis binary required")
			}
			const issuer, epoch = "synthetic-native-execution", "parity-native"
			symbol := row.base + "-BI2XUSD"
			ctx, db, w, done := setupNativeMarkedGapSymbol(t, "redis-fill-"+strings.ToLower(row.name), symbol, row.fund)
			defer done()
			r := isolatedRealRedis(t, ctx, bin)
			pc := PriceFetcherMarkConfig{KeyPrefix: "price", Symbol: symbol, BaseAsset: row.base, IndexQuote: "USDT", ContractQuote: "BI2XUSD",
				QuotePolicy: PriceFetcherBI2XUSDUSDTParity, Issuer: issuer, Epoch: epoch, MaxAge: priceFetcherMaxAge}
			primary := "binance:" + strings.ToLower(row.base) + "usdt"
			if row.base == "BI2X" {
				pc.KeyPrefix, pc.IndexQuote, pc.QuotePolicy = "v2mark", "BI2XUSD", PriceFetcherBI2XNativeQuote
				primary = "bitdxfeed:BI2X"
			}
			handler, e := NewPriceFetcherMarkPublisher(pc, r)
			if e != nil {
				t.Fatal(e)
			}
			_, tc := syntheticMarkTLS(t, handler)
			tc.Symbol, tc.Issuer, tc.Epoch, tc.MaxAge = symbol, issuer, epoch, pc.MaxAge
			if _, e = db.Exec(ctx, syntheticTrustedMarkDDL, pgx.QueryExecModeSimpleProtocol); e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal (contract,issuer,epoch,reader_role,active) VALUES($1,$2,$3,SESSION_USER,true)`, symbol, issuer, epoch); e != nil {
				t.Fatal(e)
			}
			feed, e := NewPriceFetcherTrustedMarkFeed(tc, db)
			if e != nil {
				t.Fatal(e)
			}
			var p, q int
			bookSnapshot, e := w.FetchBookRecovery(ctx, symbol)
			if e != nil {
				t.Fatal(e)
			}
			entry, e := RestoreVerifiedBook(ctx, bookSnapshot, pgProofs{db}, w)
			if e != nil {
				t.Fatal(e)
			}
			defer entry.Engine.Stop()
			submitNativeRelease(ctx, t, w, entry, releaseCmd{"release-maker-first", "parity-mark-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000})
			submitNativeRelease(ctx, t, w, entry, releaseCmd{"release-buyer-first", "parity-mark-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000})
			entry.Engine.Stop()
			bookSnapshot, e = w.FetchBookRecovery(ctx, symbol)
			if e != nil {
				t.Fatal(e)
			}
			book, e := RestoreVerifiedBook(ctx, bookSnapshot, pgProofs{db}, w)
			if e != nil {
				t.Fatal(e)
			}
			defer book.Engine.Stop()
			var l, s RecoveryLot
			for _, lot := range bookSnapshot.Lots {
				if lot.Side == "LONG" {
					l = lot
				} else {
					s = lot
				}
			}
			if l.LotID == "" || s.LotID == "" {
				t.Fatal("no actual positions")
			}
			qty, px := fixedpoint.FromInt64(4), fixedpoint.MustFromString("85.5")
			mark := "85"
			exposed, opponent := l, s
			if row.short {
				px, mark = fixedpoint.MustFromString("114.5"), "115"
				exposed, opponent = s, l
			}
			order, b, e := book.RecoveredReduceOnly("parity-rest", opponent.UserID, opponent.LotID, qty, px)
			if e != nil {
				t.Fatal(e)
			}
			order.Type, order.TimeInForce = models.Limit, models.GTC
			if e = book.Settlement.Bind(b); e != nil {
				t.Fatal(e)
			}
			if trades, r, e := book.Engine.SubmitSnapshot(order); e != nil || r == nil || r.Status != models.StatusOpen || len(trades) != 0 {
				t.Fatalf("no actual reducer: %v", e)
			}
			plan := MarkedGapPlan{exposed.LotID, "parity-rest", "parity-market-gap"}
			policy := markFixturePolicy{MarkRiskApproval{Symbol: symbol, PolicyID: releasePolicy, MaintenanceRate: 500_000, ExpiresAt: time.Now().Add(30 * time.Second)}}
			put := func(provider, quote string, ts time.Time) {
				t.Helper()
				if e := r.Set(ctx, pc.KeyPrefix+":"+row.base, priceFetcherFrame(row.base, provider, quote, mark, ts.UnixMilli()), 15*time.Second).Err(); e != nil {
					t.Fatal(e)
				}
			}
			put(primary, pc.IndexQuote, time.Now().Add(-5*time.Second))
			if trades, e := book.ExecuteTrustedMarkedGap(ctx, feed, policy, plan); len(trades) != 0 || !errors.Is(e, ErrTrustedMarkDenied) {
				t.Fatalf("stale mark reached match: %v", e)
			}
			put(primary, "USD", time.Now().Add(-time.Millisecond))
			if trades, e := book.ExecuteTrustedMarkedGap(ctx, feed, policy, plan); len(trades) != 0 || !errors.Is(e, ErrTrustedMarkDenied) {
				t.Fatalf("USD mark reached match: %v", e)
			}
			if e = db.QueryRow(ctx, `SELECT (SELECT count(*) FROM futures_v2_evidence WHERE payload->>'mode'='bankruptcy-gap'),(SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'incidentId'=$1)`, plan.IncidentID).Scan(&p, &q); e != nil || p != 0 || q != 0 {
				t.Fatalf("rejected frames mutated state %d/%d: %v", p, q, e)
			}
			put(primary, pc.IndexQuote, time.Now().Add(-time.Millisecond))
			trades, e := book.ExecuteTrustedMarkedGap(ctx, feed, policy, plan)
			if row.fund == 0 {
				var failure *HTTPError
				if len(trades) != 0 || !errors.As(e, &failure) || failure.Status != 409 || !book.Engine.IsHalted() {
					t.Fatalf("unbacked payout did not fail closed: %v", e)
				}
				if e = db.QueryRow(ctx, `SELECT count(*) FROM futures_v2_incidents WHERE incident_id=$1`, plan.IncidentID).Scan(&p); e != nil || p != 0 {
					t.Fatalf("unbacked fill generated liability %d: %v", p, e)
				}
				return
			}
			if e != nil || len(trades) != 1 || trades[0].Price != px || trades[0].Quantity != qty {
				t.Fatalf("fill used index or failed: %+v %v", trades, e)
			}
			var gap int64
			var pending string
			if e = db.QueryRow(ctx, `SELECT loss_raw,state FROM futures_v2_incidents WHERE incident_id=$1`, plan.IncidentID).Scan(&gap, &pending); e != nil || gap != 18_000_000 || !strings.EqualFold(pending, "PENDING") {
				t.Fatalf("expected exact funded pending gap %d/%s: %v", gap, pending, e)
			}
			if v, e := feed.ReadTrustedMark(ctx, symbol); !errors.Is(e, ErrTrustedMarkDenied) || v != (TrustedMark{}) {
				t.Fatalf("index replay accepted: %+v %v", v, e)
			}
			sealAndPayNativeMarkedGapSymbol(t, ctx, db, w, symbol, opponent.UserID, gap, 100_000_000, 0)
		})
	}
}
