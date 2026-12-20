//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/statestore"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type markFixturePolicy struct{ p MarkRiskApproval }

func (m markFixturePolicy) ReadMarkRisk(context.Context, string, string) (MarkRiskApproval, error) {
	return m.p, nil
}

func TestNativeV2MarkedGapUsesActualPriceAndTreasury(t *testing.T) {
	for _, row := range []struct {
		name, side, mark, quote string
		fund, gap               int64
	}{
		{"decline-funded", "LONG", "85", "85.5", 18_000_000, 18_000_000},
		{"decline-unfunded", "LONG", "85", "85.5", 0, 18_000_000},
		{"rise-funded", "SHORT", "115", "114.5", 18_000_000, 18_000_000},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, db, c, done := setupNativeMarkedGap(t, row.name, row.fund)
			defer done()
			snap, e := c.FetchBookRecovery(ctx, releaseSymbol)
			if e != nil {
				t.Fatal(e)
			}
			book, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
			if e != nil {
				t.Fatal(e)
			}
			defer book.Engine.Stop()
			submitNativeRelease(ctx, t, c, book, releaseCmd{"release-maker-first", "mark-entry-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000})
			submitNativeRelease(ctx, t, c, book, releaseCmd{"release-buyer-first", "mark-entry-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000})
			book.Engine.Stop()
			snap, e = c.FetchBookRecovery(ctx, releaseSymbol)
			if e != nil {
				t.Fatal(e)
			}
			book, e = RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
			if e != nil {
				t.Fatal(e)
			}
			defer book.Engine.Stop()
			if len(snap.Lots) != 2 || len(snap.Orders) != 0 {
				t.Fatal("expected two durable owned positions and a flat book")
			}
			var exposed, opponent RecoveryLot
			for _, l := range snap.Lots {
				if l.Side == row.side {
					exposed = l
				} else {
					opponent = l
				}
			}
			if exposed.LotID == "" || opponent.LotID == "" {
				t.Fatal("missing exact entry lots")
			}
			quote := fixedpoint.MustFromString(row.quote)
			mark := fixedpoint.MustFromString(row.mark)
			qty := fixedpoint.FromInt64(4)
			plan := MarkedGapPlan{ForcedLotID: exposed.LotID, RestingOrderID: "actual-other-reduce", IncidentID: "native-mark-real-gap"}
			md := marketdata.NewService()
			md.Register(releaseSymbol, models.Futures, book.Engine)
			p := markFixturePolicy{MarkRiskApproval{Symbol: releaseSymbol, PolicyID: releasePolicy, MaintenanceRate: 500_000, ExpiresAt: time.Now().Add(45 * time.Second)}}
			tryDeny := func(label string, m markFixturePolicy, selected MarkedGapPlan) {
				t.Helper()
				fills, e := book.executeFixtureMarkedGap(ctx, md, m, selected)
				if !errors.Is(e, ErrMarkedGapDenied) || len(fills) != 0 || book.Engine.IsHalted() {
					t.Fatalf("%s: unproved state attempted or halted the book: %v", label, e)
				}
			}
			md.RecordTrade(releaseSymbol, models.Futures, mark, qty, time.Now().Add(-31*time.Second))
			tryDeny("stale price", p, plan)
			t0 := time.Now()
			md.RecordTrade(releaseSymbol, models.Futures, mark, qty, t0)
			tryDeny("no actual crossing quote", p, plan)
			maker, binding, e := book.RecoveredReduceOnly(plan.RestingOrderID, opponent.UserID, opponent.LotID, qty, quote)
			if e != nil {
				t.Fatal(e)
			}
			maker.Type, maker.TimeInForce = models.Limit, models.GTC
			if e = book.Settlement.Bind(binding); e != nil {
				t.Fatal(e)
			}
			if ts, o, e := book.Engine.SubmitSnapshot(maker); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
				t.Fatalf("real opposing reduction did not rest: %v", e)
			}
			md.RecordTrade(releaseSymbol, models.Futures, mark, qty, t0.Add(-time.Second))
			tryDeny("late but superficially fresh observation", p, plan)
			md.RecordTrade(releaseSymbol, models.Futures, mark, qty, time.Now())
			noPolicy := p
			noPolicy.p.PolicyID = "other-frozen-policy"
			tryDeny("wrong policy", noPolicy, plan)
			wrong := plan
			wrong.ForcedLotID = opponent.LotID
			tryDeny("opposite and healthy lot", p, wrong)
			var proofs, receipts int
			count := func() {
				t.Helper()
				queryErr := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM futures_v2_evidence WHERE kind='matching' AND payload->>'mode'='bankruptcy-gap'),
 (SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'incidentId'=$1)`, plan.IncidentID).Scan(&proofs, &receipts)
				if queryErr != nil {
					t.Fatal(queryErr)
				}
			}
			count()
			if proofs != 0 || receipts != 0 {
				t.Fatal("mark or invalid candidates created an execution")
			}
			var trades []*models.Trade
			var feed *TrustedMarkFeed
			if row.side == "SHORT" && row.fund > 0 {
				feed = prepareNativeTrustedMark(t, ctx, db, row.mark)
				trades, e = book.ExecuteTrustedMarkedGap(ctx, feed, p, plan)
			} else {
				trades, e = book.executeFixtureMarkedGap(ctx, md, p, plan)
			}
			count()
			if row.fund == 0 {
				var h *HTTPError
				if !errors.As(e, &h) || h.Status != 409 || len(trades) != 0 || proofs != 1 || receipts != 0 || !book.Engine.IsHalted() {
					t.Fatalf("unfunded actual attempt wasn't quarantined without a receipt: %v, %d/%d", e, proofs, receipts)
				}
				var archived int
				if e = db.QueryRow(ctx, `SELECT count(*) FROM futures_v2_incidents WHERE incident_id=$1`, plan.IncidentID).Scan(&archived); e != nil || archived != 0 {
					t.Fatalf("rejected candidate became an executed loss: %d %v", archived, e)
				}
				return
			}
			if e != nil || len(trades) != 1 || trades[0].Price != quote || trades[0].Quantity != qty || proofs != 1 || receipts != 1 {
				t.Fatalf("prefunded native actual-price execution: %v (%d/%d)", e, proofs, receipts)
			}
			if feed != nil {
				var seq int64
				if e = db.QueryRow(ctx, `SELECT last_sequence FROM futures_v2_trusted_mark_journal WHERE contract=$1`, releaseSymbol).Scan(&seq); e != nil || seq != 1 {
					t.Fatalf("actual trusted feed sequence was not persisted: %d %v", seq, e)
				}
				if v, e := feed.ReadTrustedMark(ctx, releaseSymbol); !errors.Is(e, ErrTrustedMarkDenied) || v != (TrustedMark{}) {
					t.Fatal("committed mark sequence could be repeated")
				}
			}
			var seenMark, observed int64
			var durablePolicy string
			if e = db.QueryRow(ctx, `SELECT (payload->>'markPriceRaw')::bigint,(payload->>'observedAtUnixNano')::bigint,payload->>'policyId'
 FROM futures_v2_evidence WHERE evidence_id=$1 AND kind='matching'`, trades[0].ID).Scan(&seenMark, &observed, &durablePolicy); e != nil || seenMark != int64(mark) || observed <= 0 || durablePolicy != releasePolicy {
				t.Fatalf("original mark provenance was not independently retained: %d/%d/%s %v", seenMark, observed, durablePolicy, e)
			}
			var residual, price, origins int64
			if e = db.QueryRow(ctx, `SELECT i.loss_raw,(a.payload->>'priceRaw')::bigint,
 (SELECT count(*) FROM futures_v2_window_gap_origins x WHERE x.effect_id=$2)
 FROM futures_v2_incidents i JOIN futures_v2_window_losses l USING(incident_id)
 JOIN futures_v2_evidence a ON a.evidence_id=l.evidence_id WHERE i.incident_id=$1 AND i.state='PENDING' AND a.payload->>'executedFillId'=$3`,
				plan.IncidentID, effectFor(trades[0].ID), trades[0].ID).Scan(&residual, &price, &origins); e != nil || residual != row.gap || price != int64(quote) || origins != 1 {
				t.Fatalf("gap was not derived from real wallet fill %v, %d/%d/%d", e, residual, price, origins)
			}
			res, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(trades[0].ID), Symbol: releaseSymbol, EvidenceID: trades[0].ID, IncidentID: plan.IncidentID})
			if e != nil || !res.Replayed {
				t.Fatalf("exact native gap settlement replay: %+v %v", res, e)
			}
			sealAndPayNativeMarkedGap(t, ctx, db, c, opponent.UserID, residual)
		})
	}
}

func setupNativeMarkedGap(t *testing.T, name string, fund int64) (context.Context, *pgxpool.Pool, *Client, func()) {
	t.Helper()
	return setupNativeMarkedGapSymbol(t, name, releaseSymbol, fund)
}

func setupNativeMarkedGapSymbol(t *testing.T, name, symbol string, fund int64) (context.Context, *pgxpool.Pool, *Client, func()) {
	t.Helper()
	dsn, dir := os.Getenv("BITDX_V2_WALLET_DSN"), os.Getenv("BITDX_V2_WALLET_DIR")
	if dsn == "" || dir == "" {
		t.Skip("requires private native V2 runner")
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil || cfg.ConnConfig.Host != dir || cfg.ConnConfig.User != "bitdx_wallet_v2" || len(cfg.ConnConfig.Fallbacks) != 0 || !strings.HasPrefix(cfg.ConnConfig.Database, "bitdx_wallet_v2_") {
		t.Fatal("wrong native database")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("unsafe native fixture")
	}
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(stop)
	admin, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close()
	dbname := "bitdx_wallet_v2_mark_" + strings.ReplaceAll(name, "-", "_")
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{dbname}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Database = dbname
	dsn = fmt.Sprintf("host=%s port=%d dbname=%s user=bitdx_wallet_v2 sslmode=disable", dir, cfg.ConnConfig.Port, dbname)
	users := releaseUsers()[:5]
	leaseScope := ""
	if name == "writer-lease" || name == "writer-publication" {
		leaseScope = symbol
	}
	origin, key, walletDone := startWalletWithFencedScope(t, ctx, dir, dsn, leaseScope, users...)
	t.Cleanup(walletDone)
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(db.Close)
	for _, ddl := range []string{statestore.Schema, settlejournal.Schema, clientorder.Schema} {
		if _, e = db.Exec(ctx, ddl, pgx.QueryExecModeSimpleProtocol); e != nil {
			t.Fatal(e)
		}
	}
	for _, u := range users {
		if e = seed(ctx, db, u); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(ctx, `INSERT INTO engine_state_meta(id,generation,last_flush_at) VALUES(1,7,now());
 INSERT INTO engine_state_orders(order_id,symbol,market,account_id,open,order_json,ver)
 VALUES('legacy-rest-keep','LEGACY-BI2XUSD','FUTURES','release-grandfathered',true,'{}',1)`, pgx.QueryExecModeSimpleProtocol); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_policies(policy_id,symbol,max_leverage,open_maker_rate,open_taker_rate,bankruptcy_rate,reserve_rate,profit_cap_rate,profit_enabled,maintenance_rate)
 VALUES($1,$2,50,45000,45000,2000000,2000000,20000000,true,500000)`, releasePolicy, symbol); e != nil {
		t.Fatal(e)
	}
	act := exec.CommandContext(ctx, os.Getenv("BITDX_V2_WALLET_HELPER"), "-test.run", "^TestIsolatedLabFuturesV2ActivateManifestSubprocess$")
	act.Dir = dir
	act.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_RELEASE_ACTIVATION_TEST=1", "BITDX_V2_WALLET_DSN=" + dsn,
		"BITDX_V2_RELEASE_MANIFEST_TEST=" + releaseManifest, "BITDX_V2_RELEASE_SYMBOL_TEST=" + symbol,
		"BITDX_V2_RELEASE_POLICY_TEST=" + releasePolicy, "BITDX_V2_WALLET_USERS=" + strings.Join(users, ",")}
	if raw, e := act.CombinedOutput(); e != nil {
		t.Fatalf("native gate activation: %v %s", e, raw)
	}
	// Explicitly disposable pre-enrollment and reserve funding, no live
	// treasury: owned lock and normalized funding proof are both required.
	tx, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	const wid, fid, owner = "native-mark-window", "native-mark-fund", "release-maker-second"
	for _, q := range []struct {
		s string
		a []any
	}{
		{`INSERT INTO futures_v2_window_scopes(symbol) VALUES($1)`, []any{symbol}},
		{`INSERT INTO futures_v2_window_gap_scopes(symbol) VALUES($1)`, []any{symbol}},
		{`INSERT INTO futures_v2_windows(window_id,symbol,first_seq,through_seq,cap_version,cap_raw,state,version)
 VALUES($1,$2,1,1000,1,20000000,'OPEN',1)`, []any{wid, symbol}},
	} {
		if _, e = tx.Exec(ctx, q.s, q.a...); e != nil {
			t.Fatal(e)
		}
	}
	if fund > 0 {
		d, _ := json.Marshal(map[string]any{"windowId": wid, "symbol": symbol, "account": owner, "kind": "treasury", "sourceRef": "native-explicit-mark-test-funding", "sequence": 1, "fundedRaw": fund, "treasuryAllocation": true})
		if _, e = tx.Exec(ctx, `INSERT INTO futures_v2_evidence(evidence_id,kind,payload) VALUES($1,'window-funding',$2)`, fid, d); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(ctx, `UPDATE user_balances SET "BI2XUSD_locked"=$1 WHERE user_id=$2 AND market_type='FUTURES'`, fund, owner); e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(ctx, `INSERT INTO futures_v2_window_funds(window_id,source_id,user_id,kind,event_seq,funded_raw,remaining_raw)
 VALUES($1,$2,$3,'treasury',1,$4,$4)`, wid, fid, owner, fund); e != nil {
			t.Fatal(e)
		}
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	c, e := NewClient(origin, key)
	if e != nil {
		t.Fatal(e)
	}
	return ctx, db, c, c.Close
}

func sealAndPayNativeMarkedGap(t *testing.T, ctx context.Context, db *pgxpool.Pool, c *Client, winner string, gap int64) {
	sealAndPayNativeMarkedGapWithOwnedPosition(t, ctx, db, c, winner, gap, 100_000_000, 0)
}

func sealAndPayNativeMarkedGapWithOwnedPosition(t *testing.T, ctx context.Context, db *pgxpool.Pool, c *Client, winner string, gap, totalBefore, otherLock int64) {
	t.Helper()
	sealAndPayNativeMarkedGapSymbol(t, ctx, db, c, releaseSymbol, winner, gap, totalBefore, otherLock)
}

func sealAndPayNativeMarkedGapSymbol(t *testing.T, ctx context.Context, db *pgxpool.Pool, c *Client, symbol, winner string, gap, totalBefore, otherLock int64) {
	t.Helper()
	const window, owner = "native-mark-window", "release-maker-second"
	original, _, e := walletRow(ctx, db, winner)
	if e != nil || original != 139_820_000 {
		t.Fatalf("winner received unpaid gap before recovery: %d %v", original, e)
	}
	tot, lock, e := walletRow(ctx, db, owner)
	if e != nil || tot != totalBefore || lock != gap+otherLock {
		t.Fatalf("reserve was spent before actual signed recovery: %d %d %v", tot, lock, e)
	}
	cfg := db.Config().ConnConfig
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable", cfg.Host, cfg.Port, cfg.Database, cfg.User)
	helper := exec.CommandContext(ctx, os.Getenv("BITDX_V2_WALLET_HELPER"), "-test.run", "^TestIsolatedLabFuturesV2SealNativeGapWindowSubprocess$")
	helper.Dir = cfg.Host
	helper.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + cfg.Host, "BITDX_V2_GAP_SEAL_TEST=1", "BITDX_V2_GAP_WINDOW_TEST=" + window,
		"BITDX_V2_WALLET_DSN=" + dsn, "BITDX_V2_WALLET_USERS=" + strings.Join(releaseUsers()[:5], ",")}
	if out, e := helper.CombinedOutput(); e != nil {
		t.Fatalf("authoritative local window seal: %v %s", e, out)
	}
	origin := strings.TrimSuffix(c.url, SettlementPath)
	u, e := url.Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	proxy := httputil.NewSingleHostReverseProxy(u)
	var lost atomic.Bool
	const effect = "native-actual-mark-window-payout"
	proxy.ModifyResponse = func(r *http.Response) error {
		if r.StatusCode == 200 && r.Request.Header.Get("Idempotency-Key") == effect && lost.CompareAndSwap(false, true) {
			return errors.New("confirmed synthetic window payout acknowledgement withheld")
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(503) }
	endpoint := httptest.NewServer(proxy)
	defer endpoint.Close()
	throughLoss, e := NewClient(endpoint.URL, c.secret)
	if e != nil {
		t.Fatal(e)
	}
	defer throughLoss.Close()
	cmd := Command{Version: 2, Kind: "recover-window", EffectID: effect, Symbol: symbol, WindowID: window, ExpectedVersion: 2}
	r, e := throughLoss.Execute(ctx, cmd)
	if e != nil || !lost.Load() || !r.Replayed || r.WindowID != window {
		t.Fatalf("signed paid-window retry after a lost response: %+v %v", r, e)
	}
	completed, _, e := walletRow(ctx, db, winner)
	if e != nil || completed != original+gap {
		t.Fatalf("final payee wallet did not receive exactly its pending gap: %d %v", completed, e)
	}
	total, held, e := walletRow(ctx, db, owner)
	if e != nil || total != tot-gap || held != otherLock {
		t.Fatalf("separate reserve was not the exact final payer: %d %d %v", total, held, e)
	}
	replayed, e := c.Execute(ctx, cmd)
	if e != nil || !replayed.Replayed {
		t.Fatalf("plain repeated signed settlement was not idempotent: %+v %v", replayed, e)
	}
	again, _, e := walletRow(ctx, db, winner)
	if e != nil || again != completed {
		t.Fatalf("payout replay moved wallet twice: %d %v", again, e)
	}
}

func prepareNativeTrustedMark(t *testing.T, ctx context.Context, db *pgxpool.Pool, mark string) *TrustedMarkFeed {
	t.Helper()
	if _, e := db.Exec(ctx, syntheticTrustedMarkDDL, pgx.QueryExecModeSimpleProtocol); e != nil {
		t.Fatal(e)
	}
	_, cfg := syntheticMarkTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.URL.Path != TrustedMarkPath || r.URL.RawQuery != "symbol="+releaseSymbol {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		v := trustedMarkReply{releaseSymbol, markTestIssuer, markTestEpoch, 1, mark, time.Now().UTC().Add(-time.Millisecond).Truncate(time.Microsecond)}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}))
	cfg.Symbol = releaseSymbol
	cfg.MaxAge = 10 * time.Second
	// Provision a synthetic issuer epoch only for this disposable database.
	if _, e := db.Exec(ctx, `INSERT INTO public.futures_v2_trusted_mark_journal(contract,issuer,epoch,reader_role,active)
 VALUES($1,$2,$3,SESSION_USER,true)`, cfg.Symbol, cfg.Issuer, cfg.Epoch); e != nil {
		t.Fatal(e)
	}
	f, e := NewTrustedMarkFeed(cfg, db)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
