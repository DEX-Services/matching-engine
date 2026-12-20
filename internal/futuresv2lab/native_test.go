//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgProofs struct{ db *pgxpool.Pool }

func (p pgProofs) RecordMatch(ctx context.Context, key string, x MatchEvidence) error {
	raw, e := json.Marshal(x)
	if e != nil {
		return e
	}
	_, e = p.db.Exec(ctx, `INSERT INTO public.futures_v2_evidence(evidence_id,kind,payload) VALUES($1,'matching',$2::jsonb)
   ON CONFLICT (evidence_id) DO NOTHING`, key, string(raw))
	if e != nil {
		return e
	}
	var same bool
	if e = p.db.QueryRow(ctx, `SELECT kind='matching' AND payload=$2::jsonb FROM public.futures_v2_evidence WHERE evidence_id=$1`, key, string(raw)).Scan(&same); e != nil {
		return e
	}
	if !same {
		return errors.New("previous matching evidence differs")
	}
	return nil
}

const policy = "native-fixture-policy"

func startWallet(t *testing.T, ctx context.Context, dir, dsn string, releaseUsers ...string) (string, string, func()) {
	t.Helper()
	return startWalletWithFencedScope(t, ctx, dir, dsn, "", releaseUsers...)
}

func startWalletWithFencedScope(t *testing.T, ctx context.Context, dir, dsn, leaseSymbol string, releaseUsers ...string) (string, string, func()) {
	t.Helper()
	binary := os.Getenv("BITDX_V2_WALLET_HELPER")
	key := os.Getenv("BITDX_V2_WALLET_SECRET")
	if binary == "" || len(key) < 32 {
		t.Fatal("wallet helper or synthetic key missing")
	}
	ready, done := filepath.Join(dir, "wallet-v2-ready"), filepath.Join(dir, "wallet-v2-done")
	for _, f := range []string{ready, done} {
		if _, e := os.Lstat(f); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("stale wallet fixture path")
		}
	}
	cmd := exec.CommandContext(ctx, binary, "-test.run", "^TestIsolatedLabFuturesV2WalletSubprocess$", "-test.v")
	cmd.Dir = dir
	var logs bytes.Buffer
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	users := make([]string, 30)
	for i := range users {
		users[i] = fmt.Sprintf("native-%02d", i)
	}
	users = append(users, "closer-market-a", "closer-market-b", "cancel-counter", "cancel-counter-two", "cancel-owner", "forced-long", "forced-short", "adverse-long", "adverse-short")
	if len(releaseUsers) > 0 {
		users = releaseUsers
	}
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_WALLET_SUBPROCESS=1", "BITDX_V2_WALLET_DSN=" + dsn,
		"BITDX_V2_WALLET_SECRET=" + key, "BITDX_V2_WALLET_DIR=" + dir, "BITDX_V2_WALLET_USERS=" + strings.Join(users, ",")}
	if len(releaseUsers) > 0 {
		cmd.Env = append(cmd.Env, "BITDX_V2_RELEASE_REHEARSAL=1", "BITDX_V2_WINDOW_RISK_SYMBOL="+releaseSymbol)
	}
	if leaseSymbol != "" {
		cmd.Env = append(cmd.Env, "BITDX_V2_WRITER_LEASE_SYMBOL="+leaseSymbol)
	}
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	var origin string
	ddl := time.NewTimer(25 * time.Second)
	defer ddl.Stop()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for origin == "" {
		select {
		case e := <-exited:
			t.Fatalf("tagged wallet helper stopped before readiness: %v %s", e, logs.String())
		case <-ddl.C:
			_ = cmd.Process.Kill()
			t.Fatal("tagged wallet helper readiness timeout")
		case <-tick.C:
			if st, e := os.Lstat(ready); e == nil {
				if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
					_ = cmd.Process.Kill()
					t.Fatal("wallet readiness file not private")
				}
				raw, e := os.ReadFile(ready)
				if e == nil {
					origin = strings.TrimSpace(string(raw))
				}
			}
		}
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = os.WriteFile(done, []byte("PASS\n"), 0600)
			select {
			case e := <-exited:
				if e != nil {
					t.Errorf("tagged wallet helper failed: %v %s", e, logs.String())
				}
			case <-time.After(8 * time.Second):
				_ = cmd.Process.Kill()
				<-exited
				t.Error("tagged wallet helper did not quit cleanly")
			}
			for _, f := range []string{ready, done} {
				_ = os.Remove(f)
			}
		})
	}
	return origin, key, stop
}
func native(t *testing.T) (context.Context, *pgxpool.Pool, string, string, func()) {
	t.Helper()
	dsn, dir := os.Getenv("BITDX_V2_WALLET_DSN"), os.Getenv("BITDX_V2_WALLET_DIR")
	if dsn == "" || dir == "" {
		t.Skip("requires explicit disposable V2 wallet runner")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("not a private V2 temp directory")
	}
	c, e := pgxpool.ParseConfig(dsn)
	if e != nil || c.ConnConfig.Host != dir || len(c.ConnConfig.Fallbacks) != 0 ||
		!strings.HasPrefix(c.ConnConfig.Database, "bitdx_wallet_v2_") || c.ConnConfig.User != "bitdx_wallet_v2" {
		t.Fatal("wrong dedicated disposable wallet configuration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	t.Cleanup(cancel)
	origin, key, stop := startWallet(t, ctx, dir, dsn)
	t.Cleanup(stop)
	pool, e := pgxpool.NewWithConfig(ctx, c)
	if e != nil {
		t.Fatal("cannot open disposable fixture wallet")
	}
	t.Cleanup(pool.Close)
	if _, e = pool.Exec(ctx, `INSERT INTO public.futures_v2_policies(policy_id,symbol,max_leverage,open_maker_rate,open_taker_rate,bankruptcy_rate,reserve_rate,profit_cap_rate,profit_enabled,maintenance_rate) VALUES ($1,$2,50,45000,45000,2000000,2000000,20000000,true,500000)`, policy, testSymbol); e != nil {
		t.Fatal(e)
	}
	return ctx, pool, origin, key, stop
}
func seed(ctx context.Context, db *pgxpool.Pool, a string) error {
	_, e := db.Exec(ctx, `INSERT INTO users(id,wallet_address,wallet_type) VALUES($1,$2,'test')`, a, "0x"+a)
	if e != nil {
		return e
	}
	_, e = db.Exec(ctx, `INSERT INTO user_balances(user_id,market_type,"BI2XUSD") VALUES ($1,'FUTURES',100000000)`, a)
	return e
}
func walletRow(ctx context.Context, db *pgxpool.Pool, a string) (total, locked int64, e error) {
	e = db.QueryRow(ctx, `SELECT "BI2XUSD"::bigint,"BI2XUSD_locked"::bigint FROM user_balances WHERE user_id=$1 AND market_type='FUTURES'`, a).Scan(&total, &locked)
	return
}
func reserve(ctx context.Context, c *Client, a, oid string, side models.OrderSide, qty string, risk, fee, opening int64) error {
	v, e := fixedpoint.FromString(qty)
	if e != nil {
		return e
	}
	name := "LONG"
	if side == models.Sell {
		name = "SHORT"
	}
	_, e = c.Execute(ctx, Command{Version: 2, Kind: "reserve", EffectID: "reserve:" + oid, Symbol: testSymbol, OrderID: oid, UserID: a, PolicyID: policy,
		Side: name, QtyRaw: int64(v), Leverage: 10, LimitPriceRaw: 10_000_000_000, MaxPriceRaw: 10_000_000_000, RiskRaw: risk, FeeRaw: fee, OpeningRaw: opening})
	return e
}
func lift(ctx context.Context, db *pgxpool.Pool, c *Client, buyer, seller string) (string, error) {
	sell, buy := "ask-"+seller, "bid-"+buyer
	for _, s := range []struct {
		id, a string
		side  models.OrderSide
	}{{sell, seller, models.Sell}, {buy, buyer, models.Buy}} {
		if e := reserve(ctx, c, s.a, s.id, s.side, "8.302", 83_020_000, 16_604_000, 373_590); e != nil {
			return "", e
		}
	}
	s, e := NewSettlement(ctx, testSymbol, pgProofs{db}, c)
	if e != nil {
		return "", e
	}
	book := s.NewBook()
	defer book.Stop()
	for _, o := range []Binding{
		{sell, seller, "lot-" + seller, models.Sell, 1, fixedpoint.MustFromString("8.302"), false},
		{buy, buyer, "lot-" + buyer, models.Buy, 1, fixedpoint.MustFromString("8.302"), false},
	} {
		if e = s.Bind(o); e != nil {
			return "", e
		}
	}
	if _, o, e := book.SubmitSnapshot(order(sell, seller, models.Sell, "8.302", true, false)); e != nil || o == nil || o.Status != models.StatusOpen {
		return "", fmt.Errorf("seller did not rest %v", e)
	}
	ts, o, e := book.SubmitSnapshot(order(buy, buyer, models.Buy, "8.302", false, false))
	if e != nil || len(ts) != 1 || o == nil || o.Status != models.StatusFilled {
		return "", fmt.Errorf("fully funded native fill did not commit: %v", e)
	}
	return ts[0].ID, nil
}
func TestNativeThirtyWalletsV2BookOpenLostAckAndReplay(t *testing.T) {
	ctx, db, origin, key, stop := native(t)
	direct, e := NewClient(origin, key)
	if e != nil {
		t.Fatal(e)
	}
	defer direct.Close()
	back, _ := url.Parse(origin)
	upstream := httputil.NewSingleHostReverseProxy(back)
	var dropped atomic.Bool
	upstream.ModifyResponse = func(r *http.Response) error {
		// Consume a successful committed fill response, then inject a transient
		// 503 toward the matcher. Only the same immutable effect can be replayed.
		if kind := r.Request.Header.Get("Idempotency-Key"); r.StatusCode == 200 && strings.HasPrefix(kind, "v2-fill:") && dropped.CompareAndSwap(false, true) {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			r.StatusCode, r.Status = 503, "503 lost synthetic acknowledgement"
			r.Body = io.NopCloser(strings.NewReader("unconfirmed"))
			r.ContentLength = -1
			r.Header.Del("Content-Length")
		}
		return nil
	}
	proxy := httptest.NewServer(upstream)
	defer proxy.Close()
	fault, e := NewClient(proxy.URL, key)
	if e != nil {
		t.Fatal(e)
	}
	defer fault.Close()
	for i := 0; i < 30; i++ {
		if e = seed(ctx, db, fmt.Sprintf("native-%02d", i)); e != nil {
			t.Fatal(e)
		}
	}
	first, e := lift(ctx, db, fault, "native-00", "native-01")
	if e != nil || !dropped.Load() {
		t.Fatalf("after-commit ACK case: %v", e)
	}
	got, e := direct.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(first), Symbol: testSymbol, EvidenceID: first})
	if e != nil || !got.Replayed {
		t.Fatalf("read-back replay did not return the committed effect: %+v %v", got, e)
	}
	if _, e = direct.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(first), Symbol: testSymbol, EvidenceID: "different-proof"}); e == nil {
		t.Fatal("same effect incorrectly accepted changed immutable proof")
	} else if h, ok := e.(*HTTPError); !ok || h.Status != 409 {
		t.Fatalf("same-key changed payload expected conflict, got %v", e)
	}

	var wg sync.WaitGroup
	faults := make(chan error, 14)
	for i := 2; i < 30; i += 2 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, e := lift(ctx, db, direct, fmt.Sprintf("native-%02d", i), fmt.Sprintf("native-%02d", i+1))
			faults <- e
		}(i)
	}
	wg.Wait()
	close(faults)
	for e := range faults {
		if e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 30; i++ {
		a := fmt.Sprintf("native-%02d", i)
		total, locked, e := walletRow(ctx, db, a)
		if e != nil || total != 99_626_410 || locked != 99_624_000 {
			t.Fatalf("native standard wallet %s total=%d lock=%d %v", a, total, locked, e)
		}
		var risk, reserve, qty int64
		if e = db.QueryRow(ctx, `SELECT risk_raw,fee_raw,qty_raw FROM public.futures_v2_lots WHERE user_id=$1`, a).Scan(&risk, &reserve, &qty); e != nil ||
			risk != 83_020_000 || reserve != 16_604_000 || qty != 830_200_000 {
			t.Fatalf("missing actual V2 owned lot %s: %d %d %d %v", a, risk, reserve, qty, e)
		}
	}
	var effects int
	if e = db.QueryRow(ctx, `SELECT count(*) FROM public.futures_v2_receipts WHERE effect_id LIKE 'v2-fill:%'`).Scan(&effects); e != nil || effects != 15 {
		t.Fatalf("matching receipt count = %d %v", effects, e)
	}
	for _, x := range []struct {
		maker                                   string
		qty                                     string
		risk, fee, opening, version, want, lock int64
	}{
		{"closer-market-a", "3.302", 33_020_000, 6_604_000, 148_590, 1, 99_477_820, 60_000_000},
		{"closer-market-b", "5", 50_000_000, 10_000_000, 225_000, 2, 99_252_820, 0},
	} {
		if e = seed(ctx, db, x.maker); e != nil {
			t.Fatal(e)
		}
		tid, e := reduce(ctx, db, direct, x.maker, "native-00", x.qty, x.risk, x.fee, x.opening, x.version)
		if e != nil {
			t.Fatal(e)
		}
		r, e := direct.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(tid), Symbol: testSymbol, EvidenceID: tid})
		if e != nil || !r.Replayed {
			t.Fatalf("reduce matched receipt replay: %+v %v", r, e)
		}
		total, locked, e := walletRow(ctx, db, "native-00")
		if e != nil || total != x.want || locked != x.lock {
			t.Fatalf("normal reduce wallet %s total=%d lock=%d %v", x.qty, total, locked, e)
		}
	}
	if e = testPartialCancel(ctx, db, direct); e != nil {
		t.Fatal(e)
	}
	t.Run("native-bankruptcy-pair-90", func(t *testing.T) { testBankruptcy(ctx, t, db, direct, "forced", "90", true) })
	t.Run("native-adverse-pair-85", func(t *testing.T) { testBankruptcy(ctx, t, db, direct, "adverse", "85", false) })

	stop()
	// For the bundled runner, crash the exact private PG data directory and
	// reopen it; never restart a user-supplied main database or service.
	if pgctl := os.Getenv("BITDX_V2_WALLET_PGCTL"); pgctl != "" {
		dir := os.Getenv("BITDX_V2_WALLET_DIR")
		data := filepath.Join(dir, "data")
		st, e := os.Lstat(filepath.Join(data, "PG_VERSION"))
		if e != nil || !st.Mode().IsRegular() {
			t.Fatal("disposable V2 database data marker required")
		}
		db.Close()
		pg := exec.CommandContext(ctx, pgctl, "-D", data, "-l", filepath.Join(dir, "pg.log"), "-m", "immediate", "-w", "restart")
		if _, e = pg.CombinedOutput(); e != nil {
			t.Fatal("disposable PostgreSQL restart failed")
		}
		db, e = pgxpool.New(ctx, os.Getenv("BITDX_V2_WALLET_DSN"))
		if e != nil {
			t.Fatal("failed to reconnect to disposable DB")
		}
		t.Cleanup(db.Close)
	}

	// An entirely new standard gateway process reads the same synthetic wallet
	// receipts after shutdown; it must not need an in-memory replay cache.
	restarted, secret, stopAgain := startWallet(t, ctx, os.Getenv("BITDX_V2_WALLET_DIR"), os.Getenv("BITDX_V2_WALLET_DSN"))
	t.Cleanup(stopAgain)
	retry, e := NewClient(restarted, secret)
	if e != nil {
		t.Fatal(e)
	}
	defer retry.Close()
	final, e := retry.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effectFor(first), Symbol: testSymbol, EvidenceID: first})
	if e != nil || !final.Replayed {
		t.Fatalf("restart lost original committed receipt: %+v %v", final, e)
	}
	total, locked, e := walletRow(ctx, db, "native-00")
	if e != nil || total != 99_252_820 || locked != 0 {
		t.Fatalf("restart replay changed balances %d %d %v", total, locked, e)
	}

}

func reduce(ctx context.Context, db *pgxpool.Pool, c *Client, maker, owner, qty string, risk, fee, opening, version int64) (string, error) {
	bid, sell := "close-bid-"+maker, "close-owner-"+maker
	if e := reserve(ctx, c, maker, bid, models.Buy, qty, risk, fee, opening); e != nil {
		return "", e
	}
	var owned string
	if e := db.QueryRow(ctx, `SELECT lot_id FROM public.futures_v2_lots WHERE user_id=$1 AND qty_raw>0`, owner).Scan(&owned); e != nil {
		return "", e
	}

	s, e := NewSettlement(ctx, testSymbol, pgProofs{db}, c)
	if e != nil {
		return "", e
	}
	book := s.NewBook()
	defer book.Stop()
	for _, o := range []Binding{
		{bid, maker, "lot-" + maker, models.Buy, 1, fixedpoint.MustFromString(qty), false},
		{sell, owner, owned, models.Sell, version, fixedpoint.MustFromString(qty), true},
	} {
		if e = s.Bind(o); e != nil {
			return "", e
		}
	}
	if _, o, e := book.SubmitSnapshot(order(bid, maker, models.Buy, qty, true, false)); e != nil || o == nil || o.Status != models.StatusOpen {
		return "", fmt.Errorf("funded closing bid did not rest: %v", e)
	}
	ts, o, e := book.SubmitSnapshot(order(sell, owner, models.Sell, qty, false, true))
	if e != nil || len(ts) != 1 || o == nil || o.Status != models.StatusFilled {
		return "", fmt.Errorf("native reduce-only fill did not commit: %v", e)
	}
	return ts[0].ID, nil
}

func testPartialCancel(ctx context.Context, db *pgxpool.Pool, c *Client) error {
	owner, other, ask, bid := "cancel-owner", "cancel-counter", "rested-remain", "take-small"
	other2, bid2 := "cancel-counter-two", "take-second"
	for _, a := range []string{owner, other, other2} {
		if e := seed(ctx, db, a); e != nil {
			return e
		}
	}
	if e := reserve(ctx, c, owner, ask, models.Sell, "8.302", 83_020_000, 16_604_000, 373_590); e != nil {
		return e
	}
	if e := reserve(ctx, c, other, bid, models.Buy, "3.302", 33_020_000, 6_604_000, 148_590); e != nil {
		return e
	}
	if e := reserve(ctx, c, other2, bid2, models.Buy, "2", 20_000_000, 4_000_000, 90_000); e != nil {
		return e
	}
	s, e := NewSettlement(ctx, testSymbol, pgProofs{db}, c)
	if e != nil {
		return e
	}
	book := s.NewBook()
	defer book.Stop()
	for _, o := range []Binding{
		{ask, owner, "retained-position", models.Sell, 1, fixedpoint.MustFromString("8.302"), false},
		{bid, other, "small-counter-position", models.Buy, 1, fixedpoint.MustFromString("3.302"), false},
		{bid2, other2, "second-counter-position", models.Buy, 1, fixedpoint.MustFromString("2"), false},
	} {
		if e = s.Bind(o); e != nil {
			return e
		}
	}
	if _, o, e := book.SubmitSnapshot(order(ask, owner, models.Sell, "8.302", true, false)); e != nil || o == nil || o.Status != models.StatusOpen {
		return fmt.Errorf("partial maker failed to rest: %v", e)
	}
	first, o, e := book.SubmitSnapshot(order(bid, other, models.Buy, "3.302", false, false))
	if e != nil || len(first) != 1 || o == nil || o.Status != models.StatusFilled {
		return fmt.Errorf("first partial maker fill failed: %v", e)
	}
	second, o, e := book.SubmitSnapshot(order(bid2, other2, models.Buy, "2", false, false))
	if e != nil || len(second) != 1 || o == nil || o.Status != models.StatusFilled {
		return fmt.Errorf("second partial maker fill failed: %v", e)
	}
	for ix, ti := range [][]*models.Trade{first, second} {
		var risk, fee, q int64
		e = db.QueryRow(ctx, `SELECT risk_raw,fee_raw,qty_raw FROM public.futures_v2_lots WHERE lot_id=$1 AND user_id=$2`, allocatedLot("retained-position", ti[0].ID), owner).Scan(&risk, &fee, &q)
		if e != nil || (ix == 0 && (risk != 33_020_000 || fee != 6_604_000 || q != 330_200_000)) ||
			(ix == 1 && (risk != 20_000_000 || fee != 4_000_000 || q != 200_000_000)) {
			return fmt.Errorf("invalid raw6 lots for successive maker fills: %d %d %d %v", risk, fee, q, e)
		}
	}

	// No more matching can enter this isolated single-threaded fixture;
	// post the version-scoped wallet cancellation for the exact resting
	// remainder that the Book just canceled.
	canceled, e := book.Cancel(ask)
	if e != nil || canceled == nil || canceled.Status != models.StatusCancelled {
		return fmt.Errorf("native remainder did not cancel: %v", e)
	}

	cmd := Command{Version: 2, Kind: "cancel", EffectID: "cancel:" + ask, Symbol: testSymbol, UserID: owner, OrderID: ask, ExpectedVersion: 3}
	if _, e = c.Execute(ctx, cmd); e != nil {
		return e
	}
	if r, e := c.Execute(ctx, cmd); e != nil || !r.Replayed {
		return fmt.Errorf("cancel replay mismatch %+v %v", r, e)
	}
	total, lock, e := walletRow(ctx, db, owner)
	if e != nil || total != 99_761_410 || lock != 63_624_000 {
		return fmt.Errorf("cancel did not preserve only its filled owned lot: %d %d %v", total, lock, e)
	}
	return nil
}

// The forced counterpart is preapproved by this fixture only after seeing the
// actual Book refuse the normal IOC for lack of executable quotes. No test
// runtime accepts classification from order input or authorizes a live ADL.
func testBankruptcy(ctx context.Context, t *testing.T, db *pgxpool.Pool, c *Client, tag, execution string, want bool) {
	t.Helper()
	long, short := tag+"-long", tag+"-short"
	ask, bid := tag+"-initial-ask", tag+"-initial-bid"
	for _, a := range []string{long, short} {
		if e := seed(ctx, db, a); e != nil {
			t.Fatal(e)
		}
	}
	for _, x := range []struct {
		a, o string
		s    models.OrderSide
	}{{short, ask, models.Sell}, {long, bid, models.Buy}} {
		if e := reserve(ctx, c, x.a, x.o, x.s, "4", 40_000_000, 8_000_000, 180_000); e != nil {
			t.Fatal(e)
		}
	}
	s, e := NewSettlement(ctx, testSymbol, pgProofs{db}, c)
	if e != nil {
		t.Fatal(e)
	}
	b := s.NewBook()
	defer b.Stop()
	q := fixedpoint.MustFromString("4")
	lL, lS := tag+"-owned-long", tag+"-owned-short"
	for _, k := range []Binding{
		{ask, short, lS, models.Sell, 1, q, false}, {bid, long, lL, models.Buy, 1, q, false},
	} {
		if e = s.Bind(k); e != nil {
			t.Fatal(e)
		}
	}
	if _, o, e := b.SubmitSnapshot(order(ask, short, models.Sell, "4", true, false)); e != nil || o == nil || o.Status != models.StatusOpen {
		t.Fatalf("bankruptcy fixture entry did not rest: %v", e)
	}
	trades, opened, firstErr := b.SubmitSnapshot(order(bid, long, models.Buy, "4", false, false))
	if firstErr != nil || len(trades) != 1 || opened == nil || opened.Status != models.StatusFilled {
		t.Fatalf("could not establish opposite V2-owned lots: %v", firstErr)
	}
	lL, lS = allocatedLot(lL, trades[0].ID), allocatedLot(lS, trades[0].ID)
	ordinary, closeBuy, closeSell := tag+"-try-ordinary", tag+"-choose-short", tag+"-force-long"
	for _, k := range []Binding{
		{ordinary, long, lL, models.Sell, 1, q, true},
		{closeBuy, short, lS, models.Buy, 1, q, true}, {closeSell, long, lL, models.Sell, 1, q, true},
	} {
		if e = s.Bind(k); e != nil {
			t.Fatal(e)
		}
	}
	check := order(ordinary, long, models.Sell, "4", false, true)
	check.Price = fixedpoint.MustFromString("90")
	if ts, o, e := b.SubmitSnapshot(check); e != nil || len(ts) != 0 || o == nil || len(b.AllOrders()) != 0 {
		t.Fatalf("normal liquidity must first be truly exhausted: %v", e)
	}
	incident := tag + "-approved-incident"
	s.mu.Lock()
	s.force = &struct {
		incident, buy, sell string
		side                models.OrderSide
	}{incident, closeBuy, closeSell, models.Sell}
	s.mu.Unlock()
	x := order(closeBuy, short, models.Buy, "4", true, true)
	x.Price = fixedpoint.MustFromString(execution)
	if _, o, e := b.SubmitSnapshot(x); e != nil || o == nil || o.Status != models.StatusOpen {
		t.Fatalf("eligible synthetic counterparty did not rest: %v", e)
	}
	y := order(closeSell, long, models.Sell, "4", false, true)
	y.Price = x.Price
	ts, _, err := b.SubmitSnapshot(y)
	if want {
		if err != nil || len(ts) != 1 {
			t.Fatalf("funded pre-fee bankruptcy execution failed: %v, %d trades", err, len(ts))
		}
		ref := effectFor(ts[0].ID)
		var n int
		var amount int64
		if e = db.QueryRow(ctx, `SELECT count(*),COALESCE(sum(amount_raw),0)::bigint FROM platform_treasury_entries WHERE trade_ref=$1`, ref).Scan(&n, &amount); e != nil || n != 1 || amount != 8_000_000 {
			t.Fatalf("force should collect an entry-based $8 only, no ordinary/counter fee: count=%d raw=%d err=%v", n, amount, e)
		}
		var forceSource, riskPnl, ordinaryFee int
		e = db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE user_id=$2 AND reason='fee-reserve-disposition' AND source_ref=$3 AND total_delta_raw=-8000000 AND locked_delta_raw=-8000000),
 count(*) FILTER(WHERE user_id=$2 AND reason='close-risk-and-pnl' AND source_ref=$3 AND total_delta_raw=-40000000 AND locked_delta_raw=-40000000),
 count(*) FILTER(WHERE reason='ordinary-closing-fee') FROM futures_v2_cash_audit WHERE effect_id=$1`, ref, long, lL).Scan(&forceSource, &riskPnl, &ordinaryFee)
		if e != nil || forceSource != 1 || riskPnl != 1 || ordinaryFee != 0 {
			t.Fatalf("wallet audit must identify separate attributed risk and reserve and no stacked fee: %d %d %d %v", forceSource, riskPnl, ordinaryFee, e)
		}

		hold, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: ref, Symbol: testSymbol, EvidenceID: ts[0].ID, IncidentID: incident})
		if e != nil || !hold.Replayed {
			t.Fatalf("bankruptcy receipt replay not durable: %+v %v", hold, e)
		}
	} else {
		if len(ts) != 0 {
			t.Fatalf("unfunded $20 loss produced financial match: %d trades", len(ts))
		}
		var rejected *HTTPError
		if !errors.As(err, &rejected) || rejected.Status != 409 {
			t.Fatalf("matched adverse proposal did not reach and receive V2 refusal: %v", err)
		}
		var proposed int
		if e = db.QueryRow(ctx, `SELECT count(*) FROM public.futures_v2_evidence WHERE kind='matching' AND payload->>'sellLotId'=$1 AND payload->>'mode'='bankruptcy-adl' AND payload->>'priceRaw'='8500000000'`, lL).Scan(&proposed); e != nil || proposed != 1 {
			t.Fatalf("actual Book attempt omitted immutable evidence: %d %v", proposed, e)
		}
		var n int
		if e = db.QueryRow(ctx, `SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'incidentId'=$1`, incident).Scan(&n); e != nil || n != 0 {
			t.Fatalf("over-loss created receipt: %d %v", n, e)
		}
	}
	for _, a := range []string{long, short} {
		total, locked, e := walletRow(ctx, db, a)
		expect, owned := int64(99_820_000), int64(48_000_000)
		if want {
			owned = 0
			if a == long {
				expect = 51_820_000
			} else {
				expect = 139_820_000
			}
		}
		if e != nil || total != expect || locked != owned {
			t.Fatalf("%s wallet after attempted forced native match: %d %d %v", a, total, locked, e)
		}
	}
}
