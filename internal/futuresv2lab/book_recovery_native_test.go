//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/statestore"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const releaseSymbol = "REHEARSAL-BI2XUSD"
const releasePolicy = "synthetic-active-book-policy"
const releaseManifest = "synthetic-active-book-manifest"
const priorOrder = "release-z-first"
const laterOrder = "release-a-second"

func releaseUsers() []string {
	u := []string{"release-maker-first", "release-maker-second", "release-buyer-first", "release-buyer-second", "release-grandfathered"}
	for i := range 30 {
		u = append(u, fmt.Sprintf("release-depth-%02d", i))
	}
	return u
}

type releaseCmd struct {
	actor, oid              string
	side                    models.OrderSide
	qty, price, timeInForce string
	risk, fee, open         int64
}

func (c releaseCmd) request() Command {
	side := "LONG"
	if c.side == models.Sell {
		side = "SHORT"
	}
	return Command{Version: 2, Kind: "reserve", EffectID: "reserve:" + c.oid, Symbol: releaseSymbol, PolicyID: releasePolicy, OrderID: c.oid, UserID: c.actor, Side: side,
		QtyRaw: int64(fixedpoint.MustFromString(c.qty)), LimitPriceRaw: int64(fixedpoint.MustFromString(c.price)), MaxPriceRaw: int64(fixedpoint.MustFromString(c.price)),
		Leverage: 10, RiskRaw: c.risk, FeeRaw: c.fee, OpeningRaw: c.open, TimeInForce: c.timeInForce}
}
func submitNativeRelease(ctx context.Context, t *testing.T, c *Client, b *RecoveredBook, o releaseCmd) string {
	t.Helper()
	req := o.request()
	// A recoverable GTC must be passive at the serialized native handoff.
	// Neither a marketable GTC nor a nonresting IOC is restorable.
	if o.timeInForce == "GTC" {
		bids, asks := b.Engine.Depth(1)
		px := fixedpoint.Fixed(req.LimitPriceRaw)
		if (o.side == models.Buy && len(asks) > 0 && px >= asks[0].Price) || (o.side == models.Sell && len(bids) > 0 && px <= bids[0].Price) {
			t.Fatal("unproved passive quote")
		}
	}
	r, e := c.Execute(ctx, req)
	if e != nil || r.Replayed {
		t.Fatalf("new signed release order was not committed: %v", e)
	}
	plain := order(o.oid, o.actor, o.side, o.qty, o.timeInForce == "GTC", false)
	plain.Symbol = releaseSymbol
	plain.Price = fixedpoint.Fixed(req.LimitPriceRaw)
	plain.CreatedAt = time.Now().UTC()
	if e = b.Settlement.Bind(Binding{o.oid, o.actor, ReleaseOpeningLotBase(releaseSymbol, o.actor, o.oid), o.side, r.Version, plain.Quantity, false}); e != nil {
		t.Fatal(e)
	}
	trades, snapshot, e := b.Engine.SubmitSnapshot(plain)
	if e != nil || snapshot == nil {
		t.Fatalf("actual native release Book submit: %v", e)
	}
	if o.timeInForce == "GTC" {
		if len(trades) != 0 || snapshot.Status != models.StatusOpen {
			t.Fatal("rehearsal GTC did not rest cleanly")
		}
		return ""
	}
	if len(trades) != 1 || snapshot.Status != models.StatusFilled {
		t.Fatalf("rehearsal IOC not uniquely filled: %v %v", len(trades), snapshot.Status)
	}
	return trades[0].MakerOrderID
}
func verifyRest(t *testing.T, s RecoverySnapshot, want int64, version int64) {
	t.Helper()
	rows := map[string]RecoveryOrder{}
	for _, o := range s.Orders {
		rows[o.OrderID] = o
	}
	first, a := rows[priorOrder]
	second, b := rows[laterOrder]
	if !a || !b || first.QuantityRaw != want || first.Version != version || first.Priority >= second.Priority || first.OriginalQuantityRaw != 830_200_000 || second.QuantityRaw != 830_200_000 {
		t.Fatalf("durable partial and FIFO do not reconcile: %+v %+v", first, second)
	}
}

func TestV2ReleaseBookProcessChild(t *testing.T) {
	phase := os.Getenv("BITDX_V2_RELEASE_BOOK_CHILD")
	if phase == "" {
		t.Skip("only driven by isolated release restart parent")
	}
	dir, dsn := os.Getenv("BITDX_V2_WALLET_DIR"), os.Getenv("BITDX_V2_WALLET_DSN")
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil || cfg.ConnConfig.Host != dir || cfg.ConnConfig.Database != "bitdx_wallet_v2_release" ||
		cfg.ConnConfig.User != "bitdx_wallet_v2" || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("wrong disposable rehearsal")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatal("not a private release fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
	defer cancel()
	lock, e := os.OpenFile(filepath.Join(dir, "release-matcher-owner.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		t.Fatal("another isolated native matcher owns this Book")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	c, e := NewClient(os.Getenv("BITDX_V2_RELEASE_WALLET_TEST"), os.Getenv("BITDX_V2_WALLET_SECRET"))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	snap, e := c.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil || snap.Seal == nil || snap.Seal.EventCount != len(snap.Receipts) {
		t.Fatalf("signed authoritative recovery snapshot: %v", e)
	}
	book, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
	if e != nil {
		t.Fatalf("real Book rebuild: %v", e)
	}
	defer book.Engine.Stop()
	switch phase {
	case "restriction-crash":
		if len(snap.Orders) != 29 {
			t.Fatal("restriction crash fixture started with an unexpected book")
		}
		r, e := restrictOwnedBook(book, c, nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Stop()
		if _, e = r.CancelOwned(ctx, releaseSymbol, "release-depth-29", "order-release-depth-29", 1); e != nil {
			t.Fatalf("restriction process escaped before deliberate termination: %v", e)
		}
		t.Fatal("restriction process received a response before the crash")
	case "first":
		if len(snap.Orders) != 0 || len(snap.Lots) != 0 {
			t.Fatal("release symbol started nonempty")
		}
		for _, o := range []releaseCmd{
			{"release-maker-first", priorOrder, models.Sell, "8.302", "100", "GTC", 83_020_000, 16_604_000, 373_590},
			{"release-maker-second", laterOrder, models.Sell, "8.302", "100", "GTC", 83_020_000, 16_604_000, 373_590},
		} {
			submitNativeRelease(ctx, t, c, book, o)
		}
		for i := range 30 {
			a := fmt.Sprintf("release-depth-%02d", i)
			submitNativeRelease(ctx, t, c, book, releaseCmd{a, "order-" + a, models.Sell, "1", "101", "GTC", 10_100_000, 2_020_000, 45_450})
		}
		if maker := submitNativeRelease(ctx, t, c, book, releaseCmd{"release-buyer-first", "release-bid-one", models.Buy, "3.302", "100", "IOC", 33_020_000, 6_604_000, 148_590}); maker != priorOrder {
			t.Fatal("older equal-price ask was skipped")
		}
		after, e := c.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil || len(after.Orders) != 32 || len(after.Lots) != 2 {
			t.Fatalf("first release stage %d orders/%d lots: %v", len(after.Orders), len(after.Lots), e)
		}
		verifyRest(t, after, 500_000_000, 2)
		t.Fatal("first matcher received a wallet acknowledgement instead of being killed while it was withheld")

	case "second":
		if len(snap.Orders) != 32 || len(snap.Lots) != 2 {
			t.Fatal("restart lost native Book depth or original fill lots")
		}
		verifyRest(t, snap, 500_000_000, 2)
		var effect RecoveryReceipt
		var count int
		for _, r := range snap.Receipts {
			if r.Kind == "execute" {
				effect = r
				count++
			}
		}
		if count != 1 || effect.EvidenceID == "" {
			t.Fatal("lost-ACK effect is not uniquely represented")
		}
		r, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effect.EffectID, Symbol: releaseSymbol, EvidenceID: effect.EvidenceID})
		if e != nil || !r.Replayed {
			t.Fatalf("lost-ACK replay after matcher restart: %v", e)
		}

		if maker := submitNativeRelease(ctx, t, c, book, releaseCmd{"release-buyer-second", "release-bid-two", models.Buy, "2", "100", "IOC", 20_000_000, 4_000_000, 90_000}); maker != priorOrder {
			t.Fatal("restored price/time priority changed")
		}
		after, e := c.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil || len(after.Orders) != 32 || len(after.Lots) != 4 {
			t.Fatalf("post-restore native fill mismatch: %v", e)
		}
		verifyRest(t, after, 300_000_000, 3)
	case "third":
		blocked := releaseCmd{"release-maker-first", "release-during-drain", models.Sell, "1", "100", "GTC", 10_000_000, 2_000_000, 45_000}.request()
		if _, e := c.Execute(ctx, blocked); e == nil {
			t.Fatal("draining admitted new exposure")
		}
		if len(snap.Orders) != 32 || len(snap.Lots) != 4 {
			t.Fatal("second restart dropped remaining orders/lots")
		}
		verifyRest(t, snap, 300_000_000, 3)
		if o, e := book.Engine.Cancel(priorOrder); e != nil || o == nil {
			t.Fatalf("cancel actual restored Book: %v", e)
		}
		cmd := Command{Version: 2, Kind: "cancel", EffectID: "release-cancel-oldest", Symbol: releaseSymbol, OrderID: priorOrder, UserID: "release-maker-first", ExpectedVersion: 3}
		if out, e := c.Execute(ctx, cmd); e != nil || out.Replayed {
			t.Fatalf("release exact owned remainder: %v", e)
		}
		if out, e := c.Execute(ctx, cmd); e != nil || !out.Replayed {
			t.Fatalf("native cancel replay: %v", e)
		}
		end, e := c.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil || len(end.Orders) != 31 || len(end.Lots) != 4 {
			t.Fatalf("wallet cancel affected a committed lot or other order: %v", e)
		}
		var got int64
		for _, o := range end.Orders {
			if o.OrderID == priorOrder {
				t.Fatal("canceled owned order still appears")
			}
			if o.OrderID == laterOrder {
				got = o.QuantityRaw
			}
		}
		if got != 830_200_000 {
			t.Fatal("cancel touched next equal price ask")
		}
		if o, e := book.Engine.Cancel(laterOrder); e != nil || o == nil {
			t.Fatalf("cancel actual next equal-price order: %v", e)
		}
		q := Command{Version: 2, Kind: "cancel", EffectID: "release-cancel-next", Symbol: releaseSymbol, OrderID: laterOrder, UserID: "release-maker-second", ExpectedVersion: 1}
		if _, e := c.Execute(ctx, q); e != nil {
			t.Fatal(e)
		}
		// Match and settle an actual verified reduce-only pair in the
		// restarted engine after new admissions have been disabled.
		var long, short RecoveryLot
		const oldQty = 330_200_000
		for _, l := range snap.Lots {
			if l.UserID == "release-buyer-first" && l.Side == "LONG" && l.QuantityRaw == oldQty {
				long = l
			}
			if l.UserID == "release-maker-first" && l.Side == "SHORT" && l.QuantityRaw == oldQty {
				short = l
			}
		}
		if long.LotID == "" || short.LotID == "" {
			t.Fatal("recovered opening lots lost their close capacity")
		}
		sell, sb, e := book.RecoveredReduceOnly("old-reduce-sell", long.UserID, long.LotID, fixedpoint.Fixed(oldQty), fixedpoint.FromInt64(100))
		if e != nil {
			t.Fatal(e)
		}
		buy, bb, e := book.RecoveredReduceOnly("old-reduce-buy", short.UserID, short.LotID, fixedpoint.Fixed(oldQty), fixedpoint.FromInt64(100))
		if e != nil {
			t.Fatal(e)
		}
		for _, b := range []Binding{sb, bb} {
			if e = book.Settlement.Bind(b); e != nil {
				t.Fatal(e)
			}
		}
		// Temporary, exclusively owned passive leg, not a recoverable
		// customer resting-reducer feature.
		sell.Type = models.Limit
		sell.TimeInForce = models.GTC
		if _, o, e := book.Engine.SubmitSnapshot(sell); e != nil || o == nil || o.Status != models.StatusOpen {
			t.Fatalf("native generation-bound reduction did not rest: %v", e)
		}
		if trades, o, e := book.Engine.SubmitSnapshot(buy); e != nil || o == nil || len(trades) != 1 || o.Status != models.StatusFilled {
			t.Fatalf("draining blocked resolved native reduction: %v", e)
		}
		snap, e = c.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil || len(snap.Orders) != 30 || len(snap.Lots) != 2 {
			t.Fatalf("resolved reduction did not close both exact lots: %v", e)
		}
	default:
		t.Fatal("unknown release process fixture")
	}
}
func TestNativeFuturesV2ReleaseRebuildAcrossMatcherProcesses(t *testing.T) {
	dsn, dir := os.Getenv("BITDX_V2_WALLET_DSN"), os.Getenv("BITDX_V2_WALLET_DIR")
	if dsn == "" || dir == "" {
		t.Skip("requires private native V2 runner")
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil || cfg.ConnConfig.Host != dir || cfg.ConnConfig.User != "bitdx_wallet_v2" ||
		len(cfg.ConnConfig.Fallbacks) != 0 || !strings.HasPrefix(cfg.ConnConfig.Database, "bitdx_wallet_v2_") {
		t.Fatal("not purpose-built release runner")
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("unsafe release path")
	}
	ctx, stop := context.WithTimeout(context.Background(), 80*time.Second)
	defer stop()
	admin, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close()
	if _, e = admin.Exec(ctx, "CREATE DATABASE bitdx_wallet_v2_release"); e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Database = "bitdx_wallet_v2_release"
	releaseDSN := fmt.Sprintf("host=%s port=%d dbname=bitdx_wallet_v2_release user=bitdx_wallet_v2 sslmode=disable", dir, cfg.ConnConfig.Port)
	users := releaseUsers()
	origin, key, stopWallet := startWallet(t, ctx, dir, releaseDSN, users...)
	defer stopWallet()
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	for _, ddl := range []string{statestore.Schema, settlejournal.Schema, clientorder.Schema} {
		if _, e = db.Exec(ctx, ddl, pgx.QueryExecModeSimpleProtocol); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(ctx, `INSERT INTO engine_state_meta(id,generation,last_flush_at) VALUES(1,7,now())`); e != nil {
		t.Fatal(e)
	}
	for _, a := range users {
		if e = seed(ctx, db, a); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = db.Exec(ctx, `INSERT INTO engine_state_orders(order_id,symbol,market,account_id,open,order_json,ver)
 VALUES('legacy-rest-keep','LEGACY-BI2XUSD','FUTURES','release-grandfathered',true,'{}',1)`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_policies(policy_id,symbol,max_leverage,open_maker_rate,open_taker_rate,bankruptcy_rate,reserve_rate,profit_cap_rate,profit_enabled,maintenance_rate)
 VALUES($1,$2,50,45000,45000,2000000,2000000,20000000,true,500000)`, releasePolicy, releaseSymbol); e != nil {
		t.Fatal(e)
	}
	signed, e := NewClient(origin, key)
	if e != nil {
		t.Fatal(e)
	}
	defer signed.Close()
	deny := releaseCmd{"release-maker-first", "release-off-assert", models.Sell, "1", "100", "GTC", 10_000_000, 2_000_000, 45_000}.request()
	if _, e = signed.Execute(ctx, deny); e == nil {
		t.Fatal("schema-only startup enabled a new release reserve")
	}
	activation := exec.CommandContext(ctx, os.Getenv("BITDX_V2_WALLET_HELPER"), "-test.run", "^TestIsolatedLabFuturesV2ActivateManifestSubprocess$")
	activation.Dir = dir
	activation.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_RELEASE_ACTIVATION_TEST=1", "BITDX_V2_WALLET_DSN=" + releaseDSN,
		"BITDX_V2_RELEASE_MANIFEST_TEST=" + releaseManifest, "BITDX_V2_RELEASE_SYMBOL_TEST=" + releaseSymbol, "BITDX_V2_RELEASE_POLICY_TEST=" + releasePolicy, "BITDX_V2_WALLET_USERS=" + strings.Join(users, ",")}
	if out, e := activation.CombinedOutput(); e != nil {
		t.Fatalf("isolated activation fixture: %v %s", e, out)
	}
	deny = releaseCmd{"release-grandfathered", "release-old-user-assert", models.Sell, "1", "100", "GTC", 10_000_000, 2_000_000, 45_000}.request()
	if _, e = signed.Execute(ctx, deny); e == nil {
		t.Fatal("legacy resting position was silently enrolled")
	}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	backend, _ := url.Parse(origin)
	proxy := httputil.NewSingleHostReverseProxy(backend)
	released := make(chan struct{})
	var ackTaken atomic.Bool
	var recoveryContinuations atomic.Int64
	proxy.ModifyResponse = func(res *http.Response) error {
		if res.Request.URL.Path == BookRecoveryPath && res.StatusCode == http.StatusOK && res.Request.Header.Get(recoveryCursorHead) != "" {
			recoveryContinuations.Add(1)
		}
		if res.StatusCode == 200 && res.Request.Method == http.MethodPost &&
			strings.HasPrefix(res.Request.Header.Get("Idempotency-Key"), "v2-fill:") &&
			ackTaken.CompareAndSwap(false, true) {
			// This response follows the authority's durable commit. Signal
			// the test on its wallet side before passing any ACK bytes to
			// the matching process, then wait for its forced termination.
			if e := os.WriteFile(filepath.Join(dir, "release-first-committed"), []byte("PASS\n"), 0600); e != nil {
				return e
			}
			select {
			case <-released:
			case <-res.Request.Context().Done():
			}
			return errors.New("synthetic committed response withheld")
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }
	withheld := httptest.NewServer(proxy)
	defer withheld.Close()
	unlocked := false
	unblock := func() {
		if !unlocked {
			close(released)
			unlocked = true
		}
	}
	defer unblock()
	for _, phase := range []string{"first", "second", "third"} {
		if phase == "third" {
			drain := exec.CommandContext(ctx, os.Getenv("BITDX_V2_WALLET_HELPER"), "-test.run", "^TestIsolatedLabFuturesV2DrainManifestSubprocess$")
			drain.Dir = dir
			drain.Env = activation.Env
			if out, e := drain.CombinedOutput(); e != nil {
				t.Fatalf("drain fixture: %v %s", e, out)
			}
		}
		cmd := exec.CommandContext(ctx, executable, "-test.run", "^TestV2ReleaseBookProcessChild$", "-test.v")
		cmd.Dir = dir
		childOrigin := withheld.URL
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_RELEASE_BOOK_CHILD=" + phase, "BITDX_V2_WALLET_DIR=" + dir,
			"BITDX_V2_WALLET_DSN=" + releaseDSN, "BITDX_V2_WALLET_SECRET=" + key, "BITDX_V2_RELEASE_WALLET_TEST=" + childOrigin}
		var output bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &output
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		exit := make(chan error, 1)
		go func() { exit <- cmd.Wait() }()
		if phase == "first" {
			marker := filepath.Join(dir, "release-first-committed")
			deadline := time.After(18 * time.Second)
			tick := time.NewTicker(30 * time.Millisecond)
			var known bool
			for !known {
				select {
				case e = <-exit:
					tick.Stop()
					t.Fatalf("matcher exited before durable marker: %v %s", e, output.String())
				case <-deadline:
					tick.Stop()
					_ = cmd.Process.Kill()
					<-exit
					t.Fatalf("matcher never produced durable marker: %s", output.String())
				case <-tick.C:
					if raw, readErr := os.ReadFile(marker); readErr == nil {
						known = string(raw) == "PASS\n"
					}
				}
			}
			tick.Stop()
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			unblock()
			if !ackTaken.Load() {
				t.Fatal("no committed wallet output was intercepted")
			}

			if e = <-exit; e == nil {
				t.Fatal("expected actual matcher process termination")
			}
		} else {
			if e = <-exit; e != nil {
				t.Fatalf("separate matcher %s failed: %v %s", phase, e, output.String())
			}
			t.Log(strings.TrimSpace(output.String()))
		}
	}
	if n := recoveryContinuations.Load(); n < 30 {
		t.Fatalf("native recovery did not actually traverse many small signed pages: %d", n)
	}
	// Deliberately violate the fixture's single-writer assumption between
	// page zero and the remaining data using an actual wallet cancellation.
	// Later pages are drawn from the frozen cut; seal must fence the complete
	// stale cut, and the next fresh discovery sees the committed cancellation.
	raceProxy := httputil.NewSingleHostReverseProxy(backend)
	var injected atomic.Bool
	var pinnedPages atomic.Int64
	raceProxy.ModifyResponse = func(res *http.Response) error {
		if res.Request.URL.Path != BookRecoveryPath || res.StatusCode != http.StatusOK {
			return nil
		}
		if res.Request.Header.Get(recoveryCursorHead) != "" {
			pinnedPages.Add(1)
			return nil
		}
		if !injected.CompareAndSwap(false, true) {
			return errors.New("unexpected second fresh scan")
		}
		c := Command{Version: 2, Kind: "cancel", EffectID: "recovery-race-cancel", Symbol: releaseSymbol,
			OrderID: "order-release-depth-00", UserID: "release-depth-00", ExpectedVersion: 1}
		_, e := signed.Execute(res.Request.Context(), c)
		return e
	}
	racing := httptest.NewServer(raceProxy)
	defer racing.Close()
	staleReader, e := NewClient(racing.URL, key)
	if e != nil {
		t.Fatal(e)
	}
	defer staleReader.Close()
	stale, e := staleReader.FetchBookRecovery(ctx, releaseSymbol)
	var drift *HTTPError
	if !errors.As(e, &drift) || drift.Status != http.StatusConflict || !reflect.DeepEqual(stale, RecoverySnapshot{}) ||
		!injected.Load() || pinnedPages.Load() < 5 {
		t.Fatalf("interleaved genuine writer did not fence signed pages at seal: %v pinned=%d", e, pinnedPages.Load())
	}
	fresh, e := signed.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil || !fresh.Verified || fresh.Seal == nil || len(fresh.Orders) != 29 {
		t.Fatalf("fresh discovery failed to see durable cancellation after fenced scan: %v", e)
	}
	for _, o := range fresh.Orders {
		if o.OrderID == "order-release-depth-00" {
			t.Fatal("fresh signed cut still included the cancelled order")
		}
	}

	checkNativeRestrictionCrash(t, ctx, executable, dir, releaseDSN, origin, key, db)
	checkNativeMarketRestriction(t, ctx, origin, key, db)
	checkNativeAuthoritativeWindowRisk(t, ctx, origin, key, db)

	// Last isolation proof: new unresolved immutable evidence must fence
	// another restart, not be silently dropped, refunded, or published.
	if _, e = db.Exec(ctx, `INSERT INTO futures_v2_evidence(evidence_id,kind,payload) VALUES('release-proof-unsettled','matching',jsonb_build_object('symbol',$1::text))`, releaseSymbol); e != nil {
		t.Fatal(e)
	}
	if _, e = signed.FetchBookRecovery(ctx, releaseSymbol); e == nil {
		t.Fatal("recovery exposed state despite unresolved matching proof")
	} else {
		var code *HTTPError
		if !errors.As(e, &code) || code.Status != 409 {
			t.Fatalf("unresolved recovery not definitively fenced: %v", e)
		}
	}
	var oldStill bool
	if e = db.QueryRow(ctx, `SELECT open FROM engine_state_orders WHERE order_id='legacy-rest-keep'`).Scan(&oldStill); e != nil || !oldStill {
		t.Fatal("recovery touched the legacy Book")
	}
}
