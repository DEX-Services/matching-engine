//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestNativeFuturesV2NonzeroPnLHasNoFundedExit(t *testing.T) {
	testNativeOrdinaryPnL(t, 0, false)
}

func TestNativeFuturesV2NonzeroPnLWithDedicatedFunding(t *testing.T) {
	testNativeOrdinaryPnL(t, 20_000_000, false)
}

func TestNativeFuturesV2OrdinaryExcessFundsLaterExactFill(t *testing.T) {
	testNativeOrdinaryPnL(t, 20_000_000, true)
}

// This amount is only a fixture input, not a configured production default
// or a recommendation for any particular contract's funding allocation.
func TestNativeFuturesV2ProposedClearingAmountRehearsal(t *testing.T) {
	testNativeOrdinaryPnL(t, 100_000_000_000, true)
}

func testNativeOrdinaryPnL(t *testing.T, initialRaw int64, exerciseExcess bool) {
	t.Helper()
	prefunded := initialRaw > 0
	clearingTotal := int64(100_000_000)
	if initialRaw > clearingTotal {
		clearingTotal += initialRaw
	}
	dsn, dir := os.Getenv("BITDX_V2_WALLET_DSN"), os.Getenv("BITDX_V2_WALLET_DIR")
	if dsn == "" || dir == "" {
		t.Skip("requires private native V2 runner")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Host != dir || cfg.ConnConfig.User != "bitdx_wallet_v2" ||
		len(cfg.ConnConfig.Fallbacks) != 0 || !strings.HasPrefix(cfg.ConnConfig.Database, "bitdx_wallet_v2_") {
		t.Fatal("wrong disposable wallet runner")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("unsafe wallet fixture")
	}
	ctx, done := context.WithTimeout(context.Background(), 60*time.Second)
	defer done()
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := "bitdx_wallet_v2_nonzero"
	if prefunded {
		name = "bitdx_wallet_v2_normal_prefund"
	}
	if exerciseExcess {
		name = "bitdx_wallet_v2_ordinary_excess"
	}
	if initialRaw == 100_000_000_000 {
		name = "bitdx_wallet_v2_proposed_target"
	}
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = name
	testDSN := fmt.Sprintf("host=%s port=%d dbname=%s user=bitdx_wallet_v2 sslmode=disable", dir, cfg.ConnConfig.Port, name)
	origin, key, stopWallet := startWallet(t, ctx, dir, testDSN)
	defer stopWallet()
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const A, B, C, D, E, F = "native-26", "native-27", "native-28", "native-29", "native-24", "native-23"
	users := []string{A, B, C, D}
	if exerciseExcess {
		users = append(users, E, F)
	}
	for _, a := range users {
		if err = seed(ctx, db, a); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(ctx, `INSERT INTO public.futures_v2_policies
 (policy_id,symbol,max_leverage,open_maker_rate,open_taker_rate,bankruptcy_rate,reserve_rate,profit_cap_rate,profit_enabled,maintenance_rate)
 VALUES ($1,$2,50,45000,45000,2000000,2000000,20000000,true,500000)`, policy, testSymbol); err != nil {
		t.Fatal(err)
	}
	const clearing = "native-25"
	if prefunded {
		if err = seed(ctx, db, clearing); err != nil {
			t.Fatal(err)
		}
		if clearingTotal != 100_000_000 {
			r, e := db.Exec(ctx, `UPDATE user_balances SET "BI2XUSD"=$1 WHERE user_id=$2 AND market_type='FUTURES' AND "BI2XUSD_locked"=0 AND "BI2XUSD"=100000000`, clearingTotal, clearing)
			if e != nil || r.RowsAffected() != 1 {
				t.Fatalf("synthetic unrestricted seed did not match: %v", e)
			}
		}
		helper := exec.CommandContext(ctx, os.Getenv("BITDX_V2_WALLET_HELPER"), "-test.run", "^TestIsolatedLabFuturesV2AllocateOrdinaryClearingSubprocess$")
		helper.Dir = dir
		helper.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_ORDINARY_ALLOC_TEST=1",
			"BITDX_V2_WALLET_DSN=" + testDSN, "BITDX_V2_WALLET_USERS=" + strings.Join(append([]string{clearing}, users...), ","),
			"BITDX_V2_ORDINARY_SYMBOL=" + testSymbol, "BITDX_V2_ORDINARY_OWNER=" + clearing, fmt.Sprintf("BITDX_V2_ORDINARY_AMOUNT_RAW=%d", initialRaw)}
		if exerciseExcess {
			helper.Env = append(helper.Env, "BITDX_V2_WALLET_ORDINARY_HOLD_EXCESS=1")
		}
		if out, e := helper.CombinedOutput(); e != nil {
			t.Fatalf("ordinary synthetic custodian setup: %v %s", e, out)
		}
		tt, ll, e := walletRow(ctx, db, clearing)
		if e != nil || tt != clearingTotal || ll != initialRaw {
			t.Fatalf("clearing allocation did not hold the requested synthetic amount: %d %d %v", tt, ll, e)
		}
	}
	c, err := NewClient(origin, key)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s, err := NewSettlement(ctx, testSymbol, pgProofs{db}, c)
	if err != nil {
		t.Fatal(err)
	}
	book := s.NewBook()
	defer book.Stop()

	q := fixedpoint.FromInt64(1)
	open := func(buyer, seller string, price int64) (string, string) {
		t.Helper()
		ask, bid := "ordinary-ask-"+seller, "ordinary-bid-"+buyer
		px := fixedpoint.FromInt64(price)
		for _, leg := range []struct {
			order, user, dir string
			side             models.OrderSide
		}{{ask, seller, "SHORT", models.Sell}, {bid, buyer, "LONG", models.Buy}} {
			leverage := int64(10)
			if prefunded && leg.user == C {
				leverage = 2
			}
			cm := Command{Version: 2, Kind: "reserve", EffectID: "reserve:" + leg.order, Symbol: testSymbol, PolicyID: policy, OrderID: leg.order,
				UserID: leg.user, Side: leg.dir, Leverage: leverage, QtyRaw: int64(q), LimitPriceRaw: int64(px), MaxPriceRaw: int64(px),
				RiskRaw: price * 1_000_000 / leverage, FeeRaw: price * 20_000, OpeningRaw: price * 450}
			if _, err = c.Execute(ctx, cm); err != nil {
				t.Fatal(err)
			}
			if err = s.Bind(Binding{leg.order, leg.user, "lot-" + leg.user, leg.side, 1, q, false}); err != nil {
				t.Fatal(err)
			}
		}
		rest := order(ask, seller, models.Sell, "1", true, false)
		rest.Price = px
		if ts, o, e := book.SubmitSnapshot(rest); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
			t.Fatalf("synthetic opening maker did not rest: %v", e)
		}
		take := order(bid, buyer, models.Buy, "1", false, false)
		take.Price = px
		trades, _, e := book.SubmitSnapshot(take)
		if e != nil || len(trades) != 1 {
			t.Fatalf("synthetic opening match missing: %v", e)
		}
		return allocatedLot("lot-"+buyer, trades[0].ID), allocatedLot("lot-"+seller, trades[0].ID)
	}
	longA, shortC := open(A, C, 80)
	longD, shortB := open(D, B, 100)
	var longE, shortF string
	if exerciseExcess {
		longE, shortF = open(E, F, 110)
	}
	// A realizes +30 and B -10, exactly B's own risk margin. The other
	// contracts are still open, so their unrealized -20 is not funded cash.
	const aSell, bBuy = "ordinary-reduce-sell", "ordinary-reduce-buy"
	if err = s.Bind(Binding{aSell, A, longA, models.Sell, 1, q, true}); err != nil {
		t.Fatal(err)
	}
	if err = s.Bind(Binding{bBuy, B, shortB, models.Buy, 1, q, true}); err != nil {
		t.Fatal(err)
	}
	x := order(bBuy, B, models.Buy, "1", true, true)
	x.Price = fixedpoint.FromInt64(110)
	if ts, o, e := book.SubmitSnapshot(x); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
		t.Fatalf("synthetic B reduce did not rest: %v", e)
	}
	y := order(aSell, A, models.Sell, "1", false, true)
	y.Price = x.Price
	trades, _, rejected := book.SubmitSnapshot(y)
	if prefunded {
		if rejected != nil || len(trades) != 1 || trades[0].Price != fixedpoint.FromInt64(110) {
			t.Fatalf("prefunded true match: %v, %d", rejected, len(trades))
		}
		effect := effectFor(trades[0].ID)
		r, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effect, Symbol: testSymbol, EvidenceID: trades[0].ID})
		if e != nil || !r.Replayed {
			t.Fatalf("ordinary funding receipt did not replay: %+v %v", r, e)
		}
		assertBalance := func(user string, want, lock int64) {
			t.Helper()
			tt, ll, e := walletRow(ctx, db, user)
			if e != nil || tt != want || ll != lock {
				t.Fatalf("%s got %d/%d want %d/%d: %v", user, tt, ll, want, lock, e)
			}
		}
		assertBalance(clearing, clearingTotal-20_000_000, initialRaw-20_000_000)
		assertBalance(A, 129_914_500, 0)
		assertBalance(B, 89_905_500, 0)
		if exerciseExcess {
			// Third pair entered at 110. Closing E long against C short
			// gives 30 in net cash against a 20 outstanding advance.
			closePair := func(buyer, seller, buyLot, sellLot, ref string) string {
				t.Helper()
				buyID, sellID := ref+"-buy", ref+"-sell"
				if e = s.Bind(Binding{buyID, buyer, buyLot, models.Buy, 1, q, true}); e != nil {
					t.Fatal(e)
				}
				if e = s.Bind(Binding{sellID, seller, sellLot, models.Sell, 1, q, true}); e != nil {
					t.Fatal(e)
				}
				buy := order(buyID, buyer, models.Buy, "1", true, true)
				sell := order(sellID, seller, models.Sell, "1", false, true)
				buy.Price, sell.Price = x.Price, x.Price
				if ts, o, e := book.SubmitSnapshot(buy); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
					t.Fatalf("%s close did not rest: %v", ref, e)
				}
				ts, o, e := book.SubmitSnapshot(sell)
				if e != nil || len(ts) != 1 || o == nil || o.Status != models.StatusFilled || ts[0].Price != x.Price {
					t.Fatalf("%s ordinary close did not commit: %v (%d fills)", ref, e, len(ts))
				}
				id := effectFor(ts[0].ID)
				r, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: id, Symbol: testSymbol, EvidenceID: ts[0].ID})
				if e != nil || !r.Replayed {
					t.Fatalf("%s ordinary settlement replay: %+v %v", ref, r, e)
				}
				return id
			}
			assertClearing := func(effect string, wantSurplus, wantPhysicalDelta, wantSurplusDelta int64) {
				t.Helper()
				var initial, current, surplus, delta, surplusDelta int64
				if e := db.QueryRow(ctx, `SELECT initial_raw,remaining_raw,surplus_raw FROM futures_v2_ordinary_clearing WHERE symbol=$1`, testSymbol).Scan(&initial, &current, &surplus); e != nil || initial != initialRaw || current != initialRaw || surplus != wantSurplus {
					t.Fatalf("unexpected prefund/surplus: %d/%d/%d %v", initial, current, surplus, e)
				}
				if e := db.QueryRow(ctx, `SELECT delta_raw,surplus_delta_raw FROM futures_v2_ordinary_clearing_postings WHERE effect_id=$1`, effect).Scan(&delta, &surplusDelta); e != nil || delta != wantPhysicalDelta || surplusDelta != wantSurplusDelta {
					t.Fatalf("unexpected cash/surplus posting: %d/%d %v", delta, surplusDelta, e)
				}
			}
			effect := closePair(C, E, shortC, longE, "ordinary-surplus")
			assertClearing(effect, 10_000_000, 30_000_000, 10_000_000)
			assertBalance(clearing, clearingTotal+10_000_000, initialRaw+10_000_000)
			assertBalance(C, 69_914_500, 0)
			assertBalance(E, 99_901_000, 0)
			// The remaining match owes 10. It uses that same-contract
			// settled surplus without opening up the prefund a second time.
			effect = closePair(F, D, shortF, longD, "ordinary-surplus-spend")
			assertClearing(effect, 0, -10_000_000, -10_000_000)
			assertBalance(clearing, clearingTotal, initialRaw)
			assertBalance(D, 109_905_500, 0)
			assertBalance(F, 99_901_000, 0)
			return
		}
		const cBuy, dSell = "later-c-reduce", "later-d-reduce"
		if e = s.Bind(Binding{cBuy, C, shortC, models.Buy, 1, q, true}); e != nil {
			t.Fatal(e)
		}
		if e = s.Bind(Binding{dSell, D, longD, models.Sell, 1, q, true}); e != nil {
			t.Fatal(e)
		}
		cp := order(cBuy, C, models.Buy, "1", true, true)
		cp.Price = x.Price
		dp := order(dSell, D, models.Sell, "1", false, true)
		dp.Price = x.Price
		if ts, o, e := book.SubmitSnapshot(cp); e != nil || len(ts) != 0 || o == nil || o.Status != models.StatusOpen {
			t.Fatalf("later prefunded maker: %v", e)
		}
		if ts, _, e := book.SubmitSnapshot(dp); e != nil || len(ts) != 1 {
			t.Fatalf("later actual positive clearing leg: %v %d", e, len(ts))
		}
		assertBalance(clearing, clearingTotal, initialRaw)
		assertBalance(C, 69_914_500, 0)
		assertBalance(D, 109_905_500, 0)
		return
	}
	var h *HTTPError
	if len(trades) != 0 || !errors.As(rejected, &h) || h.Status != 409 {
		t.Fatalf("ordinary cross-entry exit published trades or skipped wallet funding gate: %v, %d", rejected, len(trades))
	}
	var evidence string
	err = db.QueryRow(ctx, `SELECT evidence_id FROM public.futures_v2_evidence WHERE kind='matching'
 AND payload->>'buyLotId'=$1 AND payload->>'sellLotId'=$2 AND payload->>'qtyRaw'='100000000' AND payload->>'priceRaw'='11000000000'`,
		shortB, longA).Scan(&evidence)
	if err != nil {
		t.Fatalf("actual native match attempt lacked immutable proof: %v", err)
	}
	effect := effectFor(evidence)
	if _, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effect, Symbol: testSymbol, EvidenceID: evidence}); !errors.As(e, &h) || h.Status != 409 {
		t.Fatalf("exact rejected proof did not fail closed on replay: %v", e)
	}
	var receipt, cash, claims, treasury int
	err = db.QueryRow(ctx, `SELECT (SELECT count(*) FROM futures_v2_receipts WHERE effect_id=$1),
 (SELECT count(*) FROM futures_v2_cash_audit WHERE effect_id=$1),
 (SELECT count(*) FROM futures_v2_executions WHERE effect_id=$1),
 (SELECT count(*) FROM platform_treasury_entries WHERE trade_ref=$1)`, effect).Scan(&receipt, &cash, &claims, &treasury)
	if err != nil || receipt+cash+claims+treasury != 0 {
		t.Fatalf("rejected ordinary exit had financial effects: %v, %d/%d/%d/%d", err, receipt, cash, claims, treasury)
	}
	for _, p := range []struct {
		user, lot string
		entry     int64
	}{{A, longA, 80}, {C, shortC, 80}, {B, shortB, 100}, {D, longD, 100}} {
		total, locked, e := walletRow(ctx, db, p.user)
		if e != nil || total != 100_000_000-p.entry*450 || locked != p.entry*120_000 {
			t.Fatalf("wallet reserves/cash moved for a rejected ordinary exit: %v", e)
		}
		var version, qty, risk, fee int64
		if e = db.QueryRow(ctx, `SELECT version,qty_raw,risk_raw,fee_raw FROM futures_v2_lots WHERE lot_id=$1`, p.lot).Scan(&version, &qty, &risk, &fee); e != nil ||
			version != 1 || qty != int64(q) || risk != p.entry*100_000 || fee != p.entry*20_000 {
			t.Fatalf("the owned risk/fee reserve or lot changed on a rejected exit: %v", e)
		}
	}
}
