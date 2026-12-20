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
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/marketdata"
	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

const pendingCrashIncident = "funded-gap-survives-owner-crash"
const pendingCrashOrder = "still-owned-open-after-gap"
const pendingCrashPayer = "release-maker-second"
const pendingCrashWinner = "release-maker-first"
const pendingCrashDebtor = "release-buyer-first"
const pendingCrashOther = "release-buyer-second"

func TestNativeV2PendingGapOwnerChild(t *testing.T) {
	phase := os.Getenv("BITDX_V2_PENDING_OWNER_PHASE")
	if phase == "" {
		t.Skip("owned pending crash fixture only")
	}
	dir, dsn := os.Getenv("BITDX_V2_WALLET_DIR"), os.Getenv("BITDX_V2_WALLET_DSN")
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil || cfg.ConnConfig.Host != dir || cfg.ConnConfig.Database != "bitdx_wallet_v2_mark_pending_sigkill" ||
		cfg.ConnConfig.User != "bitdx_wallet_v2" || len(cfg.ConnConfig.Fallbacks) != 0 || !strings.HasPrefix(filepath.Base(dir), "bitdx-wallet-v2-") {
		t.Fatal("not purpose-built pending crash fixture")
	}
	ctx, done := context.WithTimeout(context.Background(), 25*time.Second)
	defer done()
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
	switch phase {
	case "execute":
		release, e := lockRestrictedOwner(dir, releaseSymbol)
		if e != nil {
			t.Fatal(e)
		}
		defer release()
		snap, e := c.FetchBookRecovery(ctx, releaseSymbol)
		if e != nil {
			t.Fatal(e)
		}
		b, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Engine.Stop()
		var long, short RecoveryLot
		for _, l := range snap.Lots {
			switch l.UserID {
			case pendingCrashDebtor:
				long = l
			case pendingCrashWinner:
				short = l
			}
		}
		if long.LotID == "" || short.LotID == "" || len(snap.Lots) != 4 || len(snap.Orders) != 1 {
			t.Fatal("opening positions didn't restore")
		}
		q, px := fixedpoint.FromInt64(4), fixedpoint.MustFromString("85.5")
		maker, k, e := b.RecoveredReduceOnly("actual-pre-crash-reduce", short.UserID, short.LotID, q, px)
		if e != nil {
			t.Fatal(e)
		}
		maker.Type, maker.TimeInForce = models.Limit, models.GTC
		if e = b.Settlement.Bind(k); e != nil {
			t.Fatal(e)
		}
		if tds, o, e := b.Engine.SubmitSnapshot(maker); e != nil || len(tds) != 0 || o == nil || o.Status != models.StatusOpen {
			t.Fatalf("missing genuine crossing order: %v", e)
		}
		md := marketdata.NewService()
		md.Register(releaseSymbol, models.Futures, b.Engine)
		md.RecordTrade(releaseSymbol, models.Futures, fixedpoint.FromInt64(85), q, time.Now())
		p := markFixturePolicy{MarkRiskApproval{releaseSymbol, releasePolicy, 500000, time.Now().Add(20 * time.Second)}}
		_, e = b.executeFixtureMarkedGap(ctx, md, p, MarkedGapPlan{long.LotID, maker.ID, pendingCrashIncident})
		t.Fatalf("original owner got a response instead of dying after actual wallet commit: %v", e)
	case "restore":
		r, e := RestorePendingRestrictedMarket(ctx, releaseSymbol, dir, pgProofs{db}, c)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Stop()
		q, ok := r.PendingRecovery()
		if !ok || q.WindowID != "native-mark-window" || q.WindowVersion != 1 || q.PendingCount != 1 || q.LiabilityRaw != 18_000_000 ||
			q.EscrowRaw != 18_000_000 || !r.engine.IsHalted() || len(r.recovered.lots) != 2 || len(r.engine.AllOrders()) != 1 {
			t.Fatalf("actual pending restricted recovery changed the exact view: %+v", q)
		}
		for _, l := range r.recovered.lots {
			if l.UserID != pendingCrashOther && l.UserID != pendingCrashPayer || l.QuantityRaw != 400_000_000 || l.RiskRaw != 40_000_000 || l.FeeRaw != 8_000_000 {
				t.Fatalf("fresh restricted process changed surviving lot: %+v", l)
			}
		}
		if _, e = RestorePendingRestrictedMarket(ctx, releaseSymbol, dir, pgProofs{db}, c); !errors.Is(e, ErrMarketFundingHalt) {
			t.Fatalf("a second process-owner attempt could reacquire the book: %v", e)
		}
		if e = r.Submit(&models.Order{Symbol: releaseSymbol, Market: models.Futures}); !errors.Is(e, ErrMarketRiskRestricted) {
			t.Fatal("new risk entered halted cold restart")
		}
		if v, e := r.CancelOwned(ctx, releaseSymbol, pendingCrashOther, pendingCrashOrder, 1); e != nil || v.WindowID != q.WindowID || v.Version != 2 || len(r.engine.AllOrders()) != 0 {
			t.Fatalf("scoped owner cancel did not survive pending cold restart: %+v %v", v, e)
		}
	default:
		t.Fatal("unexpected pending crash phase")
	}
}

func TestNativeV2RealGapPendingAcrossMatcherSigkill(t *testing.T) {
	ctx, db, c, done := setupNativeMarkedGap(t, "pending-sigkill", 18_000_000)
	defer done()
	snap, e := c.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil {
		t.Fatal(e)
	}
	b, e := RestoreVerifiedBook(ctx, snap, pgProofs{db}, c)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Engine.Stop()
	for _, o := range []releaseCmd{
		{pendingCrashWinner, "pending-pair1-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000},
		{pendingCrashDebtor, "pending-pair1-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000},
		{pendingCrashPayer, "pending-pair2-short", models.Sell, "4", "100", "GTC", 40_000_000, 8_000_000, 180_000},
		{pendingCrashOther, "pending-pair2-long", models.Buy, "4", "100", "IOC", 40_000_000, 8_000_000, 180_000},
		{pendingCrashOther, pendingCrashOrder, models.Buy, "1", "80", "GTC", 8_000_000, 1_600_000, 36_000},
	} {
		submitNativeRelease(ctx, t, c, b, o)
	}
	b.Engine.Stop()
	cfg := db.Config().ConnConfig
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable", cfg.Host, cfg.Port, cfg.Database, cfg.User)
	origin := strings.TrimSuffix(c.url, SettlementPath)
	backend, e := url.Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	proxy := httputil.NewSingleHostReverseProxy(backend)
	held := make(chan string, 1)
	unblock := make(chan struct{})
	var once atomic.Bool
	proxy.ModifyResponse = func(r *http.Response) error {
		effect := r.Request.Header.Get("Idempotency-Key")
		if r.StatusCode == http.StatusOK && strings.HasPrefix(effect, "v2-fill:") && once.CompareAndSwap(false, true) {
			held <- effect
			select {
			case <-unblock:
			case <-r.Request.Context().Done():
			}
			return errors.New("original matching acknowledgement deliberately withheld")
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }
	behind := httptest.NewServer(proxy)
	defer behind.Close()
	defer close(unblock)
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	child := func(phase, endpoint string, output *bytes.Buffer) *exec.Cmd {
		cmd := exec.CommandContext(ctx, executable, "-test.run", "^TestNativeV2PendingGapOwnerChild$", "-test.v")
		cmd.Dir = cfg.Host
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + cfg.Host, "BITDX_V2_PENDING_OWNER_PHASE=" + phase,
			"BITDX_V2_WALLET_DIR=" + cfg.Host, "BITDX_V2_WALLET_DSN=" + dsn, "BITDX_V2_WALLET_SECRET=" + c.secret, "BITDX_V2_RELEASE_WALLET_TEST=" + endpoint}
		cmd.Stdout, cmd.Stderr = output, output
		return cmd
	}
	var output bytes.Buffer
	original := child("execute", behind.URL, &output)
	if e = original.Start(); e != nil {
		t.Fatal(e)
	}
	waited := make(chan error, 1)
	go func() { waited <- original.Wait() }()
	var effect string
	select {
	case effect = <-held:
	case e = <-waited:
		t.Fatalf("original matcher exited before durable actual execution: %v %s", e, output.String())
	case <-ctx.Done():
		_ = original.Process.Kill()
		<-waited
		t.Fatal("matcher never reached committed gap")
	}
	if e = original.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = <-waited
	var processFailure *exec.ExitError
	if !errors.As(e, &processFailure) || processFailure.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("no real matcher SIGKILL: %v", e)
	}
	var version int64
	var archived int
	if e = db.QueryRow(ctx, `SELECT i.version,(SELECT count(*) FROM futures_v2_window_gap_origins WHERE effect_id=$1)
 FROM futures_v2_incidents i WHERE i.incident_id=$2 AND i.state='PENDING' AND i.loss_raw=18000000`, effect, pendingCrashIncident).Scan(&version, &archived); e != nil || version != 1 || archived != 1 {
		t.Fatalf("durable original pending gap missing after kill: %d/%d %v", version, archived, e)
	}
	if _, e = c.FetchBookRecovery(ctx, releaseSymbol); e == nil {
		t.Fatal("ordinary Book recovered across unresolved gap")
	}
	before, _, e := walletRow(ctx, db, pendingCrashWinner)
	if e != nil || before != 139_820_000 {
		t.Fatalf("payee received money before settlement: %d %v", before, e)
	}
	blocked := Command{Version: 2, Kind: "recover-window", EffectID: "not-sealed-payout-attempt", Symbol: releaseSymbol, WindowID: "native-mark-window", ExpectedVersion: 2}
	if _, e = c.Execute(ctx, blocked); e == nil {
		t.Fatal("unsealed restricted recovery authorized a payout")
	}
	output.Reset()
	if e = child("restore", origin, &output).Run(); e != nil {
		t.Fatalf("fresh restricted owner could not recover: %v %s", e, output.String())
	}
	paid, _, e := walletRow(ctx, db, pendingCrashWinner)
	if e != nil || paid != before {
		t.Fatalf("restart/cancel paid unsettled liability: %d %v", paid, e)
	}
	// Treasury owner still carries an independent $48 live position lock in
	// this fixture, so exercise the approved seal separately from the 2-lot
	// payout helper, which expects no unrelated lock on that actor.
	actual := strings.TrimPrefix(effect, "v2-fill:")
	replay, e := c.Execute(ctx, Command{Version: 2, Kind: "execute", EffectID: effect, Symbol: releaseSymbol, EvidenceID: actual, IncidentID: pendingCrashIncident})
	if e != nil || !replay.Replayed {
		t.Fatalf("lost original receipt after cold pending restart: %+v %v", replay, e)
	}
	sealAndPayNativeMarkedGapWithOwnedPosition(t, ctx, db, c, pendingCrashWinner, 18_000_000, 99_820_000, 48_000_000)
	complete, e := c.FetchBookRecovery(ctx, releaseSymbol)
	if e != nil || len(complete.Lots) != 2 || len(complete.Orders) != 0 {
		t.Fatalf("post-payout recovery touched the unrelated position or resurrected a canceled order: %v", e)
	}
}
