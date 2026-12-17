package integration_test

// Positive-path lifecycle integration on an isolated, disposable PostgreSQL
// instance. The fixture uses only normal starts and graceful SIGTERM stops.
// It stages a valid pending release with the same durable journal API used
// by ordinary wallet cleanup, not by interrupting any application operation.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/backendclient"
	"github.com/dex/matching-engine/internal/clientorder"
	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/dex/matching-engine/internal/models"
	"github.com/dex/matching-engine/internal/settlejournal"
	"github.com/dex/matching-engine/internal/settlement"
	"github.com/jackc/pgx/v5/pgxpool"
)

const fixtureEngineSecret = "synthetic-reservation-lifecycle-fixture"

type plannedQAProcess struct {
	cmd  *exec.Cmd
	log  string
	done chan error
}

func startPlannedQAProcess(t *testing.T, executable, label string, env []string) *plannedQAProcess {
	t.Helper()
	home := t.TempDir()
	cmd := exec.Command(executable)
	cmd.Dir = home // No project .env or service files.
	cmd.Env = append([]string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}, env...)
	log := filepath.Join(home, label+".log")
	file, err := os.Create(log)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	cmd.Stdout, cmd.Stderr = file, file
	if err = cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", label, err)
	}
	p := &plannedQAProcess{cmd: cmd, log: log, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait(); close(p.done) }()
	t.Cleanup(func() {
		if err := p.stop(); err != nil {
			t.Errorf("graceful cleanup: %v", err)
		}
		if t.Failed() {
			b, _ := os.ReadFile(p.log)
			if len(b) > 3000 {
				b = b[len(b)-3000:]
			}
			t.Logf("%s diagnostic tail: %s", label, b)
		}
	})
	return p
}

func (p *plannedQAProcess) stop() error {
	select {
	case err := <-p.done:
		return err // Also nil when already stopped and consumed.
	default:
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	select {
	case err := <-p.done:
		return err
	case <-time.After(15 * time.Second):
		return errors.New("fixture process did not shut down gracefully")
	}
}

func localFixtureAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func localFixtureRequest(client *http.Client, method, address, path string) (int, []byte, error) {
	req, err := http.NewRequest(method, "http://"+address+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("X-Engine-Secret", fixtureEngineSecret)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

func TestPlannedRestartReplaysDurableSpotReleaseExactlyOnce(t *testing.T) {
	if os.Getenv("DEX_POSITIVE_LIFECYCLE") != "1" {
		t.Skip("needs explicit opt-in to the isolated lifecycle fixture")
	}
	dsn := os.Getenv("DEX_TEMP_PG_URL")
	dbURL, err := url.Parse(dsn)
	if err != nil || dbURL == nil || dbURL.Scheme != "postgresql" ||
		dbURL.Host != "127.0.0.1:15439" || dbURL.User == nil || dbURL.User.Username() != "qa" ||
		dbURL.Path != "/postgres" || len(dbURL.Query()) != 1 || dbURL.Query().Get("sslmode") != "disable" {
		t.Fatal("refusing to use anything except the dedicated loopback PostgreSQL fixture")
	}
	engineBin, walletBin := os.Getenv("DEX_POSITIVE_ENGINE_BIN"), os.Getenv("DEX_POSITIVE_BACKEND_BIN")
	if engineBin != "/work/bin/engine" || walletBin != "/work/bin/backend" {
		t.Fatal("expected the two isolated fixture binaries")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("cannot open disposable PostgreSQL fixture")
	}
	defer pool.Close()
	engineAddr, backendAddr := localFixtureAddress(t), localFixtureAddress(t)
	for backendAddr == engineAddr {
		backendAddr = localFixtureAddress(t)
	}
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	defer client.CloseIdleConnections()
	wait := func(label string, ready func() bool) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			if ready() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s not ready", label)
	}
	_, port, err := net.SplitHostPort(backendAddr)
	if err != nil {
		t.Fatal(err)
	}
	startPlannedQAProcess(t, walletBin, "synthetic-wallet", []string{
		"POSTGRES_SERVICE_URI=" + dsn, "PORT=" + port,
		"MATCHING_ENGINE_URL=http://" + engineAddr,
		"ENGINE_SHARED_SECRET=" + fixtureEngineSecret, "JWT_SECRET=synthetic-lifecycle-jwt",
	})
	wait("wallet migrations", func() bool {
		code, _, _ := localFixtureRequest(client, http.MethodGet, backendAddr, "/healthz")
		return code == http.StatusOK
	})
	// This existing service schema is required for client-ID protected
	// submissions against a brand-new test database.
	if _, err := pool.Exec(ctx, clientorder.Schema); err != nil {
		t.Fatal(err)
	}
	const owner = "planned-release-fixture-owner"
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, wallet_address, wallet_type)
		VALUES ($1, '0x0000000000000000000000000000000000000046', 'test')`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_balances (user_id, market_type, "BI2XUSD", "BI2X")
		VALUES ($1, 'SPOT', 1000000000, 10000000)`, owner); err != nil {
		t.Fatal(err)
	}
	startEngine := func(applySchema bool) *plannedQAProcess {
		t.Helper()
		env := []string{
			"POSTGRES_SERVICE_URI=" + dsn, "POSTGRES_HOST=127.0.0.1",
			"ENGINE_HTTP_ADDR=" + engineAddr, "DEX_BACKEND_URL=http://" + backendAddr,
			"DEX_BACKEND_ENGINE_SECRET=" + fixtureEngineSecret,
		}
		if applySchema {
			env = append(env, "ENGINE_APPLY_SCHEMA=1")
		}
		app := startPlannedQAProcess(t, engineBin, "synthetic-engine", env)
		wait("verified engine startup", func() bool {
			code, body, _ := localFixtureRequest(client, http.MethodGet, engineAddr, "/admin/recovery/status")
			var status struct{ Ready, Verified bool }
			return code == http.StatusOK && json.Unmarshal(body, &status) == nil && status.Ready && status.Verified
		})
		return app
	}
	readWallet := func() [4]string {
		t.Helper()
		var row [4]string
		if err := pool.QueryRow(ctx, `SELECT "BI2XUSD"::text, "BI2XUSD_locked"::text, "BI2X"::text, "BI2X_locked"::text
			FROM user_balances WHERE user_id=$1 AND market_type='SPOT'`, owner).
			Scan(&row[0], &row[1], &row[2], &row[3]); err != nil {
			t.Fatal(err)
		}
		return row
	}

	first := startEngine(true)
	order := url.Values{"account": {owner}, "symbol": {"BI2X-BI2XUSD"}, "market": {"SPOT"}, "type": {"LIMIT"},
		"side": {"BUY"}, "price": {"90"}, "qty": {"1"}, "clientOrderId": {"ordinary-resting-fixture"}}
	code, body, err := localFixtureRequest(client, http.MethodPost, engineAddr, "/order?"+order.Encode())
	var open struct{ OrderID string }
	if code != http.StatusOK || err != nil || json.Unmarshal(body, &open) != nil || open.OrderID == "" {
		t.Fatalf("could not establish the unrelated resting hold: %d %s", code, body)
	}
	want := readWallet()
	if want[1] == "0" {
		t.Fatal("the unrelated resting order did not reserve funds")
	}
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}

	// Construct a normal, complete journal fixture while both this engine
	// and its order writers are stopped. Lock only synthetic wallet funds
	// through the supported wallet client; the durable API records the
	// exact unfilled reservation and gives us optional delivery work,
	// which this fixture intentionally leaves pending for startup.
	t.Setenv("DEX_BACKEND_URL", "http://"+backendAddr)
	t.Setenv("DEX_BACKEND_ENGINE_SECRET", fixtureEngineSecret)
	wallet := backendclient.New()
	journal := settlejournal.New(pool)
	proof := settlement.NewFuturesSettlement(nil, wallet, nil, nil)
	proof.SetJournal(journal)
	amount := fixedpoint.MustFromString("17.234567")
	fixtureOrder := &models.Order{ID: "planned-unused-hold", AccountID: owner, Market: models.Spot, Type: models.FOK,
		Status: models.StatusCancelled, SpotHold: &models.SpotOrderHold{Remaining: amount}}
	if err := wallet.LockMarketIdempotent(ctx, owner, "SPOT", "BI2XUSD", backendclient.ToRawUnits(amount), fixtureOrder.ID); err != nil {
		t.Fatal(err)
	}
	if finish, err := proof.PrepareSpotFOKRejectUnlock(ctx, fixtureOrder, "BI2XUSD", amount); err != nil || finish == nil {
		t.Fatalf("could not construct valid pending release: %v", err)
	}
	rows, err := journal.ListUnresolved(ctx)
	if err != nil || len(rows) != 1 || rows[0].State != settlejournal.StatePending {
		t.Fatalf("expected one valid pending release, rows=%d: %v", len(rows), err)
	}
	effect := rows[0].EffectID
	walletReceipts := func() int {
		t.Helper()
		var receiptCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM internal_idempotency_keys WHERE key=$1`, effect).Scan(&receiptCount); err != nil {
			t.Fatal(err)
		}
		return receiptCount
	}
	oldLock, err := strconv.ParseInt(want[1], 10, 64)
	releaseRaw, rawErr := strconv.ParseInt(backendclient.ToRawUnits(amount), 10, 64)
	if err != nil || rawErr != nil {
		t.Fatal("invalid fixture wallet amount")
	}
	if staged := readWallet(); staged[0] != want[0] || staged[2] != want[2] || staged[3] != want[3] ||
		staged[1] != strconv.FormatInt(oldLock+releaseRaw, 10) || walletReceipts() != 0 {
		t.Fatalf("expected the exact pending owned hold and no release receipt, got %v", staged)
	}

	checkRecovery := func(stage string) {
		t.Helper()
		row, err := journal.Get(ctx, effect)
		if err != nil || row.State != settlejournal.StateApplied || walletReceipts() != 1 {
			t.Fatalf("%s did not prove exactly one applied release", stage)
		}
		if got := readWallet(); got != want {
			t.Fatalf("%s changed total funds or the unrelated hold: got %v, expected %v", stage, got, want)
		}
		code, body, err := localFixtureRequest(client, http.MethodGet, engineAddr, "/orders?account="+url.QueryEscape(owner))
		var active struct{ Orders []struct{ ID string } }
		if code != http.StatusOK || err != nil || json.Unmarshal(body, &active) != nil ||
			len(active.Orders) != 1 || active.Orders[0].ID != open.OrderID {
			t.Fatalf("%s did not preserve the unrelated resting order", stage)
		}
		t.Logf("%s: owned release applied once, unrelated resting order and hold preserved", stage)
	}

	second := startEngine(false)
	checkRecovery("first planned restart")
	if err := second.stop(); err != nil {
		t.Fatal(err)
	}
	third := startEngine(false)
	checkRecovery("second planned restart")
	if err := third.stop(); err != nil {
		t.Fatal(err)
	}
}
