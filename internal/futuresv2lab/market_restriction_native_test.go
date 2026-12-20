//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/models"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The fixture provides synthetic window authority only. Every cancellation
// actually goes through signed Dex-Backend V2 and the real standard wallet.
type fixtureWindowAuthority struct {
	state   RestrictedWindow
	commit  *Client
	last    atomic.Int64
	unknown bool
}

func (f *fixtureWindowAuthority) CurrentRestrictedWindow(_ context.Context, _ string) (RestrictedWindow, error) {
	if f.unknown {
		return RestrictedWindow{}, ErrMarketWindowProof
	}
	return f.state, nil
}

func (f *fixtureWindowAuthority) CommitWindowCancellation(ctx context.Context, w RestrictedWindow, c Command) (Result, error) {
	if w != f.state || c.Symbol != w.Symbol || c.Kind != "cancel" || c.ExpectedVersion <= 0 {
		return Result{}, ErrMarketWindowProof
	}
	f.last.Add(1)
	return f.commit.Execute(ctx, c)
}

func checkNativeMarketRestriction(t *testing.T, ctx context.Context, origin, key string, db *pgxpool.Pool) {
	t.Helper()
	back, e := url.Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	p := httputil.NewSingleHostReverseProxy(back)
	var withheld atomic.Bool
	var lost atomic.Int64
	p.ModifyResponse = func(r *http.Response) error {
		if withheld.Load() && r.StatusCode == http.StatusOK && strings.HasPrefix(r.Request.Header.Get("Idempotency-Key"), "risk-cancel:") {
			lost.Add(1)
			return errors.New("synthetic signed wallet commit acknowledgement withheld")
		}
		return nil
	}
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }
	srv := httptest.NewServer(p)
	defer srv.Close()
	wallet, e := NewClient(srv.URL, key)
	if e != nil {
		t.Fatal(e)
	}
	defer wallet.Close()
	now := time.Now()
	window := RestrictedWindow{Symbol: releaseSymbol, ID: "synthetic-remaining-funding-window", Revision: 2, Unresolved: true,
		ObservedAt: now, ExpiresAt: now.Add(25 * time.Second)}
	auth := &fixtureWindowAuthority{state: window, commit: wallet, unknown: true}
	m, e := RestoreRestrictedMarket(ctx, releaseSymbol, pgProofs{db}, wallet, auth, auth)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Stop()

	if !m.engine.IsHalted() || len(m.engine.AllOrders()) != 28 {
		t.Fatal("restored tagged book did not start quarantined")
	}
	o := &models.Order{Symbol: releaseSymbol, Market: models.Futures}
	if e = m.Submit(o); !errors.Is(e, ErrMarketRiskRestricted) {
		t.Fatalf("new exposure not rejected: %v", e)
	}
	o.ReduceOnly = true
	if e = m.Submit(o); !errors.Is(e, ErrMarketFundingHalt) {
		t.Fatalf("reduce-only flag granted wallet funding: %v", e)
	}
	o.Symbol = "LEGACY-BI2XUSD"
	if e = m.Submit(o); !errors.Is(e, ErrMarketScope) {
		t.Fatalf("unrelated market touched: %v", e)
	}
	if n, e := m.Enforce(ctx); n != 0 || !errors.Is(e, ErrMarketWindowProof) || auth.last.Load() != 0 {
		t.Fatalf("unknown authority swept native orders: %d %v", n, e)
	}
	// Remote/foreign actor and stale revision do not even touch the
	// standard wallet; an authenticated owner can cancel despite the halt.
	const a, oid = "release-depth-01", "order-release-depth-01"
	if _, e = m.CancelOwned(ctx, releaseSymbol, "release-depth-02", oid, 1); !errors.Is(e, ErrMarketScope) {
		t.Fatal(e)
	}
	if _, e = m.CancelOwned(ctx, releaseSymbol, a, oid, 2); !errors.Is(e, ErrMarketScope) {
		t.Fatal(e)
	}
	if _, e = m.CancelOwned(ctx, "LEGACY-BI2XUSD", a, oid, 1); !errors.Is(e, ErrMarketScope) {
		t.Fatal(e)
	}
	withheld.Store(true)
	if _, e = m.CancelOwned(ctx, releaseSymbol, a, oid, 1); !errors.Is(e, ErrMarketCancellationPending) || lost.Load() != 2 {
		t.Fatalf("lost acknowledgements became a local release: %v", e)
	}
	if _, ok := m.engine.OrderByID(oid); !ok || !m.engine.IsHalted() {
		t.Fatal("unreconciled order left quarantine")
	}
	var state string
	var v int64
	if e = db.QueryRow(ctx, `SELECT state,version FROM futures_v2_orders WHERE order_id=$1`, oid).Scan(&state, &v); e != nil || state != "CANCELED" || v != 2 {
		t.Fatalf("fixture never committed the original cancel: %s %d %v", state, v, e)
	}
	withheld.Store(false)
	r, e := m.CancelOwned(ctx, releaseSymbol, a, oid, 1)
	if e != nil || !r.Replayed || r.Version != 2 {
		t.Fatalf("same stable owner cancel did not reconcile: %+v %v", r, e)
	}
	if _, ok := m.engine.OrderByID(oid); ok {
		t.Fatal("confirmed cancel still on halted book")
	}
	if same, e := m.CancelOwned(ctx, releaseSymbol, a, oid, 1); e != nil || same.EffectID != r.EffectID || !same.Replayed {
		t.Fatalf("exact confirmation replay was not stable: %+v %v", same, e)
	}
	var cause int
	if e = db.QueryRow(ctx, `SELECT count(*) FROM futures_v2_cash_audit WHERE effect_id=$1`, r.EffectID).Scan(&cause); e != nil || cause != 1 {
		t.Fatalf("owner cancel caused more than one real wallet effect: %d %v", cause, e)
	}
	_, locked, e := walletRow(ctx, db, a)
	if e != nil || locked != 0 {
		t.Fatalf("owned prior opening hold was not released exactly: %d %v", locked, e)
	}
	_, otherLocked, e := walletRow(ctx, db, "release-depth-02")
	if e != nil || otherLocked != 12_165_450 {
		t.Fatalf("owner action touched another user's hold: %d %v", otherLocked, e)
	}

	auth.unknown = false
	auth.state.Symbol = "LEGACY-BI2XUSD"
	if n, e := m.Enforce(ctx); n != 0 || !errors.Is(e, ErrMarketWindowProof) || auth.last.Load() != 0 {
		t.Fatalf("wrong-window write: %d %v", n, e)
	}
	auth.state = window
	checkNativeAuthoritativeWindowRisk(t, ctx, origin, key, db)
	w, e := wallet.CurrentRestrictedWindow(ctx, releaseSymbol)
	if e != nil {
		t.Fatalf("actual signed exact window: %v", e)
	}
	m.reader, m.sweep = wallet, wallet
	// A stale guarded write may never use the valid member's scope.
	stale := Command{Version: 2, Kind: "cancel", EffectID: "stale-window-authority-nothing-changed", Symbol: releaseSymbol,
		OrderID: "order-release-depth-02", UserID: "release-depth-02", ExpectedVersion: 1, WindowID: w.ID, WindowVersion: w.Revision + 1}
	if _, e = wallet.Execute(ctx, stale); e == nil {
		t.Fatal("wrong window version accepted")
	}
	window = w
	if n, e := m.Enforce(ctx); n != 27 || e != nil {
		t.Fatalf("durable exact-window sweep did not cancel exact same-contract remainders: %d %v", n, e)
	}
	if len(m.engine.AllOrders()) != 0 || !m.engine.IsHalted() {
		t.Fatal("sweep left executable liquidity or resumed")
	}
	var lots, canceled int
	if e = db.QueryRow(ctx, `SELECT (SELECT count(*) FROM futures_v2_lots WHERE symbol=$1 AND qty_raw>0),
 (SELECT count(*) FROM futures_v2_receipts WHERE receipt->>'symbol'=$1 AND receipt->>'kind'='cancel' AND receipt->>'windowId'=$2)`,
		releaseSymbol, window.ID).Scan(&lots, &canceled); e != nil || lots != 2 || canceled != 27 {
		t.Fatalf("durable sweep did not preserve lots/exact window scope: %d/%d %v", lots, canceled, e)
	}
}

func checkNativeRestrictionCrash(t *testing.T, ctx context.Context, executable, dir, dsn, origin, key string, db *pgxpool.Pool) {
	t.Helper()
	target, e := url.Parse(origin)
	if e != nil {
		t.Fatal(e)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	release := make(chan struct{})
	commit := make(chan string, 1)
	var held atomic.Bool
	proxy.ModifyResponse = func(r *http.Response) error {
		effect := r.Request.Header.Get("Idempotency-Key")
		if !strings.HasPrefix(effect, "risk-cancel:") || r.StatusCode != http.StatusOK || !held.CompareAndSwap(false, true) {
			return nil
		}
		commit <- effect
		select {
		case <-release:
		case <-r.Request.Context().Done():
		}
		return errors.New("synthetic wallet confirmation lost before matcher shutdown")
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) }
	srv := httptest.NewServer(proxy)
	defer srv.Close()
	defer close(release)
	cmd := exec.CommandContext(ctx, executable, "-test.run", "^TestV2ReleaseBookProcessChild$", "-test.v")
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "BITDX_V2_RELEASE_BOOK_CHILD=restriction-crash",
		"BITDX_V2_WALLET_DIR=" + dir, "BITDX_V2_WALLET_DSN=" + dsn, "BITDX_V2_WALLET_SECRET=" + key, "BITDX_V2_RELEASE_WALLET_TEST=" + srv.URL}
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	exit := make(chan error, 1)
	go func() { exit <- cmd.Wait() }()
	var effect string
	select {
	case effect = <-commit:
	case e := <-exit:
		t.Fatalf("restricted matcher exited before the wallet committed: %v %s", e, logs.String())
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		<-exit
		t.Fatal("restricted cancellation never reached commit")
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	e = <-exit
	var exitFailure *exec.ExitError
	if !errors.As(e, &exitFailure) || !exitFailure.ProcessState.Sys().(syscall.WaitStatus).Signaled() {
		t.Fatalf("restriction test did not kill a real matcher: %v", e)
	}
	c, e := NewClient(origin, key)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r, e := RestoreRestrictedMarket(ctx, releaseSymbol, pgProofs{db}, c, nil, nil)
	if e != nil {
		t.Fatalf("fresh restricted restore after lost ACK: %v", e)
	}
	defer r.Stop()
	if _, ok := r.engine.OrderByID("order-release-depth-29"); ok || !r.engine.IsHalted() || len(r.engine.AllOrders()) != 28 {
		t.Fatal("a committed cancellation returned to the new process or halt was lost")
	}
	var state string
	var n int
	if e = db.QueryRow(ctx, `SELECT state,(SELECT count(*) FROM futures_v2_cash_audit WHERE effect_id=$2) FROM futures_v2_orders WHERE order_id=$1`,
		"order-release-depth-29", effect).Scan(&state, &n); e != nil || state != "CANCELED" || n != 1 {
		t.Fatalf("durable cancel/restart state did not agree: %s %d %v", state, n, e)
	}
	// No stale absent order can be written through quarantine. The exact
	// original signed effect remains replayable without applying it again.
	if _, e = r.CancelOwned(ctx, releaseSymbol, "release-depth-29", "order-release-depth-29", 1); !errors.Is(e, ErrMarketScope) {
		t.Fatalf("old absent order unexpectedly reentered the local Book: %v", e)
	}
	replay, e := c.Execute(ctx, Command{Version: 2, Kind: "cancel", EffectID: effect, Symbol: releaseSymbol, OrderID: "order-release-depth-29",
		UserID: "release-depth-29", ExpectedVersion: 1})
	if e != nil || !replay.Replayed || replay.EffectID != effect {
		t.Fatalf("exact original signed wallet receipt is not durable: %+v %v", replay, e)
	}
}

func checkNativeAuthoritativeWindowRisk(t *testing.T, ctx context.Context, origin, key string, db *pgxpool.Pool) {
	t.Helper()
	c, e := NewClient(origin, key)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if v, e := c.FetchWindowRisk(ctx, releaseSymbol); e != nil || v.Enabled || v.Restricted || v.PendingWindows != 0 {
		t.Fatalf("default window scope was not disabled: %+v %v", v, e)
	}
	if v, e := c.FetchWindowRisk(ctx, "LEGACY-BI2XUSD"); e == nil || v != (WalletWindowRisk{}) {
		t.Fatalf("wrong market received a window status: %+v %v", v, e)
	}
	noAuth, e := http.NewRequestWithContext(ctx, http.MethodGet, origin+WindowRiskPath+"?symbol="+releaseSymbol, nil)
	if e != nil {
		t.Fatal(e)
	}
	resp, e := c.http.Do(noAuth)
	if e != nil {
		t.Fatal(e)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthenticated status returned %d", resp.StatusCode)
	}
	// Trusted disposable database fixture supplies an unresolved loss;
	// this tests real store-derived status/halt, not a live loss proof or
	// price feed. A status body does not authorize handling its funds.
	x, e := db.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer x.Rollback(ctx)
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO futures_v2_window_scopes(symbol) VALUES ($1)`, []any{releaseSymbol}},
		{`INSERT INTO futures_v2_windows(window_id,symbol,first_seq,through_seq,cap_version,cap_raw,state,version)
 VALUES('native-restriction-status-window',$1,1001,1001,1,20000000,'OPEN',1)`, []any{releaseSymbol}},
		{`INSERT INTO futures_v2_incidents(incident_id,symbol,debtor_user_id,beneficiary_user_id,loss_raw,cap_rate_raw,cap_enabled,policy_id,state,version)
 VALUES('native-restriction-status-loss',$1,'release-depth-03','release-depth-04',5000000,20000000,true,$2,'PENDING',1)`, []any{releaseSymbol, releasePolicy}},
		{`INSERT INTO futures_v2_evidence(evidence_id,kind,payload)
 VALUES('native-restriction-status-proof','window-status-fixture',jsonb_build_object('symbol',$1::text))`, []any{releaseSymbol}},
		{`INSERT INTO futures_v2_window_losses(window_id,incident_id,evidence_id,event_seq)
 VALUES('native-restriction-status-window','native-restriction-status-loss','native-restriction-status-proof',1001)`, nil},
	} {
		if _, e = x.Exec(ctx, stmt.sql, stmt.args...); e != nil {
			t.Fatal(e)
		}
	}
	if e = x.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	if v, e := c.FetchWindowRisk(ctx, releaseSymbol); e != nil || !v.Enabled || !v.Restricted || v.PendingWindows != 1 {
		t.Fatalf("real committed pending window did not select restriction: %+v %v", v, e)
	}
	// Preserve fail-closed recovery. There is no adapter that can turn the
	// status into a reset, filtered snapshot, or funded execution authority.
	r, e := RestoreRestrictedMarket(ctx, releaseSymbol, pgProofs{db}, c, nil, nil)
	var h *HTTPError
	if r != nil || !errors.As(e, &h) || h.Status != http.StatusConflict {
		t.Fatalf("pending loss booted a tradable or partial Book: %v", e)
	}
}
