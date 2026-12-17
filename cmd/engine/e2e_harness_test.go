package main

// Real-process end-to-end harness: builds the real matching-engine and
// Dex-Backend binaries, runs them as separate OS processes against an isolated
// temporary PostgreSQL database, and injects genuine faults:
//   - SIGKILL of the engine process,
//   - a TCP proxy that severs and refuses the engine's PostgreSQL connections,
//   - an HTTP proxy between engine and backend that forwards a settlement
//     request, lets the backend commit it, and then drops the response (a real
//     lost acknowledgement), optionally killing the engine at that instant.
//
// It needs DEX_TEMP_PG_URL (a database in a disposable cluster; /dexdb is
// refused) and DEX_E2E=1. Backend source defaults to ../../../Dex-Backend and
// can be set with DEX_BACKEND_SRC.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/dex/matching-engine/internal/clientorder"
)

const e2eSecret = "e2e-secret"

// tcpProxy forwards to target and can sever every connection and refuse new
// ones, simulating a database outage seen by the connected process.
type tcpProxy struct {
	ln      net.Listener
	target  string
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	refuse  atomic.Bool
	closing atomic.Bool
}

func newTCPProxy(t *testing.T, target string) *tcpProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go p.serve()
	t.Cleanup(func() {
		p.closing.Store(true)
		p.ln.Close()
		p.severAll()
	})
	return p
}

func (p *tcpProxy) addr() string { return p.ln.Addr().String() }

func (p *tcpProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

func (p *tcpProxy) severAll() {
	p.mu.Lock()
	for c := range p.conns {
		c.Close()
	}
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
}

// Cut severs all connections and refuses new ones until Restore.
func (p *tcpProxy) Cut() { p.refuse.Store(true); p.severAll() }

// Restore accepts connections again.
func (p *tcpProxy) Restore() { p.refuse.Store(false) }

func (p *tcpProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if p.refuse.Load() {
			c.Close()
			continue
		}
		go func() {
			up, err := net.DialTimeout("tcp", p.target, 10*time.Second)
			if err != nil {
				c.Close()
				return
			}
			p.track(c)
			p.track(up)
			go func() { _, _ = io.Copy(up, c); up.Close(); c.Close() }()
			_, _ = io.Copy(c, up)
			up.Close()
			c.Close()
		}()
	}
}

// faultProxy sits between the engine and the backend.
type faultProxy struct {
	// stopBeforeForward is a test-only interceptor that may stall a request
	// without letting the authoritative wallet see it. When true it terminates
	// the request rather than forwarding it after the test releases the stall.
	stopBeforeForward func(*http.Request) bool
	srv               *httptest.Server
	backend           string
	client            *http.Client
	// dropAck, when it returns true for a request path, makes the proxy forward
	// the request, wait for the backend's complete response, and then close the
	// connection to the caller without writing it.
	dropAck        func(path string) bool
	dropAckPayload func(path string, body []byte) bool
	// afterDrop runs once the response was discarded.
	afterDrop func()
	drops     atomic.Int32
	forwarded atomic.Int32
}

func (f *faultProxy) handle(w http.ResponseWriter, r *http.Request) {
	if f.stopBeforeForward != nil && f.stopBeforeForward(r) {
		http.Error(w, "test interrupted request before reaching wallet", http.StatusServiceUnavailable)
		return
	}
	body, _ := io.ReadAll(r.Body)
	req, _ := http.NewRequestWithContext(r.Context(), r.Method, f.backend+r.URL.RequestURI(), bytes.NewReader(body))
	req.Header = r.Header.Clone()
	resp, err := f.client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	f.forwarded.Add(1)
	if (f.dropAck != nil && f.dropAck(r.URL.Path)) ||
		(f.dropAckPayload != nil && f.dropAckPayload(r.URL.Path, body)) {
		f.drops.Add(1)
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, herr := hj.Hijack(); herr == nil {
				c.Close()
			}
		}
		if after := f.afterDrop; after != nil {
			after()
		}
		return
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

type e2eStack struct {
	t        *testing.T
	pgURL    *url.URL
	dbName   string
	direct   *pgxpool.Pool
	engPG    *tcpProxy
	bePG     *tcpProxy
	fault    *faultProxy
	engBin   string
	beBin    string
	engAddr  string
	beAddr   string
	engCmd   *exec.Cmd
	beCmd    *exec.Cmd
	engStart int
	logDir   string
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func e2eEnabled(t *testing.T) *url.URL {
	t.Helper()
	raw := os.Getenv("DEX_TEMP_PG_URL")
	if raw == "" || os.Getenv("DEX_E2E") != "1" {
		t.Skip("real-process E2E needs DEX_TEMP_PG_URL and DEX_E2E=1")
	}
	if strings.Contains(raw, "/dexdb") {
		t.Fatal("DEX_TEMP_PG_URL names live dexdb; refusing")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (s *e2eStack) dsn(host string) string {
	u := *s.pgURL
	u.Host = host
	u.Path = "/" + s.dbName
	return u.String()
}

func newE2EStack(t *testing.T) *e2eStack {
	t.Helper()
	u := e2eEnabled(t)
	s := &e2eStack{t: t, pgURL: u, dbName: "e2e_" + randHex(5), logDir: t.TempDir()}

	ctx := context.Background()
	admin, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+s.dbName); err != nil {
		admin.Close()
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		dctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if s.direct != nil {
			s.direct.Close()
		}
		if _, err := admin.Exec(dctx, "DROP DATABASE IF EXISTS "+s.dbName+" WITH (FORCE)"); err != nil {
			t.Errorf("drop database %s: %v", s.dbName, err)
		}
		admin.Close()
	})

	s.engPG = newTCPProxy(t, u.Host)
	s.bePG = newTCPProxy(t, u.Host)
	s.direct, err = pgxpool.New(ctx, s.dsn(u.Host))
	if err != nil {
		t.Fatal(err)
	}

	s.engBin, s.beBin = s.build()
	s.engAddr = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))
	s.beAddr = fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))

	s.fault = &faultProxy{backend: "http://" + s.beAddr, client: &http.Client{Timeout: 60 * time.Second}}
	s.fault.srv = httptest.NewServer(http.HandlerFunc(s.fault.handle))
	t.Cleanup(s.fault.srv.Close)
	t.Cleanup(s.stopAll)
	return s
}

func (s *e2eStack) build() (eng, be string) {
	s.t.Helper()
	// Prebuilt binaries (for running the whole suite next to PostgreSQL, where
	// database round trips are not dominated by network latency).
	if e, b := os.Getenv("DEX_E2E_ENGINE_BIN"), os.Getenv("DEX_E2E_BACKEND_BIN"); e != "" && b != "" {
		return e, b
	}
	dir := s.t.TempDir()
	eng = filepath.Join(dir, "engine")
	be = filepath.Join(dir, "backend")
	if out, err := exec.Command("go", "build", "-o", eng, ".").CombinedOutput(); err != nil {
		s.t.Fatalf("build engine: %v\n%s", err, out)
	}
	src := os.Getenv("DEX_BACKEND_SRC")
	if src == "" {
		src = "../../../Dex-Backend"
	}
	cmd := exec.Command("go", "build", "-o", be, "./cmd/server")
	cmd.Dir = src
	if out, err := cmd.CombinedOutput(); err != nil {
		s.t.Fatalf("build backend: %v\n%s", err, out)
	}
	return eng, be
}

func (s *e2eStack) startBackend() {
	s.t.Helper()
	log, _ := os.Create(filepath.Join(s.logDir, "backend.log"))
	cmd := exec.Command(s.beBin)
	cmd.Env = append(minimalEnv(),
		"POSTGRES_SERVICE_URI="+s.dsn(s.bePG.addr()),
		"JWT_SECRET=e2e-jwt", "ENGINE_SHARED_SECRET="+e2eSecret,
		"MATCHING_ENGINE_URL=http://"+s.engAddr,
		"PORT="+strings.Split(s.beAddr, ":")[1],
	)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		s.t.Fatalf("start backend: %v", err)
	}
	s.beCmd = cmd
	s.waitHTTP("http://"+s.beAddr+"/healthz", nil, 240*time.Second)
}

func (s *e2eStack) startEngine() {
	s.t.Helper()
	s.engStart++
	log, _ := os.Create(filepath.Join(s.logDir, fmt.Sprintf("engine-%d.log", s.engStart)))
	env := append(minimalEnv(),
		"POSTGRES_SERVICE_URI="+s.dsn(s.engPG.addr()),
		"POSTGRES_HOST=127.0.0.1",
		"DEX_BACKEND_URL="+s.fault.srv.URL, "DEX_BACKEND_ENGINE_SECRET="+e2eSecret,
		"ENGINE_HTTP_ADDR="+s.engAddr,
	)
	if s.engStart == 1 {
		env = append(env, "ENGINE_APPLY_SCHEMA=1")
	}
	cmd := exec.Command(s.engBin)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		s.t.Fatalf("start engine: %v", err)
	}
	s.engCmd = cmd
	go func() { _ = cmd.Wait() }()
}

// killEngine sends SIGKILL: no shutdown hooks, no flush, no cleanup.
func (s *e2eStack) killEngine() {
	if s.engCmd != nil && s.engCmd.Process != nil {
		_ = s.engCmd.Process.Kill()
		time.Sleep(500 * time.Millisecond)
	}
}

func (s *e2eStack) stopAll() {
	s.killEngine()
	if s.beCmd != nil && s.beCmd.Process != nil {
		_ = s.beCmd.Process.Kill()
	}
	if s.t.Failed() {
		entries, _ := os.ReadDir(s.logDir)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(s.logDir, e.Name()))
			if len(b) > 6000 {
				b = b[len(b)-6000:]
			}
			s.t.Logf("---- %s (tail) ----\n%s", e.Name(), b)
		}
	}
}

func (s *e2eStack) waitHTTP(u string, hdr map[string]string, timeout time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(time.Second)
	}
	s.t.Fatalf("%s not ready within %s", u, timeout)
}

func (s *e2eStack) engineURL(path string) string { return "http://" + s.engAddr + path }

func (s *e2eStack) engineDo(method, pathAndQuery string) (int, string) {
	s.t.Helper()
	req, _ := http.NewRequest(method, s.engineURL(pathAndQuery), nil)
	req.Header.Set("X-Engine-Secret", e2eSecret)
	resp, err := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

type recoveryStatus struct {
	State      string `json:"state"`
	Ready      bool   `json:"ready"`
	Verified   bool   `json:"verified"`
	Overridden bool   `json:"overridden"`
	FlushHold  bool   `json:"flushHold"`
	Detail     struct {
		GlobalIssues      []string            `json:"globalIssues"`
		AccountIssues     map[string][]string `json:"accountIssues"`
		HeldAccounts      []string            `json:"heldAccounts"`
		RestoredOrders    int                 `json:"restoredOrders"`
		RestoredPositions int                 `json:"restoredPositions"`
	} `json:"detail"`
}

func (s *e2eStack) status() (recoveryStatus, bool) {
	code, body := s.engineDo(http.MethodGet, "/admin/recovery/status")
	var st recoveryStatus
	if code != http.StatusOK || json.Unmarshal([]byte(body), &st) != nil {
		return st, false
	}
	return st, true
}

// waitSettled waits until startup recovery has finished: ready, and either
// verified or held with an explanation.
func (s *e2eStack) waitRecovered(timeout time.Duration) recoveryStatus {
	s.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if st, ok := s.status(); ok && st.Ready && (st.Verified || len(st.Detail.GlobalIssues) > 0 || len(st.Detail.HeldAccounts) > 0 || st.Overridden) {
			return st
		}
		time.Sleep(time.Second)
	}
	s.t.Fatalf("engine did not finish startup recovery within %s", timeout)
	return recoveryStatus{}
}

// startEngineVerified starts the engine and waits for verified recovery.
func (s *e2eStack) startEngineVerified() recoveryStatus {
	s.t.Helper()
	s.startEngine()
	s.waitHTTP(s.engineURL("/admin/recovery/status"), map[string]string{"X-Engine-Secret": e2eSecret}, 240*time.Second)
	return s.waitRecovered(240 * time.Second)
}

func (s *e2eStack) migrateClientOrders() {
	s.t.Helper()
	if _, err := s.direct.Exec(context.Background(), clientorder.Schema); err != nil {
		s.t.Fatalf("clientorder schema: %v", err)
	}
}

func (s *e2eStack) addUser(id string, fundsRaw string) {
	s.t.Helper()
	ctx := context.Background()
	if _, err := s.direct.Exec(ctx, `INSERT INTO users (id, wallet_address, wallet_type) VALUES ($1, $2, 'test')`, id, "0x"+id); err != nil {
		s.t.Fatalf("add user: %v", err)
	}
	if _, err := s.direct.Exec(ctx, `INSERT INTO user_balances (user_id, market_type, "BI2XUSD") VALUES ($1, 'FUTURES', $2::numeric)`, id, fundsRaw); err != nil {
		s.t.Fatalf("fund user: %v", err)
	}
}

// backendRow returns the backend's total and locked BI2XUSD (raw units, FUTURES).
func (s *e2eStack) backendRow(user string) (total, locked string) {
	s.t.Helper()
	if err := s.direct.QueryRow(context.Background(),
		`SELECT "BI2XUSD"::text, "BI2XUSD_locked"::text FROM user_balances WHERE user_id = $1 AND market_type = 'FUTURES'`,
		user).Scan(&total, &locked); err != nil {
		s.t.Fatalf("backend row %s: %v", user, err)
	}
	return total, locked
}

type engineAcct struct {
	Balance   string `json:"balance"`
	Reserved  string `json:"reserved"`
	Available string `json:"available"`
}

func (s *e2eStack) engineBalance(acct string) engineAcct {
	s.t.Helper()
	code, body := s.engineDo(http.MethodGet, "/admin/balance?account="+acct+"&asset=BI2XUSD&market=FUTURES")
	var b engineAcct
	if code != http.StatusOK || json.Unmarshal([]byte(body), &b) != nil {
		s.t.Fatalf("balance %s: %d %s", acct, code, body)
	}
	return b
}

type enginePos struct {
	Side, Size, EntryPrice, Margin string
}

func (s *e2eStack) enginePositions(acct string) []enginePos {
	s.t.Helper()
	code, body := s.engineDo(http.MethodGet, "/positions?account="+acct)
	var r struct {
		Futures []struct {
			Side       string `json:"side"`
			Size       string `json:"size"`
			EntryPrice string `json:"entryPrice"`
			Margin     string `json:"margin"`
		} `json:"futures"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &r) != nil {
		s.t.Fatalf("positions %s: %d %s", acct, code, body)
	}
	var out []enginePos
	for _, f := range r.Futures {
		out = append(out, enginePos{f.Side, f.Size, f.EntryPrice, f.Margin})
	}
	return out
}

type engineOrder struct {
	ID, Side, Price, Qty, Filled string
}

func (s *e2eStack) engineOrders(acct string) []engineOrder {
	s.t.Helper()
	code, body := s.engineDo(http.MethodGet, "/orders?account="+acct)
	var r struct {
		Orders []struct {
			ID     string `json:"id"`
			Side   string `json:"side"`
			Price  string `json:"price"`
			Qty    string `json:"qty"`
			Filled string `json:"filled"`
		} `json:"orders"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &r) != nil {
		s.t.Fatalf("orders %s: %d %s", acct, code, body)
	}
	var out []engineOrder
	for _, o := range r.Orders {
		out = append(out, engineOrder{o.ID, o.Side, o.Price, o.Qty, o.Filled})
	}
	return out
}

// place submits an order. orderType is LIMIT, IOC, FOK, MARKET.
func (s *e2eStack) place(acct, side, orderType, price, qty, clientID string) (int, string) {
	s.t.Helper()
	q := url.Values{}
	q.Set("account", acct)
	q.Set("symbol", "BTC-BI2XUSD")
	q.Set("market", "FUTURES")
	q.Set("side", side)
	q.Set("type", orderType)
	q.Set("price", price)
	q.Set("qty", qty)
	q.Set("leverage", "10")
	q.Set("marginMode", "isolated")
	if clientID != "" {
		q.Set("clientOrderId", clientID)
	}
	return s.engineDo(http.MethodPost, "/order?"+q.Encode())
}

func (s *e2eStack) journalCount(state string) int {
	s.t.Helper()
	var n int
	if err := s.direct.QueryRow(context.Background(), `SELECT count(*) FROM settlement_journal WHERE state = $1`, state).Scan(&n); err != nil {
		s.t.Fatalf("journal count: %v", err)
	}
	return n
}

func (s *e2eStack) fillKeyCount() int {
	s.t.Helper()
	var n int
	if err := s.direct.QueryRow(context.Background(), `SELECT count(*) FROM internal_idempotency_keys WHERE key LIKE 'settle-batch:%'`).Scan(&n); err != nil {
		s.t.Fatalf("idempotency count: %v", err)
	}
	return n
}
