package isolatedlabadmin

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dex/matching-engine/internal/isolatedlabstore"
	"github.com/jackc/pgx/v5/pgxpool"
)

type memory struct {
	sync.Mutex
	snap    map[string]isolatedlabstore.Snapshot
	effects map[string]isolatedlabstore.Request
	fail    bool
}

func setupMem() *memory {
	return &memory{snap: map[string]isolatedlabstore.Snapshot{}, effects: map[string]isolatedlabstore.Request{}}
}
func (m *memory) Seed(_ context.Context, s string, b json.RawMessage, _ map[string]int64) error {
	m.Lock()
	defer m.Unlock()
	if _, ok := m.snap[s]; ok {
		return isolatedlabstore.ErrConflict
	}
	m.snap[s] = isolatedlabstore.Snapshot{State: b}
	return nil
}
func (m *memory) Load(_ context.Context, s string) (isolatedlabstore.Snapshot, error) {
	m.Lock()
	defer m.Unlock()
	a, ok := m.snap[s]
	if !ok {
		return a, isolatedlabstore.ErrNotFound
	}
	return a, nil
}
func (m *memory) Apply(_ context.Context, r isolatedlabstore.Request) (isolatedlabstore.Result, error) {
	m.Lock()
	defer m.Unlock()
	if m.fail {
		return isolatedlabstore.Result{}, errors.New("synthetic write failure")
	}
	if _, ok := m.effects[r.EffectID]; ok {
		return isolatedlabstore.Result{}, isolatedlabstore.ErrConflict
	}
	s := m.snap[r.Stream]
	if s.Version != r.ExpectedVersion {
		return isolatedlabstore.Result{}, isolatedlabstore.ErrStale
	}
	s.Version++
	s.State = r.NextState
	m.snap[r.Stream] = s
	m.effects[r.EffectID] = r
	return isolatedlabstore.Result{Version: s.Version}, nil
}
func (m *memory) ReadEffect(_ context.Context, stream, id string) (isolatedlabstore.Request, isolatedlabstore.Result, error) {
	m.Lock()
	defer m.Unlock()
	r, ok := m.effects[id]
	if !ok || r.Stream != stream {
		return r, isolatedlabstore.Result{}, isolatedlabstore.ErrNotFound
	}
	return r, isolatedlabstore.Result{Version: r.ExpectedVersion + 1, Replayed: true}, nil
}

func testAuth(r *http.Request) (Principal, bool) {
	switch r.Header.Get("Authorization") {
	case "Lab admin-one":
		return Principal{"admin-one", true}, true
	case "Lab admin-two":
		return Principal{"admin-two", true}, true
	case "Lab reader":
		return Principal{"read-only", false}, true
	}
	return Principal{}, false
}

func call(h http.Handler, method, body, signed, browserHeader string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, Route, strings.NewReader(body))
	r.Header.Set("Authorization", signed)
	r.Header.Set("Content-Type", "application/json")
	if browserHeader != "" {
		r.Header.Set(browserHeader, "browser-value")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func testTransition(t *testing.T, s Store, realm string, enabled bool) {
	t.Helper()
	ctx := context.Background()
	a, e := Open(ctx, s, realm, enabled)
	if e != nil {
		t.Fatal(e)
	}
	a.now = func() time.Time { return time.Date(2026, 12, 20, 23, 12, 24, 0, time.FixedZone("IST", 19800)) }
	h := a.Handler(testAuth)
	read := call(h, "GET", "", "Lab admin-one", "")
	if read.Code != 200 || !strings.Contains(read.Body.String(), `"capRate":"0.20"`) || read.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("default: %d %s", read.Code, read.Body.String())
	}
	before, e := a.SnapshotForIncident(ctx, "before")
	if e != nil || before != (Policy{1, enabled, DefaultCap}) {
		t.Fatalf("old snapshot: %+v %v", before, e)
	}
	edit := `{"expectedVersion":1,"capRate":"0.25","requestId":"req-one"}`
	for _, v := range []struct {
		signed, header string
		should         int
	}{
		{"", "", 401}, {"Lab reader", "", 403}, {"Lab admin-one", "Origin", 401}, {"Lab admin-one", "Cookie", 401}, {"Lab admin-one", "Sec-Fetch-Site", 401},
	} {
		w := call(h, "PUT", edit, v.signed, v.header)
		if w.Code != v.should {
			t.Fatalf("privilege: %#v -> %d", v, w.Code)
		}
	}
	rates := []string{"1.00000001", "-0.01", "1e-1", "0.000000001", " 0.25", ""}
	for _, rate := range rates {
		body := fmt.Sprintf(`{"expectedVersion":1,"capRate":%q,"requestId":"req-bad"}`, rate)
		if w := call(h, "PUT", body, "Lab admin-one", ""); w.Code != 400 {
			t.Fatalf("bad rate %q -> %d", rate, w.Code)
		}
	}
	for _, body := range []string{
		`{"expectedVersion":1,"capRate":"0.25","requestId":"req-bad","enabled":true}`,
		`{"expectedVersion":1,"capRate":"0.25","requestId":"req-bad","actor":"spoof"}`,
		`{"expectedVersion":1,"capRate":0.25,"requestId":"req-bad"}`,
		edit + ` {}`,
	} {
		if w := call(h, "PUT", body, "Lab admin-one", ""); w.Code != 400 {
			t.Fatalf("bad body accepted: %d %s", w.Code, w.Body.String())
		}
	}
	if _, err := a.AuditRecord(ctx, "req-one"); !errors.Is(err, isolatedlabstore.ErrNotFound) {
		t.Fatalf("denied edits left an audit: %v", err)
	}
	w := call(h, "PUT", edit, "Lab admin-one", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"capRate":"0.25"`) || strings.Contains(w.Body.String(), "admin-one") {
		t.Fatalf("admin edit: %d %s", w.Code, w.Body.String())
	}
	replay := call(h, "PUT", strings.Replace(edit, "0.25", "0.2500", 1), "Lab admin-one", "")
	if replay.Code != 200 || replay.Body.String() != w.Body.String() {
		t.Fatalf("exact replay: %d %s", replay.Code, replay.Body.String())
	}
	if w := call(h, "PUT", edit, "Lab admin-two", ""); w.Code != 409 {
		t.Fatalf("different actor: %d", w.Code)
	}
	if w := call(h, "PUT", strings.Replace(edit, "0.25", "0.26", 1), "Lab admin-one", ""); w.Code != 409 {
		t.Fatalf("same ID changed rate: %d", w.Code)
	}
	if w := call(h, "PUT", strings.Replace(edit, "req-one", "req-stale", 1), "Lab admin-one", ""); w.Code != 409 {
		t.Fatalf("stale version: %d", w.Code)
	}
	if _, err := a.AuditRecord(ctx, "req-stale"); !errors.Is(err, isolatedlabstore.ErrNotFound) {
		t.Fatalf("stale edit audited: %v", err)
	}
	audit, err := a.AuditRecord(ctx, "req-one")
	if err != nil || audit.Actor != "admin-one" || !audit.At.Equal(a.now()) || audit.At.Location() != time.UTC || audit.Old != before || audit.New != (Policy{2, enabled, 25_000_000}) {
		t.Fatalf("audit record %+v %v", audit, err)
	}
	resumed, err := Open(ctx, s, realm, enabled)
	if err != nil {
		t.Fatal(err)
	}
	oldAgain, err := resumed.SnapshotForIncident(ctx, "before")
	if err != nil || oldAgain != before {
		t.Fatalf("retroactive cap %+v %v", oldAgain, err)
	}
	newIncident, err := resumed.SnapshotForIncident(ctx, "after")
	if err != nil || newIncident != audit.New {
		t.Fatalf("new cap missing %+v %v", newIncident, err)
	}
	if _, err := Open(ctx, s, realm, !enabled); !errors.Is(err, errState) {
		t.Fatalf("realm activation flipped: %v", err)
	}
}

func TestAdminPolicyAndAuthentication(t *testing.T) {
	testTransition(t, setupMem(), "memory-off", false)
	testTransition(t, setupMem(), "memory-on", true)
}

func TestAtomicUnavailableAndConcurrentUpdate(t *testing.T) {
	ctx := context.Background()
	m := setupMem()
	a, err := Open(ctx, m, "concur", true)
	if err != nil {
		t.Fatal(err)
	}
	m.fail = true
	h := a.Handler(testAuth)
	edit := `{"expectedVersion":1,"capRate":"0.25","requestId":"one"}`
	if w := call(h, "PUT", edit, "Lab admin-one", ""); w.Code != 503 {
		t.Fatalf("failure: %d", w.Code)
	}
	current, e := a.Current(ctx)
	if e != nil || current.Version != 1 {
		t.Fatal("failed edit applied")
	}
	if _, err := a.AuditRecord(ctx, "one"); !errors.Is(err, isolatedlabstore.ErrNotFound) {
		t.Fatal("failed edit audited")
	}
	m.fail = false
	var okCount, failCount atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w := call(h, "PUT", strings.Replace(edit, "one", fmt.Sprintf("req-%d", i), 1), "Lab admin-one", "")
			if w.Code == 200 {
				okCount.Add(1)
			} else if w.Code == 409 {
				failCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if okCount.Load() != 1 || failCount.Load() != 19 {
		t.Fatalf("concurrent CAS: %d %d", okCount.Load(), failCount.Load())
	}
}

func TestAdminNativeJournalRestart(t *testing.T) {
	dsn := os.Getenv("DEX_ISOLATED_LAB_PG_URL")
	if dsn == "" {
		t.Skip("set DEX_ISOLATED_LAB_PG_URL to a disposable dedicated Unix socket")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	store, err := isolatedlabstore.Open(ctx, pool)
	if err != nil {
		pool.Close()
		t.Fatal(err)
	}
	realm := fmt.Sprintf("admin-%d", time.Now().UnixNano())
	testTransition(t, store, realm, true)
	pool.Close()
	pool, err = pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err = isolatedlabstore.Open(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(ctx, store, realm, true)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.SnapshotForIncident(ctx, "before")
	if err != nil || p != (Policy{1, true, DefaultCap}) {
		t.Fatalf("lost previous incident after reconnect: %+v %v", p, err)
	}
	r, err := a.AuditRecord(ctx, "req-one")
	if err != nil || r.New.CapAtoms != 25_000_000 || r.Actor != "admin-one" {
		t.Fatalf("lost audit after reconnect: %+v %v", r, err)
	}
}

func TestPrivateUnixHTTP(t *testing.T) {
	ctx := context.Background()
	a, err := Open(ctx, setupMem(), "http", false)
	if err != nil {
		t.Fatal(err)
	}
	d, err := os.MkdirTemp("/tmp", "bitdx-lab-admin-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	path := filepath.Join(d, "admin.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: a.Handler(testAuth), ReadHeaderTimeout: 2 * time.Second}
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.Serve(listener) }()
	defer func() {
		_ = server.Close()
		err := <-serverResult
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("private listener: %v", err)
		}
	}()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(ctx, "PUT", "http://bitdx-local"+Route,
		strings.NewReader(`{"expectedVersion":1,"capRate":"0.17","requestId":"unix-edit"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Lab admin-one")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var p publicPolicy
	if err = json.NewDecoder(resp.Body).Decode(&p); err != nil || resp.StatusCode != 200 || p.Version != 2 || p.Enabled || p.CapRate != "0.17" {
		t.Fatalf("private HTTP edit: %d %+v %v", resp.StatusCode, p, err)
	}
}

func TestNativeGatewayBridgeEndToEnd(t *testing.T) {
	dsn, backend := os.Getenv("DEX_ISOLATED_LAB_PG_URL"), os.Getenv("BITDX_LAB_BACKEND_CHECKOUT")
	if dsn == "" || backend == "" {
		t.Skip("requires lab PostgreSQL and the paired local Dex-Backend checkout")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, err := isolatedlabstore.Open(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Open(ctx, store, "native-gateway", true)
	if err != nil {
		t.Fatal(err)
	}
	first, err := a.SnapshotForIncident(ctx, "before-bridge")
	if err != nil || first != (Policy{1, true, DefaultCap}) {
		t.Fatalf("test cluster not fresh: %+v %v", first, err)
	}
	dir := pool.Config().ConnConfig.Host
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(key)
	handler, err := a.BridgeHandler(token)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "profit-cap.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	defer func() { _ = srv.Close(); <-done }()
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-tags", "bitdx_isolated_lab", "./internal/api", "-run", "^TestIsolatedLabProfitCapExternalNativeFixture$", "-v")
	cmd.Dir = backend
	cmd.Env = append(os.Environ(), "BITDX_BRIDGE_TEST_SOCKET="+socket, "BITDX_BRIDGE_TEST_TOKEN="+token)
	out, err := cmd.CombinedOutput()
	t.Log(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	audit, err := a.AuditRecord(ctx, "native-bridge")
	if err != nil || audit.Actor != "admin" || audit.Old != first || audit.New != (Policy{2, true, 27_000_000}) {
		t.Fatalf("missing gateway-linked audit %+v %v", audit, err)
	}
	after, err := a.SnapshotForIncident(ctx, "after-bridge")
	if err != nil || after != audit.New {
		t.Fatalf("new incident did not pick up edit %+v %v", after, err)
	}
	original, err := a.SnapshotForIncident(ctx, "before-bridge")
	if err != nil || original != first {
		t.Fatalf("old incident changed %+v %v", original, err)
	}
}
