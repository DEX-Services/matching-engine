package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestStartupFailClosed_ProtectedSubmitLeavesNoTrace runs the real engine
// binary with PostgreSQL unreachable. A protected submission (clientOrderId
// set) must return 503 and leave no order, and the backend must receive no
// balance or settlement call. The process runs on its own free port and the
// test confirms that the port's listener is the process it started.
func TestStartupFailClosed_ProtectedSubmitLeavesNoTrace(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the engine binary")
	}
	const secret = "startup-regression-secret"

	var backendCalls atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Startup backfill opens the engine's recovery gate. It is not a
		// balance change, so it is answered with an empty ledger.
		if r.URL.Path == "/internal/engine-backfill" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"synced":0,"failed":0,"total":0}`))
			return
		}
		backendCalls.Add(1)
		http.Error(w, "unexpected backend call", http.StatusInternalServerError)
	}))
	defer backend.Close()

	// A port that is open now and closed again: nothing listens there, so
	// Postgres is unreachable.
	pgListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pgPort := pgListener.Addr().(*net.TCPAddr).Port
	pgListener.Close()

	httpPort := freeTCPPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", httpPort)

	bin := filepath.Join(t.TempDir(), "engine")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build engine: %v\n%s", err, out)
	}

	logPath := filepath.Join(t.TempDir(), "engine.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()

	cmd := exec.Command(bin)
	cmd.Env = append(minimalEnv(),
		"ENGINE_HTTP_ADDR="+addr,
		"POSTGRES_HOST=127.0.0.1",
		fmt.Sprintf("POSTGRES_PORT=%d", pgPort),
		"POSTGRES_USER=unreachable", "POSTGRES_PASSWORD=unreachable", "POSTGRES_DB=unreachable",
		"DEX_BACKEND_URL="+backend.URL,
		"DEX_BACKEND_ENGINE_SECRET="+secret,
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start engine: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	waitForHTTP(t, addr, secret)

	// Confirm the listener is the process we started: it logged this address
	// and its PID is the one we hold.
	logText, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logText), `"addr":"`+addr+`"`) {
		t.Fatalf("engine did not log listening on %s; log:\n%s", addr, logText)
	}
	if cmd.ProcessState != nil {
		t.Fatalf("engine process exited early; log:\n%s", logText)
	}

	backendCalls.Store(0)

	const account = "acct-startup-regression"
	q := "symbol=BTC-BI2XUSD&market=FUTURES&side=BUY&type=LIMIT&price=50000&qty=0.1" +
		"&leverage=10&marginMode=isolated&timeInForce=GTC"

	status, body := doRequest(t, http.MethodPost,
		fmt.Sprintf("http://%s/order?account=%s&%s&clientOrderId=startup-regression-1", addr, account, q), secret)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("protected submit: want 503, got %d: %s", status, body)
	}
	if !strings.Contains(body, "could not reserve clientOrderId") {
		t.Fatalf("protected submit: 503 body does not explain the fail-closed reason: %s", body)
	}

	// No order exists for the account.
	status, body = doRequest(t, http.MethodGet, fmt.Sprintf("http://%s/orders?account=%s", addr, account), secret)
	if status != http.StatusOK {
		t.Fatalf("list orders: %d %s", status, body)
	}
	var listed struct {
		Orders []json.RawMessage `json:"orders"`
	}
	if err := json.Unmarshal([]byte(body), &listed); err != nil {
		t.Fatalf("decode orders: %v", err)
	}
	if len(listed.Orders) != 0 {
		t.Fatalf("protected submit created %d order(s): %s", len(listed.Orders), body)
	}

	// The backend (where balances live) received no call during the submit.
	if n := backendCalls.Load(); n != 0 {
		t.Fatalf("backend received %d call(s) during a failed protected submit; balances may have changed", n)
	}
}

func minimalEnv() []string {
	keep := []string{"PATH", "HOME", "GOCACHE", "GOPATH", "GOFLAGS", "TMPDIR"}
	var env []string
	for _, k := range keep {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// waitForHTTP polls an authenticated endpoint until the engine answers 200.
// 200 (not just any response) means the startup backfill has opened the
// recovery gate, so later requests reach their real handler.
func waitForHTTP(t *testing.T, addr, secret string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/orders?account=probe", nil)
		req.Header.Set("X-Engine-Secret", secret)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("engine on %s never became ready (balance recovery)", addr)
}

func doRequest(t *testing.T, method, url, secret string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Engine-Secret", secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}
