package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Opt-in: builds the real engine and runs it with only fixture settings on loopback.
// A real upgrade traverses a reverse proxy with Caddy's public path and preserved Host.
func TestWebSocketPublicOriginConfiguration(t *testing.T) {
	if os.Getenv("DEX_WS_E2E") != "1" {
		t.Skip("set DEX_WS_E2E=1 to build and run the loopback engine and gateway")
	}
	engine := filepath.Join(t.TempDir(), "engine")
	if out, err := exec.Command("go", "build", "-o", engine, ".").CombinedOutput(); err != nil {
		t.Fatalf("build matching-engine: %v\n%s", err, out)
	}

	const www = "https://www.bitdx.me"
	const api = "https://api.bitdx.me"
	type originCase struct {
		name, origin string
		accept       bool
	}
	for _, cfg := range []struct {
		name      string
		allowlist string
		cases     []originCase
	}{
		{"empty", "", []originCase{
			{"frontend_rejected", www, false},
			{"same_origin", api, true},
			{"originless_accepted", "", true},
		}},
		{"exact_allowlist", www + "," + api, []originCase{
			{"frontend", www, true},
			{"same_origin", api, true},
			{"external", "https://unrelated.example", false},
			{"lookalike_domain", "https://www.bitdx.me.unrelated.example", false},
			{"same_host_lookalike", "https://api.bitdx.me.unrelated.example", false},
			{"bare_redirecting_site", "https://bitdx.me", false},
			{"insecure_scheme", "http://www.bitdx.me", false},
			{"wrong_port", "https://www.bitdx.me:444", false},
			{"opaque_origin", "null", false},
			{"originless_rejected", "", false},
		}},
	} {
		t.Run(cfg.name, func(t *testing.T) {
			dir := t.TempDir()
			// No repository .env, inherited credentials, wallet, PostgreSQL or Kafka.
			if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("WS_ALLOWED_ORIGINS="+cfg.allowlist+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			addr := "127.0.0.1:" + strconv.Itoa(freeTCPPort(t))
			target, _ := url.Parse("http://" + addr)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			logFile, err := os.Create(filepath.Join(dir, "engine.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer logFile.Close()
			p := exec.CommandContext(ctx, engine)
			p.Dir = dir
			p.Env = []string{"ENGINE_HTTP_ADDR=" + addr}
			p.Stdout, p.Stderr = logFile, logFile
			if err := p.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				_ = p.Wait()
				if t.Failed() {
					log, _ := os.ReadFile(logFile.Name())
					t.Logf("engine log:\n%s", log)
				}
			}()

			client := &http.Client{Timeout: time.Second}
			deadline := time.Now().Add(10 * time.Second)
			for {
				resp, err := client.Get(target.String() + "/markets")
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						break
					}
				}
				if time.Now().After(deadline) {
					t.Fatal("loopback engine did not become ready")
				}
				time.Sleep(25 * time.Millisecond)
			}
			proxy := httputil.NewSingleHostReverseProxy(target)
			gateway := httptest.NewServer(http.StripPrefix("/engine", proxy))
			defer gateway.Close()

			for _, tc := range cfg.cases {
				t.Run(tc.name, func(t *testing.T) {
					headers := http.Header{"Host": {"api.bitdx.me"}}
					if tc.origin != "" {
						headers.Set("Origin", tc.origin)
					}
					dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second}
					conn, resp, err := dialer.Dial("ws"+strings.TrimPrefix(gateway.URL, "http")+"/engine/ws", headers)
					if resp != nil {
						defer resp.Body.Close()
					}
					if !tc.accept {
						if conn != nil {
							conn.Close()
						}
						if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
							t.Fatalf("want 403, response=%v err=%v", resp, err)
						}
						return
					}
					if err != nil || resp == nil || resp.StatusCode != http.StatusSwitchingProtocols {
						t.Fatalf("want 101, response=%v err=%v", resp, err)
					}
					defer conn.Close()
					_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
					_, body, err := conn.ReadMessage()
					if err != nil {
						t.Fatalf("upgrade succeeded but no engine data frame arrived: %v", err)
					}
					var frame struct{ Type string }
					if err := json.Unmarshal(body, &frame); err != nil || frame.Type != "TICKER" {
						t.Fatalf("want engine TICKER frame, received %s (error: %v)", body, err)
					}
				})
			}
		})
	}
}
