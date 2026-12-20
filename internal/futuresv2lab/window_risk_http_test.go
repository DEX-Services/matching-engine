//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTaggedWalletWindowRiskStatusIsExactAndAuthOnly(t *testing.T) {
	for _, row := range []struct {
		name, json string
		code       int
		ok         bool
	}{
		{"blocked", `{"symbol":"BTC-PERP","enabled":true,"restricted":true,"pendingWindows":1}`, 200, true},
		{"missing proof", `{"symbol":"BTC-PERP","enabled":true,"restricted":true}`, 200, false},
		{"other symbol", `{"symbol":"ETH-PERP","enabled":true,"restricted":true,"pendingWindows":1}`, 200, false},
		{"contradictory", `{"symbol":"BTC-PERP","enabled":true,"restricted":false,"pendingWindows":1}`, 200, false},
		{"unauthorized", `{}`, 403, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != WindowRiskPath || r.URL.RawQuery != "symbol=BTC-PERP" ||
					r.Header.Get("X-Engine-Secret") != testPagerSecret || r.Header.Get("Cache-Control") != "no-store" {
					t.Error("status request was not exactly scoped")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(row.code)
				_, _ = fmt.Fprint(w, row.json)
			}))
			defer s.Close()
			c, e := NewClient(s.URL, testPagerSecret)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			v, e := c.FetchWindowRisk(context.Background(), "BTC-PERP")
			if row.ok {
				if e != nil || !v.Restricted || !v.Enabled || v.PendingWindows != 1 {
					t.Fatalf("exact status: %+v %v", v, e)
				}
			} else if e == nil || v != (WalletWindowRisk{}) {
				t.Fatalf("unavailable proof supplied a status: %+v %v", v, e)
			}
		})
	}
}
