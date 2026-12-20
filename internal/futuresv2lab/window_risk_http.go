//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
)

const WindowRiskPath = "/internal/v2/futures/window-risk"

// WalletWindowRisk is a read-only aggregate that may explain a halt. It
// contains no authorization to execute a reduction, sweep an order, change
// policy, or resume matching.
type WalletWindowRisk struct {
	Symbol              string
	Enabled, Restricted bool
	PendingWindows      int64
}

func (c *Client) FetchWindowRisk(ctx context.Context, symbol string) (WalletWindowRisk, error) {
	var out WalletWindowRisk
	if ctx == nil || c == nil || c.http == nil || !bookRecoverySymbol.MatchString(symbol) || !strings.HasSuffix(c.url, SettlementPath) {
		return out, ErrMarketScope
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.url, SettlementPath)+WindowRiskPath+"?symbol="+symbol, nil)
	if e != nil {
		return out, ErrMarketWindowProof
	}
	r.Header.Set("X-Engine-Secret", c.secret)
	r.Header.Set("Cache-Control", "no-store")
	res, e := c.http.Do(r)
	if e != nil {
		return out, ErrMarketWindowProof
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return out, &HTTPError{Status: res.StatusCode}
	}
	typ, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" {
		return out, ErrMarketWindowProof
	}
	const limit = 1024
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || len(b) > limit {
		return out, ErrMarketWindowProof
	}
	var v struct {
		Symbol         string `json:"symbol"`
		Enabled        *bool  `json:"enabled"`
		Restricted     *bool  `json:"restricted"`
		PendingWindows *int64 `json:"pendingWindows"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Symbol != symbol || v.Enabled == nil || v.Restricted == nil || v.PendingWindows == nil ||
		*v.PendingWindows < 0 || *v.Restricted != (*v.Enabled && *v.PendingWindows > 0) {
		return out, ErrMarketWindowProof
	}
	return WalletWindowRisk{v.Symbol, *v.Enabled, *v.Restricted, *v.PendingWindows}, nil
}
