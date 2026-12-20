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
	"time"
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

const RestrictedWindowPath = "/internal/v2/futures/restricted-window"

// CurrentRestrictedWindow is distinct from the informational aggregate.
func (c *Client) CurrentRestrictedWindow(ctx context.Context, symbol string) (RestrictedWindow, error) {
	var empty RestrictedWindow
	if ctx == nil || c == nil || c.http == nil || !bookRecoverySymbol.MatchString(symbol) || !strings.HasSuffix(c.url, SettlementPath) {
		return empty, ErrMarketScope
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(c.url, SettlementPath)+RestrictedWindowPath+"?symbol="+symbol, nil)
	if e != nil {
		return empty, ErrMarketWindowProof
	}
	req.Header.Set("X-Engine-Secret", c.secret)
	req.Header.Set("Cache-Control", "no-store")
	res, e := c.http.Do(req)
	if e != nil {
		return empty, ErrMarketWindowProof
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return empty, &HTTPError{Status: res.StatusCode}
	}
	content, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || content != "application/json" {
		return empty, ErrMarketWindowProof
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 2049))
	if e != nil || len(raw) > 2048 {
		return empty, ErrMarketWindowProof
	}
	var v struct {
		Symbol   string    `json:"symbol"`
		WindowID string    `json:"windowId"`
		Version  int64     `json:"version"`
		Observed time.Time `json:"observedAt"`
		Expires  time.Time `json:"expiresAt"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	now := time.Now()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Symbol != symbol || !recoveryID(v.WindowID) || v.Version <= 0 ||
		v.Observed.IsZero() || v.Observed.After(now) || !v.Expires.After(now) || v.Expires.Sub(v.Observed) > 6*time.Second {
		return empty, ErrMarketWindowProof
	}
	return RestrictedWindow{v.Symbol, v.WindowID, v.Version, true, v.Observed, v.Expires}, nil
}

func (c *Client) CommitWindowCancellation(ctx context.Context, w RestrictedWindow, cancel Command) (Result, error) {
	if c == nil || cancel.Kind != "cancel" || w.Symbol != cancel.Symbol || w.ID != cancel.WindowID || w.Revision != cancel.WindowVersion ||
		!w.Unresolved || !w.ExpiresAt.After(time.Now()) {
		return Result{}, ErrMarketWindowProof
	}
	return c.Execute(ctx, cancel)
}
