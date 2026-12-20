//go:build bitdx_isolated_lab

// Package futuresv2lab integrates the real matching callback with a tagged,
// disposable V2 standard wallet. It is not imported by engine startup.
package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const SettlementPath = "/internal/v2/futures/settlement"
const maxResponse = 4096

var id = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_:-]{0,119}$`)

type Command struct {
	Version         int    `json:"version"`
	Kind            string `json:"kind"`
	EffectID        string `json:"effectId"`
	Symbol          string `json:"symbol"`
	PolicyID        string `json:"policyId,omitempty"`
	OrderID         string `json:"orderId,omitempty"`
	UserID          string `json:"userId,omitempty"`
	LotID           string `json:"lotId,omitempty"`
	EvidenceID      string `json:"evidenceId,omitempty"`
	IncidentID      string `json:"incidentId,omitempty"`
	WindowID        string `json:"windowId,omitempty"`
	WindowVersion   int64  `json:"windowVersion,omitempty"`
	ExpectedVersion int64  `json:"expectedVersion,omitempty"`
	RiskRaw         int64  `json:"riskRaw,omitempty"`
	FeeRaw          int64  `json:"feeRaw,omitempty"`
	OpeningRaw      int64  `json:"openingRaw,omitempty"`
	QtyRaw          int64  `json:"qtyRaw,omitempty"`
	LimitPriceRaw   int64  `json:"limitPriceRaw,omitempty"`
	MaxPriceRaw     int64  `json:"maxPriceRaw,omitempty"`
	Leverage        int64  `json:"leverage,omitempty"`
	Side            string `json:"side,omitempty"`
	TimeInForce     string `json:"timeInForce,omitempty"`
}

type Result struct {
	EffectID   string `json:"effectId"`
	Kind       string `json:"kind"`
	Symbol     string `json:"symbol"`
	EvidenceID string `json:"evidenceId"`
	IncidentID string `json:"incidentId"`
	WindowID   string `json:"windowId,omitempty"`
	Version    int64  `json:"version"`
	Status     string `json:"status"`
	Replayed   bool   `json:"replayed"`
}

type HTTPError struct{ Status int }

func (e *HTTPError) Error() string { return fmt.Sprintf("V2 wallet returned HTTP %d", e.Status) }

var ErrUnknown = errors.New("V2 wallet effect outcome not proven; freeze the contract and reconcile the original effect")

type Client struct {
	url, secret string
	http        *http.Client
	writerLease *WriterLease
}

// NewClient accepts only literal loopback endpoints. It never uses proxy
// environment variables, follows redirects, or contacts nonlocal hosts.
func NewClient(origin, secret string) (*Client, error) {
	u, e := url.Parse(origin)
	if e != nil || u == nil || u.Scheme != "http" || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != "" || u.RawPath != "" || len(secret) < 32 || len(secret) > 256 || strings.TrimSpace(secret) != secret ||
		strings.ContainsAny(secret, "\r\n") {
		return nil, errors.New("invalid disposable wallet origin or service key")
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, errors.New("disposable wallet requires a literal loopback IP")
	}
	d := &net.Dialer{Timeout: 2 * time.Second}
	tr := &http.Transport{ResponseHeaderTimeout: 3 * time.Second, IdleConnTimeout: 10 * time.Second, DisableCompression: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != u.Host {
				return nil, errors.New("unexpected wallet address")
			}
			return d.DialContext(ctx, network, address)
		}}
	return &Client{url: u.String() + SettlementPath, secret: secret, http: &http.Client{Timeout: 4 * time.Second, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}},
		nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// Execute retries only transport/ambiguous failures, with the original command
// bytes and effect identity. Definite wallet rejections never get retried.
func validWindowCommand(c Command) bool {
	if c.WindowID == "" {
		return c.WindowVersion == 0 && c.Kind != "recover-window"
	}
	if !id.MatchString(c.WindowID) {
		return false
	}
	switch c.Kind {
	case "recover-window":
		return c.WindowVersion == 0
	case "cancel", "execute":
		return c.WindowVersion > 0
	default:
		return false
	}
}

func (c *Client) Execute(ctx context.Context, cmd Command) (Result, error) {
	if cmd.Version != 2 || !id.MatchString(cmd.EffectID) || !id.MatchString(cmd.Symbol) ||
		!validWindowCommand(cmd) {
		return Result{}, errors.New("invalid wallet v2 effect envelope")
	}
	if c == nil || c.http == nil || ctx == nil || (c.writerLease != nil && c.writerLease.symbol != cmd.Symbol) {
		return Result{}, ErrWriterLease
	}
	wire, e := json.Marshal(cmd)
	if e != nil {
		return Result{}, e
	}
	for a := 0; a < 2; a++ {
		r, e := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(wire))
		if e != nil {
			return Result{}, e
		}
		r.Header.Set("X-Engine-Secret", c.secret)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", cmd.EffectID)
		if c.writerLease != nil {
			c.writerLease.attach(r.Header)
		}
		res, e := c.http.Do(r)
		if e != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		out, readErr := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
		_ = res.Body.Close()
		if res.StatusCode < 500 && res.StatusCode != 200 {
			if a > 0 {
				return Result{}, ErrUnknown
			}
			return Result{}, &HTTPError{res.StatusCode}
		}
		if res.StatusCode == 200 && readErr == nil && len(out) <= maxResponse {
			var receipt Result
			if e = json.Unmarshal(out, &receipt); e == nil && receipt.EffectID == cmd.EffectID &&
				receipt.Kind == cmd.Kind && receipt.Symbol == cmd.Symbol &&
				receipt.EvidenceID == cmd.EvidenceID && receipt.IncidentID == cmd.IncidentID && receipt.WindowID == cmd.WindowID &&
				receipt.Version > 0 && receipt.Status == "applied" {
				return receipt, nil
			}
		}
	}
	return Result{}, ErrUnknown
}
