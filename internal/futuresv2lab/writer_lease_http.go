//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const WriterLeasePath = "/internal/v2/futures/writer-lease"

var ErrWriterLease = errors.New("exact Futures writer lease is unavailable")

// WriterLease is a nonce-bearing credential scoped to one origin and
// market. Never log or persist it. PostgreSQL wallet transactions decide
// current authority; local clocks never make a stale token valid.
type WriterLease struct {
	origin, symbol, owner, token string
	epoch                        int64
	expires                      time.Time
}

func (w WriterLease) String() string       { return "private exact-scope writer lease" }
func (w WriterLease) GoString() string     { return w.String() }
func (w WriterLease) Epoch() int64         { return w.epoch }
func (w WriterLease) ExpiresAt() time.Time { return w.expires }

func (w WriterLease) valid() bool {
	return w.origin != "" && bookRecoverySymbol.MatchString(w.symbol) && recoveryID(w.owner) && w.epoch > 0 &&
		recoveryHex64.MatchString(w.token) && !w.expires.IsZero()
}

func (w WriterLease) attach(h http.Header) {
	h.Set("X-BitDx-Writer", w.owner)
	h.Set("X-BitDx-Lease-Token", w.token)
	h.Set("X-BitDx-Writer-Epoch", strconv.FormatInt(w.epoch, 10))
}

// WithWriterLease yields a mutation client tied to this exact market and
// wallet only. In-flight or stale requests are still fenced by the wallet,
// including previously committed receipt retries.
func (c *Client) WithWriterLease(w WriterLease) (*Client, error) {
	if c == nil || c.http == nil || !w.valid() || w.origin != c.url {
		return nil, ErrWriterLease
	}
	out := *c
	out.writerLease = &w
	return &out, nil
}

func (c *Client) AcquireWriterLease(ctx context.Context, symbol, owner string, ttl time.Duration) (WriterLease, error) {
	return c.changeWriterLease(ctx, symbol, owner, ttl, nil)
}

func (c *Client) RenewWriterLease(ctx context.Context, w WriterLease, ttl time.Duration) (WriterLease, error) {
	if c == nil || !w.valid() || w.origin != c.url {
		return WriterLease{}, ErrWriterLease
	}
	return c.changeWriterLease(ctx, w.symbol, w.owner, ttl, &w)
}

func (c *Client) changeWriterLease(ctx context.Context, symbol, owner string, ttl time.Duration, old *WriterLease) (WriterLease, error) {
	if ctx == nil || c == nil || c.http == nil || !strings.HasSuffix(c.url, SettlementPath) || !bookRecoverySymbol.MatchString(symbol) || !recoveryID(owner) ||
		ttl < 250*time.Millisecond || ttl > 15*time.Second || ttl%time.Millisecond != 0 {
		return WriterLease{}, ErrWriterLease
	}
	req := struct {
		Action string `json:"action"`
		Symbol string `json:"symbol"`
		Owner  string `json:"owner"`
		TTL    int64  `json:"ttlMillis"`
		Epoch  int64  `json:"epoch,omitempty"`
		Token  string `json:"leaseToken,omitempty"`
	}{Action: "acquire", Symbol: symbol, Owner: owner, TTL: ttl.Milliseconds()}
	if old != nil {
		req.Action, req.Epoch, req.Token = "renew", old.epoch, old.token
	}
	b, e := json.Marshal(req)
	if e != nil {
		return WriterLease{}, ErrWriterLease
	}
	r, e := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(c.url, SettlementPath)+WriterLeasePath, bytes.NewReader(b))
	if e != nil {
		return WriterLease{}, ErrWriterLease
	}
	r.Header.Set("X-Engine-Secret", c.secret)
	r.Header.Set("Content-Type", "application/json")
	resp, e := c.http.Do(r)
	if e != nil {
		return WriterLease{}, ErrWriterLease
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return WriterLease{}, &HTTPError{Status: resp.StatusCode}
	}
	typ, _, e := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" {
		return WriterLease{}, ErrWriterLease
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if e != nil || len(raw) > 1024 {
		return WriterLease{}, ErrWriterLease
	}
	var v struct {
		Symbol  string    `json:"symbol"`
		Owner   string    `json:"owner"`
		Epoch   int64     `json:"epoch"`
		Token   string    `json:"leaseToken"`
		Expires time.Time `json:"expiresAt"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || v.Symbol != symbol || v.Owner != owner {
		return WriterLease{}, ErrWriterLease
	}
	w := WriterLease{c.url, v.Symbol, v.Owner, v.Token, v.Epoch, v.Expires}
	now := time.Now()
	if !w.valid() || !w.expires.After(now) || w.expires.After(now.Add(ttl+time.Second)) ||
		(old != nil && (w.epoch != old.epoch || !w.expires.After(old.expires))) {
		return WriterLease{}, ErrWriterLease
	}
	return w, nil
}
