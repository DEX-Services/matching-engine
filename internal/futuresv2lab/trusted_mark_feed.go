//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TrustedMarkPath is a contract for a separately provisioned authenticated
// feed publisher. No engine or gateway startup registers it.
const TrustedMarkPath = "/internal/v1/futures/mark"

const trustedMarkMaxAge = 30 * time.Second

// ErrTrustedMarkDenied never exposes the peer certificate, body, DB address
// or credentials. A caller must not substitute an unofficial mark.
var ErrTrustedMarkDenied = errors.New("trusted mark is unavailable or not admissible")

// TrustedMarkConfig is server-owned. One instance is authorized for exactly
// one contract and the issuer/epoch explicitly provisioned in PostgreSQL.
// Feed roots are dedicated trust roots, not the OS trust store.
type TrustedMarkConfig struct {
	Origin, ServerName, Symbol, Issuer, Epoch string
	CACertPEM, ClientCertPEM, ClientKeyPEM    []byte
	MaxAge                                    time.Duration
}

// TrustedMark may authorize a new risk decision only while fresh. It is not
// an execution price, wallet authorization, or proof of settlement.
type TrustedMark struct {
	Symbol, Issuer, Epoch string
	Sequence              int64
	MarkPrice             fixedpoint.Fixed
	ObservedAt, ExpiresAt time.Time
}

func (v TrustedMark) freshAt(now time.Time) bool {
	return !v.ObservedAt.IsZero() && !v.ObservedAt.After(now) && v.ExpiresAt.After(now)
}

// TrustedMarkFeed consumes each source sequence at most once across instances
// and restarts sharing a single durable journal. Always serialize decisions at
// the owning contract coordinator; source admission alone isn't a writer lock.
type TrustedMarkFeed struct {
	url                   string
	symbol, issuer, epoch string
	maxAge                time.Duration
	client                *http.Client
	consume               func(context.Context, TrustedMark) bool
}

// NewTrustedMarkFeed requires explicit wiring of the dedicated publisher, TLS
// credentials, and an already provisioned durable PostgreSQL journal. It never
// creates a schema, marks an epoch active, or falls back to local marketdata.
func NewTrustedMarkFeed(cfg TrustedMarkConfig, journal *pgxpool.Pool) (*TrustedMarkFeed, error) {
	if journal == nil {
		return nil, ErrTrustedMarkDenied
	}
	return newTrustedMarkFeed(cfg, func(ctx context.Context, v TrustedMark) bool {
		tx, err := journal.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return false
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = tx.Rollback(cleanup)
		}()
		if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit = on"); err != nil {
			return false
		}
		var admitted bool
		err = tx.QueryRow(ctx, `SELECT public.consume_futures_v2_trusted_mark($1,$2,$3,$4,$5,$6)`,
			v.Symbol, v.Issuer, v.Epoch, v.Sequence, v.ObservedAt, v.ExpiresAt).Scan(&admitted)
		// Do not return a usable mark on an unconfirmed or ambiguous commit.
		return err == nil && admitted && tx.Commit(ctx) == nil
	})
}

func newTrustedMarkFeed(cfg TrustedMarkConfig, consume func(context.Context, TrustedMark) bool) (*TrustedMarkFeed, error) {
	origin, err := url.Parse(cfg.Origin)
	if err != nil || origin.Scheme != "https" || origin.Opaque != "" || origin.Hostname() == "" ||
		origin.Hostname() != cfg.ServerName || origin.User != nil || origin.ForceQuery || origin.RawQuery != "" ||
		origin.RawFragment != "" || origin.Fragment != "" || origin.RawPath != "" || (origin.Path != "" && origin.Path != "/") ||
		!bookRecoverySymbol.MatchString(cfg.Symbol) || !recoveryID(cfg.Issuer) || !recoveryID(cfg.Epoch) ||
		cfg.MaxAge <= 0 || cfg.MaxAge > trustedMarkMaxAge || consume == nil {
		return nil, ErrTrustedMarkDenied
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cfg.CACertPEM) {
		return nil, ErrTrustedMarkDenied
	}
	cc, err := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
	if err != nil {
		return nil, ErrTrustedMarkDenied
	}
	origin.Path = TrustedMarkPath
	q := url.Values{"symbol": {cfg.Symbol}}
	origin.RawQuery = q.Encode()
	transport := &http.Transport{
		// No proxy lookup, redirects, plaintext fallback, or caller TLS policy.
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			ServerName:   cfg.ServerName,
			RootCAs:      roots,
			Certificates: []tls.Certificate{cc},
		},
		DialContext:            (&net.Dialer{Timeout: 2 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		TLSHandshakeTimeout:    2 * time.Second,
		ResponseHeaderTimeout:  2 * time.Second,
		IdleConnTimeout:        15 * time.Second,
		MaxIdleConns:           2,
		MaxConnsPerHost:        4,
		MaxResponseHeaderBytes: 4096,
		DisableCompression:     true,
	}
	return &TrustedMarkFeed{
		url: origin.String(), symbol: cfg.Symbol, issuer: cfg.Issuer, epoch: cfg.Epoch, maxAge: cfg.MaxAge, consume: consume,
		client: &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
	}, nil
}

// ReadTrustedMark pulls exactly one authenticated observation, verifies its
// scope and freshness, then consumes its sequence before handing it to the
// caller. A crash after commit can lose an observation, not resurrect it.
func (f *TrustedMarkFeed) ReadTrustedMark(ctx context.Context, symbol string) (TrustedMark, error) {
	if f == nil || ctx == nil || f.client == nil || f.consume == nil || symbol != f.symbol {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	if err != nil {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("Accept", "application/json")
	res, err := f.client.Do(req)
	if err != nil {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	defer res.Body.Close()
	typ, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || typ != "application/json" || res.StatusCode != http.StatusOK ||
		res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.Header.Get("Content-Encoding") != "" {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	const limit = 1024
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	v, ok := decodeTrustedMark(raw)
	if !ok || v.Symbol != f.symbol || v.Issuer != f.issuer || v.Epoch != f.epoch ||
		v.Sequence < 1 || v.MarkPrice <= 0 || v.ObservedAt.Nanosecond()%1000 != 0 {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	v.ExpiresAt = v.ObservedAt.Add(f.maxAge)
	if !v.freshAt(time.Now()) || !f.consume(ctx, v) || ctx.Err() != nil || !v.freshAt(time.Now()) {
		return TrustedMark{}, ErrTrustedMarkDenied
	}
	return v, nil
}

var trustedMarkPrice = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,8})?$`)

func decodeTrustedMark(raw []byte) (TrustedMark, bool) {
	// Use exact keys and reject aliases, duplicate fields and trailing
	// payload rather than allowing Go JSON's last duplicate to win.
	var v TrustedMark
	var price string
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return TrustedMark{}, false
	}
	seen := map[string]bool{}
	for d.More() {
		t, err = d.Token()
		k, ok := t.(string)
		if err != nil || !ok || seen[k] {
			return TrustedMark{}, false
		}
		seen[k] = true
		var dest any
		switch k {
		case "symbol":
			dest = &v.Symbol
		case "issuer":
			dest = &v.Issuer
		case "epoch":
			dest = &v.Epoch
		case "sequence":
			dest = &v.Sequence
		case "markPrice":
			dest = &price
		case "observedAt":
			dest = &v.ObservedAt
		default:
			return TrustedMark{}, false
		}
		if err = d.Decode(dest); err != nil {
			return TrustedMark{}, false
		}
	}
	t, err = d.Token()
	if err != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF ||
		len(seen) != 6 || !trustedMarkPrice.MatchString(price) {
		return TrustedMark{}, false
	}
	v.MarkPrice, err = fixedpoint.FromString(price)
	return v, err == nil
}
