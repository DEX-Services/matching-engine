//go:build bitdx_isolated_lab

package futuresv2lab

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/shopspring/decimal"
)

const (
	// This ceiling matches the Price-Fetcher crypto selector's CryptoMaxAge.
	priceFetcherMaxAge   = 4 * time.Second
	priceFetcherMaxFrame = 4096
)

var (
	assetCode                 = regexp.MustCompile(`^[A-Z0-9]{1,20}$`)
	indexPrefix               = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	priceFetcherExponent      = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,8})?[eE][+-]?[0-9]{1,2}$`)
	ErrPriceFetcherMarkConfig = errors.New("Price-Fetcher risk mark transport or contract scope is not approved")
)

// Current Binance/Coinbase indexes are USDT. The explicit parity policy
// preserves the amount when the approved BitDx contract settles in BI2XUSD.
const (
	PriceFetcherBI2XUSDUSDTParity = "bitdx-v2-bi2xusd-usdt-1to1"
	PriceFetcherBI2XNativeQuote   = "bitdx-v2-bi2x-native-bi2xusd"
)

func priceFetcherCryptoMarket(asset string) bool {
	switch asset {
	case "BTC", "ETH", "AVAX", "LINK", "SOL", "DOGE", "TAO", "ADA", "XRP":
		return true
	default:
		return false
	}
}

// PriceFetcherMarkConfig binds one approved index to one settlement contract.
type PriceFetcherMarkConfig struct {
	QuotePolicy                                                            string
	KeyPrefix, Symbol, BaseAsset, IndexQuote, ContractQuote, Issuer, Epoch string
	MaxAge                                                                 time.Duration
}

type priceFetcherMarkPublisher struct {
	cfg                  PriceFetcherMarkConfig
	key, primary, backup string
	get                  func(context.Context, string) (string, error)
}

// NewPriceFetcherMarkPublisher needs separate, authenticated read access to
// the original Price-Fetcher Redis key. Serve its one private route using a
// dedicated issuer certificate and a restricted mTLS client CA. No listener,
// environment lookup, exchange calls, or registration happen here.
func NewPriceFetcherMarkPublisher(cfg PriceFetcherMarkConfig, redisClient *redis.Client) (http.Handler, error) {
	if redisClient == nil {
		return nil, ErrPriceFetcherMarkConfig
	}
	o := redisClient.Options()
	switch o.Network {
	case "unix":
		// Deployment must protect the socket directory and Redis access.
		// Offline tests use only an owned disposable Unix socket.
		if !filepath.IsAbs(o.Addr) {
			return nil, ErrPriceFetcherMarkConfig
		}
	case "tcp":
		// A shared TCP Redis trust boundary needs server authentication and
		// a scoped Redis ACL user, not merely network reachability.
		if o.TLSConfig == nil || o.TLSConfig.InsecureSkipVerify || o.TLSConfig.ServerName == "" ||
			o.Username == "" || (o.Password == "" && o.CredentialsProvider == nil) {
			return nil, ErrPriceFetcherMarkConfig
		}
	default:
		return nil, ErrPriceFetcherMarkConfig
	}
	publisher, err := newPriceFetcherMarkPublisher(cfg, func(ctx context.Context, key string) (string, error) {
		// Redis GETRANGE endpoints are inclusive; read one sentinel byte
		// beyond the maximum without allocating a full untrusted value.
		return redisClient.GetRange(ctx, key, 0, priceFetcherMaxFrame).Result()
	})
	if err != nil {
		return nil, err
	}
	return publisher, nil
}

func newPriceFetcherMarkPublisher(cfg PriceFetcherMarkConfig, get func(context.Context, string) (string, error)) (*priceFetcherMarkPublisher, error) {
	sameQuote := cfg.IndexQuote == "USDT" && cfg.ContractQuote == "USDT" && cfg.QuotePolicy == ""
	parity := cfg.KeyPrefix == "price" && cfg.IndexQuote == "USDT" && cfg.ContractQuote == "BI2XUSD" &&
		cfg.QuotePolicy == PriceFetcherBI2XUSDUSDTParity && priceFetcherCryptoMarket(cfg.BaseAsset)
	native := cfg.KeyPrefix == "v2mark" && cfg.BaseAsset == "BI2X" && cfg.IndexQuote == "BI2XUSD" &&
		cfg.ContractQuote == "BI2XUSD" && cfg.QuotePolicy == PriceFetcherBI2XNativeQuote
	if !indexPrefix.MatchString(cfg.KeyPrefix) || !assetCode.MatchString(cfg.BaseAsset) ||
		(!sameQuote && !parity && !native) || cfg.Symbol != cfg.BaseAsset+"-"+cfg.ContractQuote ||
		!bookRecoverySymbol.MatchString(cfg.Symbol) || !recoveryID(cfg.Issuer) || !recoveryID(cfg.Epoch) ||
		cfg.MaxAge <= 0 || cfg.MaxAge > priceFetcherMaxAge || get == nil {
		return nil, ErrPriceFetcherMarkConfig
	}
	if native {
		return &priceFetcherMarkPublisher{cfg: cfg, key: "v2mark:BI2X", primary: "bitdxfeed:BI2X", get: get}, nil
	}
	base := strings.ToLower(cfg.BaseAsset)
	return &priceFetcherMarkPublisher{cfg: cfg, key: cfg.KeyPrefix + ":" + cfg.BaseAsset,
		primary: "binance:" + base + "usdt", backup: "coinbase:" + base + "-usdt", get: get}, nil
}

// NewPriceFetcherTrustedMarkFeed is the matching-side peer of this adapter.
// Its tighter expiry persists through matching, not just the Redis read.
func NewPriceFetcherTrustedMarkFeed(cfg TrustedMarkConfig, journal *pgxpool.Pool) (*TrustedMarkFeed, error) {
	base, quote, ok := strings.Cut(cfg.Symbol, "-")
	if !ok || !assetCode.MatchString(base) || (quote != "USDT" && !(quote == "BI2XUSD" && (priceFetcherCryptoMarket(base) || base == "BI2X"))) ||
		cfg.MaxAge <= 0 || cfg.MaxAge > priceFetcherMaxAge {
		return nil, ErrPriceFetcherMarkConfig
	}
	return NewTrustedMarkFeed(cfg, journal)
}

type priceFetcherTrustedReply struct {
	Symbol     string    `json:"symbol"`
	Issuer     string    `json:"issuer"`
	Epoch      string    `json:"epoch"`
	Sequence   int64     `json:"sequence"`
	MarkPrice  string    `json:"markPrice"`
	ObservedAt time.Time `json:"observedAt"`
}

func (p *priceFetcherMarkPublisher) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 {
		http.Error(w, "mark unavailable", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	if r.Method != http.MethodGet || r.URL.EscapedPath() != TrustedMarkPath || len(q) != 1 ||
		len(q["symbol"]) != 1 || q.Get("symbol") != p.cfg.Symbol || r.URL.RawQuery != "symbol="+p.cfg.Symbol {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	raw, err := p.get(ctx, p.key)
	if err != nil || len(raw) == 0 || len(raw) > priceFetcherMaxFrame {
		http.Error(w, "mark unavailable", http.StatusServiceUnavailable)
		return
	}
	frame, ok := p.decode(raw, time.Now())
	if !ok || ctx.Err() != nil {
		http.Error(w, "mark unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(frame)
}

func (p *priceFetcherMarkPublisher) decode(raw string, now time.Time) (priceFetcherTrustedReply, bool) {
	// Price-Fetcher's store price is a JSON number, not a string. Preserve
	// the incoming decimal and original event time before exact conversion.
	values := make(map[string]any, 8)
	d := json.NewDecoder(strings.NewReader(raw))
	d.UseNumber()
	m, err := d.Token()
	if err != nil || m != json.Delim('{') {
		return priceFetcherTrustedReply{}, false
	}
	for d.More() {
		kt, e := d.Token()
		k, ok := kt.(string)
		if e != nil || !ok {
			return priceFetcherTrustedReply{}, false
		}
		if _, duplicate := values[k]; duplicate {
			return priceFetcherTrustedReply{}, false
		}
		v, e := d.Token()
		if e != nil {
			return priceFetcherTrustedReply{}, false
		}
		switch k {
		case "asset", "source", "quote_asset":
			if _, ok = v.(string); !ok {
				return priceFetcherTrustedReply{}, false
			}
		case "last", "timestamp_ms", "change_percent", "high_24h", "low_24h", "quote_volume":
			if _, ok = v.(json.Number); !ok {
				return priceFetcherTrustedReply{}, false
			}
		default:
			return priceFetcherTrustedReply{}, false
		}
		values[k] = v
	}
	m, err = d.Token()
	if err != nil || m != json.Delim('}') || d.Decode(new(any)) != io.EOF || len(values) != 9 ||
		values["asset"] != p.cfg.BaseAsset || values["quote_asset"] != p.cfg.IndexQuote ||
		(values["source"] != p.primary && (p.backup == "" || values["source"] != p.backup)) {
		return priceFetcherTrustedReply{}, false
	}
	ts, err := values["timestamp_ms"].(json.Number).Int64()
	observed := time.UnixMilli(ts).UTC()
	if err != nil || ts <= 0 || observed.After(now) || !observed.Add(p.cfg.MaxAge).After(now) {
		return priceFetcherTrustedReply{}, false
	}
	s := values["last"].(json.Number).String()
	// Go's JSON producer emits exponents for sufficiently small values.
	// Normalize a bounded exact exponent, not a binary float, then still
	// reject anything outside the engine's exact eight-place representation.
	if priceFetcherExponent.MatchString(s) {
		exact, e := decimal.NewFromString(s)
		if e != nil {
			return priceFetcherTrustedReply{}, false
		}
		s = exact.String()
	}
	if !trustedMarkPrice.MatchString(s) {
		return priceFetcherTrustedReply{}, false
	}
	price, err := fixedpoint.FromString(s)
	if err != nil || price <= 0 {
		return priceFetcherTrustedReply{}, false
	}
	// The existing selector publishes only strictly increasing original
	// millisecond timestamps across both providers. Reusing that time as
	// the sequence is deterministic across restarts and even Redis SETs.
	// The matching reader's Postgres journal rejects replay/out of order.
	return priceFetcherTrustedReply{p.cfg.Symbol, p.cfg.Issuer, p.cfg.Epoch, ts, price.String(), observed}, true
}
