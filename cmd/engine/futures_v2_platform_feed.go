package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/dex/matching-engine/internal/fixedpoint"
	"github.com/redis/go-redis/v9"
)

const (
	standardV2BI2XContract = "BI2X-BI2XUSD"
	standardV2BI2XRedisKey = "v2mark:BI2X"
	standardV2BI2XSource   = "bitdxfeed:BI2X"
	standardV2BI2XQuote    = "BI2XUSD"
	standardV2BI2XFrameMax = 4096
	standardV2BI2XMarkAge  = 4 * time.Second
)

var (
	errV2PlatformIdentity    = errors.New("unapproved BI2X platform index identity")
	errV2PlatformQuote       = errors.New("BI2X platform index quote is not BI2XUSD")
	errV2PlatformStale       = errors.New("BI2X platform index timestamp is not fresh")
	errV2PlatformUnavailable = errors.New("BI2X platform index unavailable")
	standardV2PlatformPrice  = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,8})?$`)
	standardV2PlatformMillis = regexp.MustCompile(`^[1-9][0-9]{12}$`)
)

// Read-only staging data. Do not log/store raw prices or use this path to
// authorize an order, a liquidation, a signed recovery, or a V1 handback.
type standardV2PlatformObservation struct {
	Price      fixedpoint.Fixed
	ObservedAt time.Time
}

// Root-provisioned, exact-key Redis ACL reader. This is a different data
// channel from both the external USDT marks and the legacy BIUSDB feed.
type standardV2OperatorPlatformFeed struct {
	Version                               int
	HostRef, Release                      string
	Contract, Key, Source, Quote          string
	Address, ServerName, ServerSPKISHA256 string
	ServerCAPEM                           []byte
	ReaderUsername, ReaderPassword        string
}

func (standardV2OperatorPlatformFeed) String() string     { return "protected BI2X platform index reader" }
func (x standardV2OperatorPlatformFeed) GoString() string { return x.String() }

type standardV2PlatformFeed struct{ redis *redis.Client }

func newStandardV2PlatformFeed(p standardV2OperatorPlatformFeed, h standardV2OperatorHold) (*standardV2PlatformFeed, error) {
	host, port, e := net.SplitHostPort(p.Address)
	n, parse := strconv.Atoi(port)
	if p.Version != 1 || p.HostRef != h.HostRef || p.Release != h.Release ||
		p.Contract != standardV2BI2XContract || p.Key != standardV2BI2XRedisKey ||
		p.Source != standardV2BI2XSource || p.Quote != standardV2BI2XQuote ||
		e != nil || parse != nil || n <= 0 || n > 65535 || strconv.Itoa(n) != port || host == "" || host != p.ServerName ||
		!validStandardV2Digest(p.ServerSPKISHA256) || !v2DispatchID.MatchString(p.ReaderUsername) ||
		p.ReaderUsername == "default" || p.ReaderUsername == "bitdx-v2-bi2x-writer" || len(p.ReaderPassword) < 32 || len(p.ReaderPassword) > 256 {
		return nil, errV2PlatformIdentity
	}
	ca := x509.NewCertPool()
	if !ca.AppendCertsFromPEM(p.ServerCAPEM) {
		return nil, errV2PlatformIdentity
	}
	pin := p.ServerSPKISHA256
	c := redis.NewClient(&redis.Options{Network: "tcp", Addr: p.Address, Username: p.ReaderUsername, Password: p.ReaderPassword,
		Protocol: 2, DisableIndentity: true, MaxRetries: -1, DialTimeout: 1200 * time.Millisecond, ReadTimeout: 1200 * time.Millisecond,
		WriteTimeout: 1200 * time.Millisecond, PoolSize: 1, MaxActiveConns: 1,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: p.ServerName, RootCAs: ca, VerifyConnection: func(t tls.ConnectionState) error {
			if len(t.VerifiedChains) == 0 || len(t.PeerCertificates) == 0 ||
				subtle.ConstantTimeCompare([]byte(standardV2PreflightDigest(t.PeerCertificates[0].RawSubjectPublicKeyInfo)), []byte(pin)) != 1 {
				return errV2PlatformIdentity
			}
			return nil
		}}})
	return &standardV2PlatformFeed{redis: c}, nil
}

func (p *standardV2PlatformFeed) close() {
	if p != nil && p.redis != nil {
		_ = p.redis.Close()
	}
}

func (p *standardV2PlatformFeed) read(ctx context.Context) (standardV2PlatformObservation, error) {
	var zero standardV2PlatformObservation
	if p == nil || p.redis == nil || ctx == nil {
		return zero, errV2PlatformUnavailable
	}
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	// GETRANGE's inclusive upper bound includes a sentinel byte. Do not use
	// the legacy Redis key or follow an unapproved alias on lookup failure.
	raw, e := p.redis.GetRange(ctx, standardV2BI2XRedisKey, 0, standardV2BI2XFrameMax).Bytes()
	if e != nil || ctx.Err() != nil {
		return zero, errV2PlatformUnavailable
	}
	return parseStandardV2PlatformObservation(raw, time.Now().UTC())
}

func parseStandardV2PlatformObservation(raw []byte, now time.Time) (standardV2PlatformObservation, error) {
	var zero standardV2PlatformObservation
	if len(raw) == 0 || len(raw) > standardV2BI2XFrameMax || now.IsZero() {
		return zero, errV2PlatformUnavailable
	}
	// The signed/funding paths have their own custody checks. This parser
	// binds the raw unchanged upstream identity, quote, and timestamp only.
	var frame struct {
		Asset  string          `json:"asset"`
		Source string          `json:"source"`
		Quote  string          `json:"quote_asset"`
		Last   json.RawMessage `json:"last"`
		MS     json.RawMessage `json:"timestamp_ms"`
		Change json.RawMessage `json:"change_percent"`
		High   json.RawMessage `json:"high_24h"`
		Low    json.RawMessage `json:"low_24h"`
		Volume json.RawMessage `json:"quote_volume"`
	}
	if standardV2PreflightDecode(raw, &frame) != nil || frame.Asset != "BI2X" || frame.Source != standardV2BI2XSource {
		return zero, errV2PlatformIdentity
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || len(keys) != 9 {
		return zero, errV2PlatformIdentity
	}
	for _, k := range []string{"asset", "source", "quote_asset", "last", "timestamp_ms", "change_percent", "high_24h", "low_24h", "quote_volume"} {
		if _, ok := keys[k]; !ok {
			return zero, errV2PlatformIdentity
		}
	}
	if frame.Quote != standardV2BI2XQuote {
		return zero, errV2PlatformQuote
	}
	for _, v := range []json.RawMessage{frame.Change, frame.High, frame.Low, frame.Volume} {
		if len(v) == 0 || (v[0] != '-' && (v[0] < '0' || v[0] > '9')) {
			return zero, errV2PlatformIdentity
		}
	}
	n, e := strconv.ParseInt(string(frame.MS), 10, 64)
	t := time.UnixMilli(n).UTC()
	if e != nil || !standardV2PlatformMillis.Match(frame.MS) || t.After(now) || !t.Add(standardV2BI2XMarkAge).After(now) {
		return zero, errV2PlatformStale
	}
	s := string(frame.Last)
	if !standardV2PlatformPrice.MatchString(s) {
		return zero, errV2PlatformIdentity
	}
	price, e := fixedpoint.FromString(s)
	if e != nil || price <= 0 {
		return zero, errV2PlatformIdentity
	}
	return standardV2PlatformObservation{Price: price, ObservedAt: t}, nil
}
